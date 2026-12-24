// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Median Browser contributors

package com.xinyv.median.wallet;

import java.math.BigInteger;
import java.util.Arrays;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Pure-Java secp256k1 elliptic curve math and deterministic ECDSA signing (RFC 6979)
 * with low-S normalization and recovery id for Ethereum transactions.
 */
public final class Secp256k1 {
    public static final BigInteger P = new BigInteger(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16);
    public static final BigInteger N = new BigInteger(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16);
    public static final BigInteger HALF_N = N.shiftRight(1);
    private static final BigInteger GX = new BigInteger(
            "79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16);
    private static final BigInteger GY = new BigInteger(
            "483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", 16);
    private static final BigInteger THREE = BigInteger.valueOf(3);
    private static final BigInteger TWO = BigInteger.valueOf(2);

    public static final class Point {
        public final BigInteger x;
        public final BigInteger y;
        public final boolean infinity;

        private static final Point INFINITY = new Point(null, null, true);

        public Point(BigInteger x, BigInteger y) {
            this(x, y, false);
        }

        private Point(BigInteger x, BigInteger y, boolean infinity) {
            this.x = x;
            this.y = y;
            this.infinity = infinity;
        }
    }

    public static final Point G = new Point(GX, GY);

    public static final class Signature {
        public final BigInteger r;
        public final BigInteger s;
        public final int recId; // 0 or 1

        public Signature(BigInteger r, BigInteger s, int recId) {
            this.r = r;
            this.s = s;
            this.recId = recId;
        }

        public byte[] rBytes32() {
            return toFixedBytes(r, 32);
        }

        public byte[] sBytes32() {
            return toFixedBytes(s, 32);
        }
    }

    private Secp256k1() {}

    public static boolean isValidPrivateKey(BigInteger d) {
        return d != null && d.signum() > 0 && d.compareTo(N) < 0;
    }

    public static boolean isValidPrivateKey(byte[] key32) {
        if (key32 == null || key32.length != 32) return false;
        return isValidPrivateKey(new BigInteger(1, key32));
    }

    public static Point publicKeyPoint(byte[] privateKey32) {
        if (privateKey32 == null || privateKey32.length != 32) {
            throw new IllegalArgumentException("Private key must be 32 bytes");
        }
        BigInteger d = new BigInteger(1, privateKey32);
        if (!isValidPrivateKey(d)) {
            throw new IllegalArgumentException("Invalid secp256k1 private key");
        }
        return multiply(G, d);
    }

    /** Returns 65-byte uncompressed public key: 0x04 || X(32) || Y(32). */
    public static byte[] publicKeyUncompressed(byte[] privateKey32) {
        Point q = publicKeyPoint(privateKey32);
        byte[] out = new byte[65];
        out[0] = 0x04;
        System.arraycopy(toFixedBytes(q.x, 32), 0, out, 1, 32);
        System.arraycopy(toFixedBytes(q.y, 32), 0, out, 33, 32);
        return out;
    }

    /** Returns 33-byte compressed public key: (0x02 or 0x03) || X(32). */
    public static byte[] publicKeyCompressed(byte[] privateKey32) {
        Point q = publicKeyPoint(privateKey32);
        byte[] out = new byte[33];
        out[0] = (byte) (q.y.testBit(0) ? 0x03 : 0x02);
        System.arraycopy(toFixedBytes(q.x, 32), 0, out, 1, 32);
        return out;
    }

    /** Deterministic ECDSA signing per RFC 6979 with HMAC-SHA256 and low-S normalization. */
    public static Signature sign(byte[] hash32, byte[] privateKey32) {
        if (hash32 == null || hash32.length != 32) {
            throw new IllegalArgumentException("Message hash must be 32 bytes");
        }
        if (privateKey32 == null || privateKey32.length != 32) {
            throw new IllegalArgumentException("Private key must be 32 bytes");
        }
        BigInteger d = new BigInteger(1, privateKey32);
        if (!isValidPrivateKey(d)) {
            throw new IllegalArgumentException("Invalid secp256k1 private key");
        }
        BigInteger z = new BigInteger(1, hash32).mod(N);

        byte[] xBytes = toFixedBytes(d, 32);
        byte[] hBytes = toFixedBytes(z, 32);
        byte[] v = new byte[32];
        byte[] k = new byte[32];
        try {
            Arrays.fill(v, (byte) 0x01);

            k = hmacSha256(k, concat(v, new byte[]{0x00}, xBytes, hBytes));
            v = hmacSha256(k, v);
            k = hmacSha256(k, concat(v, new byte[]{0x01}, xBytes, hBytes));
            v = hmacSha256(k, v);

            while (true) {
                v = hmacSha256(k, v);
                BigInteger nonce = new BigInteger(1, v);
                if (isValidPrivateKey(nonce)) {
                    Point p = multiply(G, nonce);
                    BigInteger r = p.x.mod(N);
                    if (r.signum() != 0) {
                        BigInteger s = nonce.modInverse(N)
                                .multiply(z.add(r.multiply(d)))
                                .mod(N);
                        if (s.signum() != 0) {
                            int recId = (p.y.testBit(0) ? 1 : 0) | (p.x.compareTo(N) >= 0 ? 2 : 0);
                            if (s.compareTo(HALF_N) > 0) {
                                s = N.subtract(s);
                                recId ^= 1;
                            }
                            return new Signature(r, s, recId);
                        }
                    }
                }
                k = hmacSha256(k, concat(v, new byte[]{0x00}));
                v = hmacSha256(k, v);
            }
        } finally {
            Arrays.fill(xBytes, (byte) 0);
            Arrays.fill(hBytes, (byte) 0);
            Arrays.fill(k, (byte) 0);
            Arrays.fill(v, (byte) 0);
        }
    }

    public static Point add(Point a, Point b) {
        if (a.infinity) return b;
        if (b.infinity) return a;
        if (a.x.equals(b.x)) {
            if (a.y.equals(b.y)) {
                return twice(a);
            }
            return Point.INFINITY;
        }
        BigInteger slope = b.y.subtract(a.y).mod(P)
                .multiply(b.x.subtract(a.x).mod(P).modInverse(P))
                .mod(P);
        BigInteger rx = slope.multiply(slope).subtract(a.x).subtract(b.x).mod(P);
        BigInteger ry = slope.multiply(a.x.subtract(rx)).subtract(a.y).mod(P);
        return new Point(rx, ry);
    }

    public static Point twice(Point p) {
        if (p.infinity || p.y.signum() == 0) return Point.INFINITY;
        BigInteger slope = THREE.multiply(p.x).multiply(p.x).mod(P)
                .multiply(TWO.multiply(p.y).mod(P).modInverse(P))
                .mod(P);
        BigInteger rx = slope.multiply(slope).subtract(TWO.multiply(p.x)).mod(P);
        BigInteger ry = slope.multiply(p.x.subtract(rx)).subtract(p.y).mod(P);
        return new Point(rx, ry);
    }

    public static Point multiply(Point base, BigInteger scalar) {
        if (base.infinity || scalar.signum() == 0) return Point.INFINITY;
        Point result = Point.INFINITY;
        Point addend = base;
        for (int i = 0; i < scalar.bitLength(); i++) {
            if (scalar.testBit(i)) {
                result = add(result, addend);
            }
            addend = twice(addend);
        }
        return result;
    }

    public static byte[] toFixedBytes(BigInteger value, int length) {
        byte[] src = value.toByteArray();
        byte[] out = new byte[length];
        if (src.length == length) {
            return src;
        }
        if (src.length > length) {
            // Strip leading sign byte if present
            if (src.length == length + 1 && src[0] == 0) {
                System.arraycopy(src, 1, out, 0, length);
                return out;
            }
            throw new IllegalArgumentException("Value exceeds " + length + " bytes");
        }
        System.arraycopy(src, 0, out, length - src.length, src.length);
        return out;
    }

    private static byte[] hmacSha256(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    private static byte[] concat(byte[]... parts) {
        int total = 0;
        for (byte[] p : parts) total += p.length;
        byte[] out = new byte[total];
        int pos = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, pos, p.length);
            pos += p.length;
        }
        return out;
    }
}
