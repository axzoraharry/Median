// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Median Browser contributors

package com.xinyv.median.wallet;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * BIP-32 / BIP-44 hierarchical deterministic key derivation for Ethereum (m/44'/60'/0'/0/index).
 */
public final class Bip32Key {
    private static final byte[] MASTER_HMAC_KEY = "Bitcoin seed".getBytes(StandardCharsets.US_ASCII);
    private static final int HARDENED = 0x80000000;

    public final byte[] privateKey; // 32 bytes
    public final byte[] chainCode;  // 32 bytes

    private Bip32Key(byte[] privateKey, byte[] chainCode) {
        this.privateKey = privateKey;
        this.chainCode = chainCode;
    }

    public static Bip32Key fromSeed(byte[] seed) {
        if (seed == null || seed.length < 16 || seed.length > 64) {
            throw new IllegalArgumentException("Seed must be between 16 and 64 bytes");
        }
        byte[] i = hmacSha512(MASTER_HMAC_KEY, seed);
        byte[] il = Arrays.copyOfRange(i, 0, 32);
        byte[] ir = Arrays.copyOfRange(i, 32, 64);
        Arrays.fill(i, (byte) 0);
        if (!Secp256k1.isValidPrivateKey(il)) {
            Arrays.fill(il, (byte) 0);
            Arrays.fill(ir, (byte) 0);
            throw new IllegalStateException("Derived invalid master key");
        }
        return new Bip32Key(il, ir);
    }

    public Bip32Key deriveChild(int index) {
        boolean hardened = (index & HARDENED) != 0;
        byte[] data;
        if (hardened) {
            data = new byte[1 + 32 + 4];
            data[0] = 0x00;
            System.arraycopy(privateKey, 0, data, 1, 32);
            writeIntBE(data, 33, index);
        } else {
            byte[] compressedPub = Secp256k1.publicKeyCompressed(privateKey);
            data = new byte[33 + 4];
            System.arraycopy(compressedPub, 0, data, 0, 33);
            writeIntBE(data, 33, index);
        }

        byte[] i = hmacSha512(chainCode, data);
        Arrays.fill(data, (byte) 0);

        byte[] il = Arrays.copyOfRange(i, 0, 32);
        byte[] ir = Arrays.copyOfRange(i, 32, 64);
        Arrays.fill(i, (byte) 0);

        BigInteger ilNum = new BigInteger(1, il);
        BigInteger kParent = new BigInteger(1, privateKey);
        Arrays.fill(il, (byte) 0);

        if (ilNum.compareTo(Secp256k1.N) >= 0) {
            Arrays.fill(ir, (byte) 0);
            throw new IllegalStateException("Derived invalid child key (IL >= n)");
        }
        BigInteger kChild = ilNum.add(kParent).mod(Secp256k1.N);
        if (kChild.signum() == 0) {
            Arrays.fill(ir, (byte) 0);
            throw new IllegalStateException("Derived zero child key");
        }
        return new Bip32Key(Secp256k1.toFixedBytes(kChild, 32), ir);
    }

    /** Derives Ethereum account key at m/44'/60'/0'/0/{addressIndex}. */
    public static Bip32Key deriveEthereumAccount(byte[] seed, int addressIndex) {
        if (addressIndex < 0) {
            throw new IllegalArgumentException("addressIndex must be >= 0");
        }
        Bip32Key master = fromSeed(seed);
        Bip32Key purpose = master.deriveChild(44 | HARDENED);
        master.clear();
        Bip32Key coin = purpose.deriveChild(60 | HARDENED);
        purpose.clear();
        Bip32Key account = coin.deriveChild(0 | HARDENED);
        coin.clear();
        Bip32Key change = account.deriveChild(0);
        account.clear();
        Bip32Key addr = change.deriveChild(addressIndex);
        change.clear();
        return addr;
    }

    public void clear() {
        Arrays.fill(privateKey, (byte) 0);
        Arrays.fill(chainCode, (byte) 0);
    }

    private static void writeIntBE(byte[] out, int offset, int value) {
        out[offset] = (byte) (value >>> 24);
        out[offset + 1] = (byte) (value >>> 16);
        out[offset + 2] = (byte) (value >>> 8);
        out[offset + 3] = (byte) value;
    }

    private static byte[] hmacSha512(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA512");
            mac.init(new SecretKeySpec(key, "HmacSHA512"));
            return mac.doFinal(data);
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA512 unavailable", e);
        }
    }
}
