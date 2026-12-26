// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Median Browser contributors

package com.xinyv.median.wallet;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Ethereum address derivation, EIP-55 mixed-case checksum encoding, and validation.
 */
public final class EvmAddress {
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private EvmAddress() {}

    public static byte[] fromPrivateKey(byte[] privateKey32) {
        byte[] uncompressed = Secp256k1.publicKeyUncompressed(privateKey32);
        return fromUncompressedPublicKey(uncompressed);
    }

    /** Derives the 20-byte address from a 65-byte (0x04||X||Y) uncompressed public key. */
    public static byte[] fromUncompressedPublicKey(byte[] pub65) {
        if (pub65 == null || pub65.length != 65 || pub65[0] != 0x04) {
            throw new IllegalArgumentException("Expected 65-byte uncompressed secp256k1 public key");
        }
        byte[] digest = Keccak256.hash(pub65, 1, 64);
        byte[] address = new byte[20];
        System.arraycopy(digest, 12, address, 0, 20);
        return address;
    }

    public static String toChecksumHex(byte[] address20) {
        if (address20 == null || address20.length != 20) {
            throw new IllegalArgumentException("Expected 20-byte address");
        }
        String lower = toHex(address20);
        byte[] hash = Keccak256.hash(lower.getBytes(StandardCharsets.US_ASCII));
        String hashHex = toHex(hash);

        StringBuilder out = new StringBuilder(42);
        out.append("0x");
        for (int i = 0; i < 40; i++) {
            char c = lower.charAt(i);
            if (c >= 'a' && c <= 'f' && Character.digit(hashHex.charAt(i), 16) >= 8) {
                out.append(Character.toUpperCase(c));
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }

    public static String toChecksumHex(String hexAddress) {
        return toChecksumHex(parseHex20(hexAddress));
    }

    public static boolean isValid(String hexAddress) {
        if (hexAddress == null || !hexAddress.startsWith("0x") || hexAddress.length() != 42) {
            return false;
        }
        String body = hexAddress.substring(2);
        boolean hasLower = false;
        boolean hasUpper = false;
        for (int i = 0; i < 40; i++) {
            char c = body.charAt(i);
            if (c >= '0' && c <= '9') continue;
            if (c >= 'a' && c <= 'f') { hasLower = true; continue; }
            if (c >= 'A' && c <= 'F') { hasUpper = true; continue; }
            return false;
        }
        if (hasLower && hasUpper) {
            // Mixed-case addresses must satisfy EIP-55 checksum.
            return hexAddress.equals(toChecksumHex(hexAddress));
        }
        return true;
    }

    public static byte[] parseHex20(String hexAddress) {
        if (hexAddress == null) {
            throw new IllegalArgumentException("Address is null");
        }
        String s = hexAddress.startsWith("0x") || hexAddress.startsWith("0X")
                ? hexAddress.substring(2) : hexAddress;
        if (s.length() != 40) {
            throw new IllegalArgumentException("Address must be 40 hex chars");
        }
        return fromHex(s.toLowerCase(Locale.US));
    }

    public static String toHex(byte[] bytes) {
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = HEX[v >>> 4];
            out[i * 2 + 1] = HEX[v & 0x0F];
        }
        return new String(out);
    }

    public static byte[] fromHex(String hex) {
        if (hex == null) {
            throw new IllegalArgumentException("Hex string is null");
        }
        String clean = (hex.startsWith("0x") || hex.startsWith("0X")) ? hex.substring(2) : hex;
        if ((clean.length() & 1) != 0) {
            throw new IllegalArgumentException("Hex string must have even length");
        }
        byte[] out = new byte[clean.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(clean.charAt(i * 2), 16);
            int lo = Character.digit(clean.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("Invalid hex character");
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }
}
