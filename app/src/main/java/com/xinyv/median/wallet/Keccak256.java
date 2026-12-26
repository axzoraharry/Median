// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Median Browser contributors

package com.xinyv.median.wallet;

/**
 * Pure-Java Keccak-256 (Ethereum variant with 0x01 domain separator, not NIST SHA3-256 0x06).
 * Zero external dependencies.
 */
public final class Keccak256 {
    private static final int RATE_BYTES = 136; // 1088 bits
    private static final int OUTPUT_BYTES = 32;

    private static final long[] RC = {
        0x0000000000000001L, 0x0000000000008082L, 0x800000000000808AL, 0x8000000080008000L,
        0x000000000000808BL, 0x0000000080000001L, 0x8000000080008081L, 0x8000000000008009L,
        0x000000000000008AL, 0x0000000000000088L, 0x0000000080008009L, 0x000000008000000AL,
        0x000000008000808BL, 0x800000000000008BL, 0x8000000000008089L, 0x8000000000008003L,
        0x8000000000008002L, 0x8000000000000080L, 0x000000000000800AL, 0x800000008000000AL,
        0x8000000080008081L, 0x8000000000008080L, 0x0000000080000001L, 0x8000000080008008L
    };

    private static final int[] ROTC = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
    };

    private static final int[] PILN = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
    };

    private Keccak256() {}

    public static byte[] hash(byte[] input) {
        return hash(input, 0, input.length);
    }

    public static byte[] hash(byte[] input, int offset, int length) {
        long[] state = new long[25];
        byte[] block = new byte[RATE_BYTES];

        int pos = offset;
        int remaining = length;
        while (remaining >= RATE_BYTES) {
            xorBlock(state, input, pos);
            keccakF1600(state);
            pos += RATE_BYTES;
            remaining -= RATE_BYTES;
        }

        System.arraycopy(input, pos, block, 0, remaining);
        block[remaining] ^= 0x01; // Ethereum Keccak-256 padding
        block[RATE_BYTES - 1] ^= (byte) 0x80;
        xorBlock(state, block, 0);
        keccakF1600(state);

        byte[] out = new byte[OUTPUT_BYTES];
        for (int i = 0; i < 4; i++) {
            long lane = state[i];
            int base = i * 8;
            for (int b = 0; b < 8; b++) {
                out[base + b] = (byte) (lane >>> (8 * b));
            }
        }
        return out;
    }

    private static void xorBlock(long[] state, byte[] buf, int offset) {
        for (int i = 0; i < RATE_BYTES / 8; i++) {
            int base = offset + i * 8;
            long lane = (buf[base] & 0xFFL)
                    | ((buf[base + 1] & 0xFFL) << 8)
                    | ((buf[base + 2] & 0xFFL) << 16)
                    | ((buf[base + 3] & 0xFFL) << 24)
                    | ((buf[base + 4] & 0xFFL) << 32)
                    | ((buf[base + 5] & 0xFFL) << 40)
                    | ((buf[base + 6] & 0xFFL) << 48)
                    | ((buf[base + 7] & 0xFFL) << 56);
            state[i] ^= lane;
        }
    }

    private static void keccakF1600(long[] st) {
        long[] bc = new long[5];
        for (int round = 0; round < 24; round++) {
            // Theta
            for (int i = 0; i < 5; i++) {
                bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
            }
            for (int i = 0; i < 5; i++) {
                long t = bc[(i + 4) % 5] ^ Long.rotateLeft(bc[(i + 1) % 5], 1);
                for (int j = 0; j < 25; j += 5) {
                    st[j + i] ^= t;
                }
            }

            // Rho & Pi
            long t = st[1];
            for (int i = 0; i < 24; i++) {
                int j = PILN[i];
                bc[0] = st[j];
                st[j] = Long.rotateLeft(t, ROTC[i]);
                t = bc[0];
            }

            // Chi
            for (int j = 0; j < 25; j += 5) {
                for (int i = 0; i < 5; i++) {
                    bc[i] = st[j + i];
                }
                for (int i = 0; i < 5; i++) {
                    st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
                }
            }

            // Iota
            st[0] ^= RC[round];
        }
    }
}
