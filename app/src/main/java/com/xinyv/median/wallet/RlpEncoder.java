// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Median Browser contributors

package com.xinyv.median.wallet;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.util.List;

/**
 * Minimal pure-Java RLP encoder for Ethereum EIP-1559 transactions.
 */
public final class RlpEncoder {
    private RlpEncoder() {}

    public static byte[] encodeBytes(byte[] input) {
        if (input == null || input.length == 0) {
            return new byte[]{(byte) 0x80};
        }
        if (input.length == 1 && (input[0] & 0xFF) < 0x80) {
            return new byte[]{input[0]};
        }
        return encodeWithPrefix(input, 0x80);
    }

    public static byte[] encodeBigInteger(BigInteger value) {
        if (value == null || value.signum() == 0) {
            return encodeBytes(new byte[0]);
        }
        if (value.signum() < 0) {
            throw new IllegalArgumentException("RLP cannot encode negative integer");
        }
        byte[] raw = value.toByteArray();
        if (raw.length > 1 && raw[0] == 0) {
            byte[] stripped = new byte[raw.length - 1];
            System.arraycopy(raw, 1, stripped, 0, stripped.length);
            raw = stripped;
        }
        return encodeBytes(raw);
    }

    public static byte[] encodeLong(long value) {
        return encodeBigInteger(BigInteger.valueOf(value));
    }

    public static byte[] encodeList(List<byte[]> encodedItems) {
        ByteArrayOutputStream payload = new ByteArrayOutputStream();
        for (byte[] item : encodedItems) {
            payload.write(item, 0, item.length);
        }
        return encodeWithPrefix(payload.toByteArray(), 0xC0);
    }

    private static byte[] encodeWithPrefix(byte[] data, int offset) {
        int len = data.length;
        if (len <= 55) {
            byte[] out = new byte[1 + len];
            out[0] = (byte) (offset + len);
            System.arraycopy(data, 0, out, 1, len);
            return out;
        }
        byte[] lenBytes = toMinimalBytes(len);
        byte[] out = new byte[1 + lenBytes.length + len];
        out[0] = (byte) (offset + 55 + lenBytes.length);
        System.arraycopy(lenBytes, 0, out, 1, lenBytes.length);
        System.arraycopy(data, 0, out, 1 + lenBytes.length, len);
        return out;
    }

    private static byte[] toMinimalBytes(int value) {
        if (value <= 0xFF) {
            return new byte[]{(byte) value};
        }
        if (value <= 0xFFFF) {
            return new byte[]{(byte) (value >>> 8), (byte) value};
        }
        if (value <= 0xFFFFFF) {
            return new byte[]{(byte) (value >>> 16), (byte) (value >>> 8), (byte) value};
        }
        return new byte[]{
            (byte) (value >>> 24), (byte) (value >>> 16), (byte) (value >>> 8), (byte) value
        };
    }
}
