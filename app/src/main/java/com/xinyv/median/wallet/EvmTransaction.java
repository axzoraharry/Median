// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Median Browser contributors

package com.xinyv.median.wallet;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * EIP-1559 (type 0x02) native token transaction builder and signer.
 */
public final class EvmTransaction {
    private static final byte TYPE_EIP1559 = 0x02;
    private static final BigDecimal WEI_PER_ETH = new BigDecimal("1000000000000000000");

    public final long chainId;
    public final long nonce;
    public final BigInteger maxPriorityFeePerGas;
    public final BigInteger maxFeePerGas;
    public final long gasLimit;
    public final byte[] to; // 20 bytes
    public final BigInteger valueWei;
    public final byte[] data;

    public EvmTransaction(
            long chainId,
            long nonce,
            BigInteger maxPriorityFeePerGas,
            BigInteger maxFeePerGas,
            long gasLimit,
            byte[] to,
            BigInteger valueWei,
            byte[] data) {
        if (chainId <= 0) throw new IllegalArgumentException("Invalid chainId");
        if (nonce < 0) throw new IllegalArgumentException("Invalid nonce");
        if (gasLimit < 21000) throw new IllegalArgumentException("gasLimit must be >= 21000");
        if (to == null || to.length != 20) throw new IllegalArgumentException("Recipient must be 20 bytes");
        if (valueWei == null || valueWei.signum() < 0) throw new IllegalArgumentException("Invalid valueWei");
        if (maxPriorityFeePerGas == null || maxPriorityFeePerGas.signum() < 0) {
            throw new IllegalArgumentException("Invalid maxPriorityFeePerGas");
        }
        if (maxFeePerGas == null || maxFeePerGas.compareTo(maxPriorityFeePerGas) < 0) {
            throw new IllegalArgumentException("maxFeePerGas must be >= maxPriorityFeePerGas");
        }
        this.chainId = chainId;
        this.nonce = nonce;
        this.maxPriorityFeePerGas = maxPriorityFeePerGas;
        this.maxFeePerGas = maxFeePerGas;
        this.gasLimit = gasLimit;
        this.to = to.clone();
        this.valueWei = valueWei;
        this.data = data == null ? new byte[0] : data.clone();
    }

    public byte[] unsignedPayload() {
        List<byte[]> fields = baseFields();
        byte[] rlp = RlpEncoder.encodeList(fields);
        return prependType(rlp);
    }

    public byte[] signingHash() {
        return Keccak256.hash(unsignedPayload());
    }

    public byte[] sign(byte[] privateKey32) {
        EvmChains.requireTestnetForSend(chainId);
        byte[] hash = signingHash();
        Secp256k1.Signature sig = Secp256k1.sign(hash, privateKey32);
        List<byte[]> fields = baseFields();
        fields.add(RlpEncoder.encodeLong(sig.recId));
        fields.add(RlpEncoder.encodeBigInteger(sig.r));
        fields.add(RlpEncoder.encodeBigInteger(sig.s));
        return prependType(RlpEncoder.encodeList(fields));
    }

    public String signToHex(byte[] privateKey32) {
        return "0x" + EvmAddress.toHex(sign(privateKey32));
    }

    private List<byte[]> baseFields() {
        List<byte[]> fields = new ArrayList<>(12);
        fields.add(RlpEncoder.encodeLong(chainId));
        fields.add(RlpEncoder.encodeLong(nonce));
        fields.add(RlpEncoder.encodeBigInteger(maxPriorityFeePerGas));
        fields.add(RlpEncoder.encodeBigInteger(maxFeePerGas));
        fields.add(RlpEncoder.encodeLong(gasLimit));
        fields.add(RlpEncoder.encodeBytes(to));
        fields.add(RlpEncoder.encodeBigInteger(valueWei));
        fields.add(RlpEncoder.encodeBytes(data));
        fields.add(RlpEncoder.encodeList(Collections.emptyList())); // empty accessList
        return fields;
    }

    private static byte[] prependType(byte[] rlp) {
        byte[] out = new byte[1 + rlp.length];
        out[0] = TYPE_EIP1559;
        System.arraycopy(rlp, 0, out, 1, rlp.length);
        return out;
    }

    public static BigInteger parseEtherToWei(String decimalAmount) {
        if (decimalAmount == null || decimalAmount.trim().isEmpty()) {
            throw new IllegalArgumentException("Amount is empty");
        }
        BigDecimal bd = new BigDecimal(decimalAmount.trim());
        if (bd.signum() < 0) {
            throw new IllegalArgumentException("Amount must be non-negative");
        }
        return bd.multiply(WEI_PER_ETH).toBigIntegerExact();
    }

    public static String formatWeiToEther(BigInteger wei) {
        if (wei == null) return "0";
        BigDecimal eth = new BigDecimal(wei).divide(WEI_PER_ETH);
        return eth.stripTrailingZeros().toPlainString();
    }
}
