// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Median Browser contributors

package com.xinyv.median.wallet;

import java.io.IOException;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.Locale;

/**
 * Read-only BSC mainnet balance viewer for Happy Paisa (HP) and native BNB.
 *
 * Security boundary:
 * - Strictly read-only (eth_getBalance + eth_call only).
 * - Never accepts, stores, or derives private keys or mnemonics.
 * - Never signs or broadcasts transactions on mainnet.
 * - Token decimals are always read dynamically from the contract (decimals()).
 */
public final class HappyPaisaReader {
    public static final String HP_CONTRACT = "0x9A1BA34e3B23e258974baEE1E883BE9374A39276";
    public static final String HP_SYMBOL = "HP";
    public static final String SELECTOR_DECIMALS = "0x313ce567";
    public static final String SELECTOR_BALANCE_OF = "0x70a08231";
    private static final int MAX_DECIMALS = 77;

    public static final class Snapshot {
        public final long chainId;
        public final String address;
        public final String hpContract;
        public final int hpDecimals;
        public final BigInteger hpBalanceRaw;
        public final String hpBalanceFormatted;
        public final BigInteger bnbBalanceWei;
        public final String bnbBalanceFormatted;

        public Snapshot(
                long chainId,
                String address,
                String hpContract,
                int hpDecimals,
                BigInteger hpBalanceRaw,
                BigInteger bnbBalanceWei) {
            this.chainId = chainId;
            this.address = address;
            this.hpContract = hpContract;
            this.hpDecimals = hpDecimals;
            this.hpBalanceRaw = hpBalanceRaw;
            this.hpBalanceFormatted = formatUnits(hpBalanceRaw, hpDecimals);
            this.bnbBalanceWei = bnbBalanceWei;
            this.bnbBalanceFormatted = EvmTransaction.formatWeiToEther(bnbBalanceWei);
        }

        @Override
        public String toString() {
            return "Address: " + address + "\n"
                    + "Chain: BNB Smart Chain (chainId=" + chainId + ", read-only)\n"
                    + HP_SYMBOL + " (" + hpContract + ", decimals=" + hpDecimals + "): "
                    + hpBalanceFormatted + " " + HP_SYMBOL + "\n"
                    + "BNB: " + bnbBalanceFormatted + " BNB";
        }
    }

    private final EvmRpcClient rpc;

    public HappyPaisaReader() {
        this(EvmChains.BSC.defaultRpcUrl);
    }

    public HappyPaisaReader(String httpsRpcUrl) {
        this.rpc = new EvmRpcClient(httpsRpcUrl, EvmChains.BSC.chainId);
    }

    /** Reads HP decimals, HP balance, and native BNB balance for a pasted address (read-only). */
    public Snapshot fetchBalances(String pastedAddress) throws IOException {
        String normalized = normalizeAndValidateAddress(pastedAddress);
        long verifiedChainId = rpc.verifyChainId();
        int decimals = readDecimals();
        BigInteger hpRaw = readHpBalanceRaw(normalized);
        BigInteger bnbWei = rpc.getBalanceWei(normalized);
        return new Snapshot(
                verifiedChainId,
                normalized,
                HP_CONTRACT,
                decimals,
                hpRaw,
                bnbWei);
    }

    public int readDecimals() throws IOException {
        String hex = rpc.ethCall(HP_CONTRACT, SELECTOR_DECIMALS);
        return parseDecimalsHex(hex);
    }

    public BigInteger readHpBalanceRaw(String pastedAddress) throws IOException {
        String normalized = normalizeAndValidateAddress(pastedAddress);
        String hex = rpc.ethCall(HP_CONTRACT, encodeBalanceOf(normalized));
        return parseUint256Hex(hex);
    }

    public static String normalizeAndValidateAddress(String pastedAddress) {
        if (pastedAddress == null) {
            throw new IllegalArgumentException("Address is empty");
        }
        String trimmed = pastedAddress.trim();
        if (!EvmAddress.isValid(trimmed)) {
            throw new IllegalArgumentException("Invalid BSC address: " + trimmed);
        }
        return EvmAddress.toChecksumHex(trimmed);
    }

    public static String encodeBalanceOf(String validAddress) {
        String clean = validAddress.startsWith("0x") || validAddress.startsWith("0X")
                ? validAddress.substring(2) : validAddress;
        if (clean.length() != 40) {
            throw new IllegalArgumentException("Address must be 40 hex chars");
        }
        return SELECTOR_BALANCE_OF + "000000000000000000000000" + clean.toLowerCase(Locale.US);
    }

    public static int parseDecimalsHex(String hex) {
        BigInteger val = parseUint256Hex(hex);
        if (val.signum() < 0 || val.compareTo(BigInteger.valueOf(MAX_DECIMALS)) > 0) {
            throw new IllegalArgumentException("Unexpected token decimals: " + val);
        }
        return val.intValueExact();
    }

    public static BigInteger parseUint256Hex(String hex) {
        if (hex == null || !hex.startsWith("0x")) {
            throw new IllegalArgumentException("Expected 0x-prefixed hex uint256");
        }
        String body = hex.substring(2);
        if (body.isEmpty()) {
            throw new IllegalArgumentException("Empty eth_call response (0x)");
        }
        if (body.length() > 64) {
            throw new IllegalArgumentException("uint256 hex exceeds 32 bytes");
        }
        if (body.equals("0")) {
            return BigInteger.ZERO;
        }
        return new BigInteger(body, 16);
    }

    public static String formatUnits(BigInteger raw, int decimals) {
        if (raw == null) return "0";
        if (decimals < 0 || decimals > MAX_DECIMALS) {
            throw new IllegalArgumentException("Invalid decimals: " + decimals);
        }
        if (decimals == 0) {
            return raw.toString();
        }
        BigDecimal scaled = new BigDecimal(raw).movePointLeft(decimals);
        return scaled.stripTrailingZeros().toPlainString();
    }
}
