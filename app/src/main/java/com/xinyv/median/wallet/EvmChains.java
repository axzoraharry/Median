// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Median Browser contributors

package com.xinyv.median.wallet;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Supported EVM chains for the built-in Median wallet (Phase 1).
 */
public final class EvmChains {
    public static final class Chain {
        public final long chainId;
        public final String name;
        public final String symbol;
        public final int decimals;
        public final String defaultRpcUrl;
        public final String explorerTxBase;

        public Chain(
                long chainId,
                String name,
                String symbol,
                int decimals,
                String defaultRpcUrl,
                String explorerTxBase) {
            this.chainId = chainId;
            this.name = name;
            this.symbol = symbol;
            this.decimals = decimals;
            this.defaultRpcUrl = defaultRpcUrl;
            this.explorerTxBase = explorerTxBase;
        }
    }

    public static final Chain ETHEREUM = new Chain(
            1L, "Ethereum", "ETH", 18,
            "https://cloudflare-eth.com",
            "https://etherscan.io/tx/");

    public static final Chain POLYGON = new Chain(
            137L, "Polygon", "POL", 18,
            "https://polygon-rpc.com",
            "https://polygonscan.com/tx/");

    public static final Chain ARBITRUM = new Chain(
            42161L, "Arbitrum One", "ETH", 18,
            "https://arb1.arbitrum.io/rpc",
            "https://arbiscan.io/tx/");

    public static final Chain BASE = new Chain(
            8453L, "Base", "ETH", 18,
            "https://mainnet.base.org",
            "https://basescan.org/tx/");

    public static final Chain BSC = new Chain(
            56L, "BNB Smart Chain", "BNB", 18,
            "https://bsc-dataseed.binance.org",
            "https://bscscan.com/tx/");

    public static final Chain BSC_TESTNET = new Chain(
            97L, "BNB Smart Chain Testnet", "tBNB", 18,
            "https://data-seed-prebsc-1-s1.binance.org:8545",
            "https://testnet.bscscan.com/tx/");

    public static final Chain SEPOLIA = new Chain(
            11155111L, "Ethereum Sepolia Testnet", "ETH", 18,
            "https://ethereum-sepolia-rpc.publicnode.com",
            "https://sepolia.etherscan.io/tx/");

    public static final List<Chain> ALL = Collections.unmodifiableList(
            Arrays.asList(ETHEREUM, POLYGON, ARBITRUM, BASE, BSC));
    public static final List<Chain> TESTNETS = Collections.unmodifiableList(
            Arrays.asList(BSC_TESTNET, SEPOLIA));

    private EvmChains() {}

    public static Chain byChainId(long chainId) {
        for (Chain c : ALL) {
            if (c.chainId == chainId) return c;
        }
        for (Chain c : TESTNETS) {
            if (c.chainId == chainId) return c;
        }
        return null;
    }

    /** Returns true only for explicitly configured testnets. */
    public static boolean isTestnet(long chainId) {
        return chainId == BSC_TESTNET.chainId || chainId == SEPOLIA.chainId;
    }

    /** Guard enforcing that signing/sending stays on testnet during development. */
    public static void requireTestnetForSend(long chainId) {
        if (!isTestnet(chainId)) {
            throw new SecurityException("Signing/sending is disabled on mainnet (chainId=" + chainId + ")");
        }
    }
}
