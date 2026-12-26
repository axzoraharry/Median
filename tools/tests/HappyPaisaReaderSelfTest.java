// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Median Browser contributors

import com.xinyv.median.wallet.EvmAddress;
import com.xinyv.median.wallet.EvmChains;
import com.xinyv.median.wallet.HappyPaisaReader;

import java.math.BigInteger;

/**
 * Self-test for the read-only Happy Paisa (HP) BSC mainnet balance reader
 * and the testnet-only send guard.
 */
public final class HappyPaisaReaderSelfTest {
    private static int passed = 0;

    public static void main(String[] args) {
        testContractAndSelectors();
        testAddressValidationAndEncoding();
        testDecimalsAndUnitFormatting();
        testMainnetSendGuard();
        System.out.println("HappyPaisaReaderSelfTest: " + passed + " checks passed");
    }

    private static void testContractAndSelectors() {
        assertTrue(EvmAddress.isValid(HappyPaisaReader.HP_CONTRACT), "HP contract valid EIP-55");
        assertEq("0x9A1BA34e3B23e258974baEE1E883BE9374A39276", HappyPaisaReader.HP_CONTRACT, "HP contract exact");
        assertEq("0x313ce567", HappyPaisaReader.SELECTOR_DECIMALS, "decimals() selector");
        assertEq("0x70a08231", HappyPaisaReader.SELECTOR_BALANCE_OF, "balanceOf(address) selector");
    }

    private static void testAddressValidationAndEncoding() {
        String addr = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
        String normalized = HappyPaisaReader.normalizeAndValidateAddress("  " + addr + "  ");
        assertEq(addr, normalized, "trims and keeps valid EIP-55");

        String calldata = HappyPaisaReader.encodeBalanceOf(normalized);
        assertEq("74", String.valueOf(calldata.length()), "balanceOf calldata length");
        assertEq("0x70a082310000000000000000000000009858effd232b4033e47d90003d41ec34ecaeda94",
                calldata, "balanceOf calldata exact");

        assertThrows(() -> HappyPaisaReader.normalizeAndValidateAddress("0x1234"), "rejects short address");
        assertThrows(() -> HappyPaisaReader.normalizeAndValidateAddress(
                "0x9858effd232B4033E47d90003D41EC34EcaEda94"), "rejects bad EIP-55 checksum");
        assertThrows(() -> HappyPaisaReader.normalizeAndValidateAddress("not-an-address"), "rejects garbage");
    }

    private static void testDecimalsAndUnitFormatting() {
        assertEq("18", String.valueOf(HappyPaisaReader.parseDecimalsHex(
                "0x0000000000000000000000000000000000000000000000000000000000000012")), "parse decimals 18");
        assertEq("6", String.valueOf(HappyPaisaReader.parseDecimalsHex("0x06")), "parse decimals 6");
        assertEq("0", String.valueOf(HappyPaisaReader.parseDecimalsHex("0x0")), "parse decimals 0");

        assertEq("1234", HappyPaisaReader.formatUnits(new BigInteger("1234"), 0), "format 0 decimals");
        assertEq("1.5", HappyPaisaReader.formatUnits(new BigInteger("1500000"), 6), "format 6 decimals");
        assertEq("0.25", HappyPaisaReader.formatUnits(new BigInteger("25000000"), 8), "format 8 decimals");
        assertEq("2.5", HappyPaisaReader.formatUnits(new BigInteger("2500000000000000000"), 18), "format 18 decimals");
        assertEq("0", HappyPaisaReader.formatUnits(BigInteger.ZERO, 18), "format zero");

        assertThrows(() -> HappyPaisaReader.parseDecimalsHex("0xff"), "rejects unreasonable decimals");
        assertThrows(() -> HappyPaisaReader.parseUint256Hex("0x"), "rejects empty 0x eth_call");
        assertThrows(() -> HappyPaisaReader.parseUint256Hex("0x" + "1".repeat(65)), "rejects >32-byte uint256");
    }

    private static void testMainnetSendGuard() {
        assertTrue(!EvmChains.isTestnet(EvmChains.BSC.chainId), "BSC mainnet is not testnet");
        assertTrue(!EvmChains.isTestnet(EvmChains.ETHEREUM.chainId), "Ethereum mainnet is not testnet");
        assertTrue(EvmChains.isTestnet(EvmChains.BSC_TESTNET.chainId), "BSC testnet is testnet");
        assertTrue(EvmChains.isTestnet(EvmChains.SEPOLIA.chainId), "Sepolia is testnet");
        assertEq("97", String.valueOf(EvmChains.BSC_TESTNET.chainId), "BSC testnet chainId 97");
        assertEq("11155111", String.valueOf(EvmChains.SEPOLIA.chainId), "Sepolia chainId 11155111");
        assertEq("tBNB", EvmChains.BSC_TESTNET.symbol, "BSC testnet symbol tBNB");
        assertEq("ETH", EvmChains.SEPOLIA.symbol, "Sepolia symbol ETH");

        EvmChains.requireTestnetForSend(EvmChains.BSC_TESTNET.chainId);
        passed++;
        EvmChains.requireTestnetForSend(EvmChains.SEPOLIA.chainId);
        passed++;
        assertThrows(() -> EvmChains.requireTestnetForSend(EvmChains.BSC.chainId),
                "blocks sending on BSC mainnet");
        assertThrows(() -> EvmChains.requireTestnetForSend(EvmChains.ETHEREUM.chainId),
                "blocks sending on Ethereum mainnet");

        // Broadcast must also reject mainnet chains 1 and 56 before making any network call
        for (long mainnetId : new long[]{1L, 56L}) {
            com.xinyv.median.wallet.EvmRpcClient client =
                    new com.xinyv.median.wallet.EvmRpcClient("https://example.invalid/rpc", mainnetId);
            boolean threw = false;
            try {
                client.sendRawTransaction("0x02");
            } catch (SecurityException expected) {
                threw = true;
            } catch (java.io.IOException unexpected) {
                throw new AssertionError("Should reject mainnet before network I/O for chainId " + mainnetId, unexpected);
            }
            assertTrue(threw, "sendRawTransaction rejects mainnet chainId " + mainnetId);
        }
    }

    private static void assertEq(String expected, String actual, String label) {
        if (!expected.equals(actual)) {
            throw new AssertionError(label + ": expected <" + expected + "> but got <" + actual + ">");
        }
        passed++;
    }

    private static void assertTrue(boolean cond, String label) {
        if (!cond) {
            throw new AssertionError(label + ": assertion failed");
        }
        passed++;
    }

    private static void assertThrows(Runnable r, String label) {
        try {
            r.run();
        } catch (RuntimeException expected) {
            passed++;
            return;
        }
        throw new AssertionError(label + ": expected exception");
    }
}
