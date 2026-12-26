// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Median Browser contributors

import com.xinyv.median.wallet.Bip32Key;
import com.xinyv.median.wallet.EvmAddress;
import com.xinyv.median.wallet.EvmChains;
import com.xinyv.median.wallet.EvmTransaction;
import com.xinyv.median.wallet.Keccak256;
import com.xinyv.median.wallet.RlpEncoder;
import com.xinyv.median.wallet.Secp256k1;
import com.xinyv.median.wallet.WalletMnemonic;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

/**
 * Self-test suite verifying the pure-Java Median EVM wallet core against official test vectors.
 */
public final class WalletCoreSelfTest {
    private static int passed = 0;

    public static void main(String[] args) throws Exception {
        testKeccak256();
        testSecp256k1AndAddress();
        testEip55();
        testRlp();
        testBip39AndBip44();
        testEip1559Signing();
        testChains();
        System.out.println("WalletCoreSelfTest: " + passed + " checks passed");
    }

    private static void testKeccak256() {
        assertEq("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
                EvmAddress.toHex(Keccak256.hash(new byte[0])), "keccak256('')");
        assertEq("4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
                EvmAddress.toHex(Keccak256.hash("abc".getBytes(StandardCharsets.US_ASCII))), "keccak256('abc')");
        String transferSig = EvmAddress.toHex(
                Keccak256.hash("Transfer(address,address,uint256)".getBytes(StandardCharsets.US_ASCII)))
                .substring(0, 8);
        assertEq("ddf252ad", transferSig, "ERC-20 Transfer selector prefix");
    }

    private static void testSecp256k1AndAddress() {
        byte[] privKey1 = new byte[32];
        privKey1[31] = 1;
        byte[] addr = EvmAddress.fromPrivateKey(privKey1);
        assertEq("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf",
                EvmAddress.toChecksumHex(addr), "address for private key 1");

        byte[] compressed = Secp256k1.publicKeyCompressed(privKey1);
        assertEq("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                EvmAddress.toHex(compressed), "compressed G");
    }

    private static void testEip55() {
        String[] valid = {
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"
        };
        for (String v : valid) {
            assertEq(v, EvmAddress.toChecksumHex(v.toLowerCase()), "EIP-55 encode " + v);
            assertTrue(EvmAddress.isValid(v), "EIP-55 valid " + v);
        }
        assertTrue(!EvmAddress.isValid("0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed"),
                "EIP-55 rejects wrong case");
        assertTrue(EvmAddress.isValid("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"),
                "all-lowercase valid");
        assertTrue(!EvmAddress.isValid("0x1234"), "short address invalid");
    }

    private static void testRlp() {
        assertEq("80", EvmAddress.toHex(RlpEncoder.encodeBytes(new byte[0])), "RLP empty");
        assertEq("00", EvmAddress.toHex(RlpEncoder.encodeBytes(new byte[]{0})), "RLP 0x00");
        assertEq("83646f67", EvmAddress.toHex(RlpEncoder.encodeBytes("dog".getBytes(StandardCharsets.US_ASCII))), "RLP dog");
        byte[] list = RlpEncoder.encodeList(List.of(
                RlpEncoder.encodeBytes("cat".getBytes(StandardCharsets.US_ASCII)),
                RlpEncoder.encodeBytes("dog".getBytes(StandardCharsets.US_ASCII))));
        assertEq("c88363617483646f67", EvmAddress.toHex(list), "RLP [cat, dog]");
        assertEq("80", EvmAddress.toHex(RlpEncoder.encodeLong(0)), "RLP integer 0");
    }

    private static void testBip39AndBip44() throws Exception {
        List<String> wordlist = Files.readAllLines(Path.of("app/src/main/assets/bip39_english.txt"));
        assertEq("2048", String.valueOf(wordlist.size()), "BIP-39 wordlist size");

        byte[] zeroEntropy = new byte[16];
        String expected = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assertEq(expected, WalletMnemonic.fromEntropy(zeroEntropy, wordlist), "BIP-39 zero entropy");
        assertTrue(WalletMnemonic.isValid(expected, wordlist), "BIP-39 valid checksum");
        assertTrue(!WalletMnemonic.isValid(
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
                wordlist), "BIP-39 rejects bad checksum");

        byte[] seed = WalletMnemonic.toSeed(expected, "");
        assertEq("5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4",
                EvmAddress.toHex(seed), "BIP-39 seed vector");

        Bip32Key account = Bip32Key.deriveEthereumAccount(seed, 0);
        try {
            assertEq("0x9858EfFD232B4033E47d90003D41EC34EcaEda94",
                    EvmAddress.toChecksumHex(EvmAddress.fromPrivateKey(account.privateKey)),
                    "BIP-44 m/44'/60'/0'/0/0 address");
        } finally {
            account.clear();
            Arrays.fill(seed, (byte) 0);
        }

        String gen12 = WalletMnemonic.generate(12, wordlist);
        assertEq("12", String.valueOf(gen12.split(" ").length), "generate 12 words");
        assertTrue(WalletMnemonic.isValid(gen12, wordlist), "generated 12-word valid");

        String gen24 = WalletMnemonic.generate(24, wordlist);
        assertEq("24", String.valueOf(gen24.split(" ").length), "generate 24 words");
        assertTrue(WalletMnemonic.isValid(gen24, wordlist), "generated 24-word valid");
    }

    private static void testEip1559Signing() {
        byte[] privKey1 = new byte[32];
        privKey1[31] = 1;
        EvmTransaction tx = new EvmTransaction(
                EvmChains.BSC_TESTNET.chainId,
                0L,
                BigInteger.valueOf(1_500_000_000L),
                BigInteger.valueOf(30_000_000_000L),
                21_000L,
                EvmAddress.parseHex20("0x000000000000000000000000000000000000dEaD"),
                EvmTransaction.parseEtherToWei("0.01"),
                new byte[0]);
        assertEq("10000000000000000", EvmTransaction.parseEtherToWei("0.01").toString(), "parseEtherToWei");
        assertEq("0.01", EvmTransaction.formatWeiToEther(BigInteger.valueOf(10_000_000_000_000_000L)), "formatWeiToEther");

        byte[] signed1 = tx.sign(privKey1);
        byte[] signed2 = tx.sign(privKey1);
        assertTrue(signed1[0] == 0x02, "EIP-1559 type byte 0x02");
        assertEq(EvmAddress.toHex(signed1), EvmAddress.toHex(signed2), "deterministic RFC 6979 signing");

        Secp256k1.Signature sig = Secp256k1.sign(tx.signingHash(), privKey1);
        assertTrue(sig.s.compareTo(Secp256k1.HALF_N) <= 0, "low-S normalization");
        assertTrue(sig.recId == 0 || sig.recId == 1, "recId in {0,1}");

        // Mainnet signing MUST be rejected inside EvmTransaction.sign()
        for (long mainnetId : new long[]{1L, 56L}) {
            EvmTransaction mainnetTx = new EvmTransaction(
                    mainnetId,
                    0L,
                    BigInteger.valueOf(1_500_000_000L),
                    BigInteger.valueOf(30_000_000_000L),
                    21_000L,
                    EvmAddress.parseHex20("0x000000000000000000000000000000000000dEaD"),
                    EvmTransaction.parseEtherToWei("0.01"),
                    new byte[0]);
            boolean threw = false;
            try {
                mainnetTx.sign(privKey1);
            } catch (SecurityException expected) {
                threw = true;
            }
            assertTrue(threw, "sign() rejects mainnet chainId " + mainnetId);
        }
    }

    private static void testChains() {
        assertEq("5", String.valueOf(EvmChains.ALL.size()), "5 EVM chains");
        assertEq("Ethereum", EvmChains.byChainId(1L).name, "chain 1");
        assertEq("Polygon", EvmChains.byChainId(137L).name, "chain 137");
        assertEq("Arbitrum One", EvmChains.byChainId(42161L).name, "chain 42161");
        assertEq("Base", EvmChains.byChainId(8453L).name, "chain 8453");
        assertEq("BNB Smart Chain", EvmChains.byChainId(56L).name, "chain 56");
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
}
