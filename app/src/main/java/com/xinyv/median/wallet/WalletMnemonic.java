// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Median Browser contributors

package com.xinyv.median.wallet;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.text.Normalizer;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * BIP-39 mnemonic generation, checksum verification, and PBKDF2-HMAC-SHA512 seed derivation.
 * Uses the standard 2048-word English wordlist loaded from assets/bip39_english.txt.
 */
public final class WalletMnemonic {
    private static final int WORDLIST_SIZE = 2048;
    private static final int PBKDF2_ITERATIONS = 2048;
    private static final int SEED_BITS = 512;

    private WalletMnemonic() {}

    /** Generates a 12-word (128-bit entropy) or 24-word (256-bit entropy) BIP-39 mnemonic. */
    public static String generate(int wordCount, List<String> wordlist) {
        if (wordCount != 12 && wordCount != 24) {
            throw new IllegalArgumentException("Only 12-word or 24-word mnemonics are supported");
        }
        int entropyBytes = (wordCount == 12) ? 16 : 32;
        byte[] entropy = new byte[entropyBytes];
        new SecureRandom().nextBytes(entropy);
        try {
            return fromEntropy(entropy, wordlist);
        } finally {
            Arrays.fill(entropy, (byte) 0);
        }
    }

    public static String fromEntropy(byte[] entropy, List<String> wordlist) {
        requireWordlist(wordlist);
        if (entropy == null || (entropy.length != 16 && entropy.length != 20
                && entropy.length != 24 && entropy.length != 28 && entropy.length != 32)) {
            throw new IllegalArgumentException("Invalid entropy length");
        }
        byte[] hash = sha256(entropy);
        int checksumBits = entropy.length * 8 / 32;
        int totalBits = entropy.length * 8 + checksumBits;
        int wordCount = totalBits / 11;

        StringBuilder phrase = new StringBuilder();
        for (int i = 0; i < wordCount; i++) {
            int index = 0;
            for (int b = 0; b < 11; b++) {
                int bitPos = i * 11 + b;
                int bit;
                if (bitPos < entropy.length * 8) {
                    bit = (entropy[bitPos / 8] >>> (7 - (bitPos % 8))) & 1;
                } else {
                    int csPos = bitPos - entropy.length * 8;
                    bit = (hash[csPos / 8] >>> (7 - (csPos % 8))) & 1;
                }
                index = (index << 1) | bit;
            }
            if (i > 0) phrase.append(' ');
            phrase.append(wordlist.get(index));
        }
        return phrase.toString();
    }

    public static String normalize(String mnemonic) {
        if (mnemonic == null) return "";
        String nfkd = Normalizer.normalize(mnemonic.trim().toLowerCase(Locale.US), Normalizer.Form.NFKD);
        return nfkd.replaceAll("\\s+", " ");
    }

    public static boolean isValid(String mnemonic, List<String> wordlist) {
        if (wordlist == null || wordlist.size() != WORDLIST_SIZE) return false;
        String norm = normalize(mnemonic);
        if (norm.isEmpty()) return false;
        String[] words = norm.split(" ");
        if (words.length != 12 && words.length != 15 && words.length != 18
                && words.length != 21 && words.length != 24) {
            return false;
        }
        Map<String, Integer> indexMap = new HashMap<>(WORDLIST_SIZE * 2);
        for (int i = 0; i < WORDLIST_SIZE; i++) {
            indexMap.put(wordlist.get(i), i);
        }

        int totalBits = words.length * 11;
        int checksumBits = totalBits / 33;
        int entropyBits = totalBits - checksumBits;
        byte[] entropy = new byte[entropyBits / 8];
        int checksum = 0;
        try {
            for (int i = 0; i < words.length; i++) {
                Integer idx = indexMap.get(words[i]);
                if (idx == null) return false;
                for (int b = 0; b < 11; b++) {
                    int bitPos = i * 11 + b;
                    int bit = (idx >>> (10 - b)) & 1;
                    if (bitPos < entropyBits) {
                        if (bit == 1) {
                            entropy[bitPos / 8] |= (byte) (1 << (7 - (bitPos % 8)));
                        }
                    } else {
                        checksum = (checksum << 1) | bit;
                    }
                }
            }

            byte[] hash = sha256(entropy);
            int expectedChecksum = (hash[0] & 0xFF) >>> (8 - checksumBits);
            return checksum == expectedChecksum;
        } finally {
            Arrays.fill(entropy, (byte) 0);
        }
    }

    /** Derives the 64-byte BIP-39 seed from a mnemonic and optional passphrase. */
    public static byte[] toSeed(String mnemonic, String passphrase) {
        String normMnemonic = normalize(mnemonic);
        String normPass = passphrase == null
                ? "" : Normalizer.normalize(passphrase, Normalizer.Form.NFKD);
        char[] password = normMnemonic.toCharArray();
        byte[] salt = ("mnemonic" + normPass).getBytes(StandardCharsets.UTF_8);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512");
            PBEKeySpec spec = new PBEKeySpec(password, salt, PBKDF2_ITERATIONS, SEED_BITS);
            try {
                return skf.generateSecret(spec).getEncoded();
            } finally {
                spec.clearPassword();
            }
        } catch (Exception e) {
            throw new IllegalStateException("PBKDF2WithHmacSHA512 unavailable", e);
        } finally {
            Arrays.fill(password, '\0');
            Arrays.fill(salt, (byte) 0);
        }
    }

    private static void requireWordlist(List<String> wordlist) {
        if (wordlist == null || wordlist.size() != WORDLIST_SIZE) {
            throw new IllegalArgumentException("BIP-39 wordlist must contain exactly 2048 words");
        }
    }

    private static byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
