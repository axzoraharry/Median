// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Median Browser contributors

package com.xinyv.median.wallet;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Encrypted on-device storage for the wallet BIP-39 mnemonic, backed by Android Keystore AES-GCM.
 * Requires device PIN/pattern/password or biometric authentication for every encrypt/decrypt window.
 * Never logs mnemonics or private keys; callers must wipe returned byte[] buffers.
 */
public final class WalletVault {
    private static final String KEY_ALIAS = "median_crypto_wallet_v2_auth";
    private static final int AUTH_VALIDITY_SECONDS = 15;
    private static final String PREFS = "median_wallet";
    private static final String KEY_CIPHERTEXT = "mnemonic_ciphertext";
    private static final String KEY_IV = "mnemonic_iv";
    private static final String KEY_ADDRESS = "primary_address";
    private static final String KEY_CHAIN_ID = "selected_chain_id";

    private final SharedPreferences prefs;

    public WalletVault(Context context) {
        this.prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public boolean hasWallet() {
        return prefs.contains(KEY_CIPHERTEXT) && prefs.contains(KEY_IV) && prefs.contains(KEY_ADDRESS);
    }

    public String getPrimaryAddress() {
        return prefs.getString(KEY_ADDRESS, null);
    }

    public long getSelectedChainId() {
        return prefs.getLong(KEY_CHAIN_ID, EvmChains.BSC_TESTNET.chainId);
    }

    public void setSelectedChainId(long chainId) {
        if (!EvmChains.isTestnet(chainId)) {
            throw new IllegalArgumentException("Only testnet chainIds allowed: " + chainId);
        }
        prefs.edit().putLong(KEY_CHAIN_ID, chainId).apply();
    }

    /** Encrypts and persists the mnemonic along with its derived m/44'/60'/0'/0/0 address. */
    public void saveMnemonic(String mnemonic, String primaryAddress) throws Exception {
        if (!EvmAddress.isValid(primaryAddress)) {
            throw new IllegalArgumentException("Invalid Ethereum address");
        }
        byte[] plain = mnemonic.getBytes(StandardCharsets.UTF_8);
        try {
            SecretKey key = getOrCreateKey();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key);
            byte[] iv = cipher.getIV();
            byte[] ciphertext = cipher.doFinal(plain);
            boolean ok = prefs.edit()
                    .putString(KEY_CIPHERTEXT, Base64.encodeToString(ciphertext, Base64.NO_WRAP))
                    .putString(KEY_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
                    .putString(KEY_ADDRESS, EvmAddress.toChecksumHex(primaryAddress))
                    .commit();
            if (!ok) {
                throw new IllegalStateException("Failed to persist encrypted wallet");
            }
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    /** Decrypts and returns the stored mnemonic. Requires recent device authentication. */
    public String loadMnemonic() throws Exception {
        String ctB64 = prefs.getString(KEY_CIPHERTEXT, null);
        String ivB64 = prefs.getString(KEY_IV, null);
        if (ctB64 == null || ivB64 == null) {
            throw new IllegalStateException("No wallet stored");
        }
        SecretKey key = getExistingKey();
        if (key == null) {
            throw new IllegalStateException("Wallet Keystore key is missing or invalidated. Delete and re-import the wallet.");
        }
        byte[] ciphertext = Base64.decode(ctB64, Base64.NO_WRAP);
        byte[] iv = Base64.decode(ivB64, Base64.NO_WRAP);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
        byte[] plain = cipher.doFinal(ciphertext);
        try {
            return new String(plain, StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    /** Derives the primary private key (m/44'/60'/0'/0/0). Caller MUST call Arrays.fill(key, (byte)0). */
    public byte[] derivePrimaryPrivateKey() throws Exception {
        String mnemonic = loadMnemonic();
        byte[] seed = WalletMnemonic.toSeed(mnemonic, "");
        Bip32Key account = null;
        try {
            account = Bip32Key.deriveEthereumAccount(seed, 0);
            return account.privateKey.clone();
        } finally {
            Arrays.fill(seed, (byte) 0);
            if (account != null) account.clear();
        }
    }

    public void deleteWallet() {
        prefs.edit()
                .remove(KEY_CIPHERTEXT)
                .remove(KEY_IV)
                .remove(KEY_ADDRESS)
                .commit();
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS);
            }
        } catch (Exception ignored) {
            // Best-effort keystore cleanup.
        }
    }

    private SecretKey getExistingKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (!ks.containsAlias(KEY_ALIAS)) {
            return null;
        }
        return (SecretKey) ks.getKey(KEY_ALIAS, null);
    }

    private SecretKey getOrCreateKey() throws Exception {
        SecretKey existing = getExistingKey();
        if (existing != null) {
            return existing;
        }
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true);
        if (Build.VERSION.SDK_INT >= 30) {
            builder.setUserAuthenticationParameters(
                    AUTH_VALIDITY_SECONDS,
                    KeyProperties.AUTH_BIOMETRIC_STRONG | KeyProperties.AUTH_DEVICE_CREDENTIAL);
        } else {
            builder.setUserAuthenticationValidityDurationSeconds(AUTH_VALIDITY_SECONDS);
        }
        kg.init(builder.build());
        return kg.generateKey();
    }
}
