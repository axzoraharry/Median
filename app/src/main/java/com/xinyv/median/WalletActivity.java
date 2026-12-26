// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Median Browser contributors

package com.xinyv.median;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import com.xinyv.median.wallet.Bip32Key;
import com.xinyv.median.wallet.EvmAddress;
import com.xinyv.median.wallet.EvmChains;
import com.xinyv.median.wallet.EvmRpcClient;
import com.xinyv.median.wallet.EvmTransaction;
import com.xinyv.median.wallet.HappyPaisaReader;
import com.xinyv.median.wallet.WalletMnemonic;
import com.xinyv.median.wallet.WalletVault;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Built-in wallet UI for Median Browser.
 *
 * Security boundaries:
 * - FLAG_SECURE enabled on the Activity window AND every recovery-phrase dialog window.
 * - Default tab ("Happy Paisa") is strictly READ-ONLY on BSC mainnet (chainId 56).
 * - Testnets tab supports BSC Testnet (97) and Ethereum Sepolia (11155111) only.
 * - Keystore key requires device PIN/pattern/password or biometric auth for every encrypt/decrypt window.
 * - Auth prompts happen immediately before Keystore access (never before typing or slow RPC calls).
 * - Signing and sending are restricted to testnets and enforced in core
 *   (EvmTransaction.sign and EvmRpcClient.sendRawTransaction).
 * - Every RPC verifies eth_chainId before its responses are trusted.
 */
public final class WalletActivity extends Activity {
    private static final int REQ_DEVICE_AUTH = 4001;
    private static final String STATE_PENDING_AUTH_KIND = "pending_auth_kind";
    private static final long TRANSFER_GAS_LIMIT = 21_000L;
    private static final BigInteger DEFAULT_PRIORITY_FEE_WEI = BigInteger.valueOf(1_000_000_000L);

    private boolean dark;
    private int bgColor;
    private int cardColor;
    private int cardStrokeColor;
    private int textPrimary;
    private int textSecondary;
    private int accentColor;
    private int accentSoftColor;
    private int greenColor;
    private int greenSoftColor;
    private int amberColor;
    private int amberSoftColor;
    private int dangerColor;
    private int dangerSoftColor;

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private WalletVault vault;
    private Runnable pendingAuthAction;
    private String pendingAuthKind;
    private EvmChains.Chain selectedTestnet = EvmChains.BSC_TESTNET;
    private volatile boolean shuttingDown;

    // Tabs
    private TextView tabHp;
    private TextView tabTestnet;
    private LinearLayout hpContainer;
    private LinearLayout testnetContainer;

    // Happy Paisa read-only views
    private EditText hpAddressInput;
    private ProgressBar hpProgress;
    private Button hpCheckButton;
    private LinearLayout hpResultCard;
    private TextView hpErrorText;
    private TextView hpVerifiedBadge;
    private TextView hpBalanceValue;
    private TextView hpDecimalsValue;
    private TextView hpRawValue;
    private TextView bnbBalanceValue;
    private TextView bnbWeiValue;

    // Testnet lab views
    private TextView testnetBadge;
    private TextView testnetChipBsc;
    private TextView testnetChipSepolia;
    private TextView testnetStatusText;
    private TextView testnetAddressText;
    private TextView testnetBalanceText;
    private Button testnetCreateButton;
    private Button testnetImportButton;
    private Button testnetRefreshButton;
    private Button testnetRevealButton;
    private Button testnetDeleteButton;
    private ProgressBar testnetProgress;
    private TextView testnetSendTitle;
    private EditText testnetToInput;
    private EditText testnetAmountInput;
    private Button testnetSendButton;
    private TextView testnetTxResultText;

    private static final class PreparedTx {
        final EvmChains.Chain chain;
        final String to;
        final String amountDisplay;
        final BigInteger valueWei;
        final long nonce;
        final BigInteger priorityFee;
        final BigInteger maxFee;
        final BigInteger maxTotalWei;

        PreparedTx(EvmChains.Chain chain, String to, String amountDisplay, BigInteger valueWei,
                   long nonce, BigInteger priorityFee, BigInteger maxFee) {
            this.chain = chain;
            this.to = to;
            this.amountDisplay = amountDisplay;
            this.valueWei = valueWei;
            this.nonce = nonce;
            this.priorityFee = priorityFee;
            this.maxFee = maxFee;
            this.maxTotalWei = valueWei.add(maxFee.multiply(BigInteger.valueOf(TRANSFER_GAS_LIMIT)));
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE);

        dark = (getResources().getConfiguration().uiMode
                & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        initPalette();

        if (savedInstanceState != null) {
            pendingAuthKind = savedInstanceState.getString(STATE_PENDING_AUTH_KIND, null);
        }

        vault = new WalletVault(this);
        EvmChains.Chain savedChain = EvmChains.byChainId(vault.getSelectedChainId());
        if (savedChain != null && EvmChains.isTestnet(savedChain.chainId)) {
            selectedTestnet = savedChain;
        }
        setContentView(buildContent());
        selectTab(true);
        selectTestnetChain(selectedTestnet);
        refreshTestnetSummary();
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        if (pendingAuthKind != null) {
            outState.putString(STATE_PENDING_AUTH_KIND, pendingAuthKind);
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_DEVICE_AUTH) {
            Runnable action = pendingAuthAction;
            String kind = pendingAuthKind;
            pendingAuthAction = null;
            pendingAuthKind = null;
            if (resultCode == RESULT_OK) {
                if (action != null) {
                    action.run();
                } else if (kind != null) {
                    toast("Authenticated, but screen reloaded — please tap " + kind + " again");
                }
            } else {
                toast("Device authentication canceled");
            }
        }
    }

    private void requireDeviceAuth(String kind, String title, String description, Runnable onAuthenticated) {
        KeyguardManager km = (KeyguardManager) getSystemService(Context.KEYGUARD_SERVICE);
        if (km == null || !km.isDeviceSecure()) {
            toast("Set a device PIN, pattern, password, or biometric lock first");
            return;
        }
        @SuppressWarnings("deprecation")
        Intent intent = km.createConfirmDeviceCredentialIntent(title, description);
        if (intent == null) {
            toast("Unable to open device authentication");
            return;
        }
        pendingAuthKind = kind;
        pendingAuthAction = onAuthenticated;
        try {
            startActivityForResult(intent, REQ_DEVICE_AUTH);
        } catch (ActivityNotFoundException e) {
            pendingAuthKind = null;
            pendingAuthAction = null;
            toast("No authentication screen available");
        }
    }

    @Override
    protected void onDestroy() {
        shuttingDown = true;
        pendingAuthAction = null;
        executor.shutdownNow();
        super.onDestroy();
    }

    private boolean isUiDead() {
        return shuttingDown || isFinishing() || isDestroyed();
    }

    private void postUi(Runnable r) {
        mainHandler.post(() -> {
            if (!isUiDead()) {
                r.run();
            }
        });
    }

    private AlertDialog.Builder themedDialog() {
        return new AlertDialog.Builder(this,
                dark ? R.style.MedianAlertDialogDark : R.style.MedianAlertDialogLight);
    }

    private void showSecureDialog(AlertDialog.Builder builder) {
        AlertDialog dialog = builder.create();
        Window window = dialog.getWindow();
        if (window != null) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }
        dialog.show();
    }

    private void initPalette() {
        if (dark) {
            bgColor = Color.parseColor("#0B0F17");
            cardColor = Color.parseColor("#131A26");
            cardStrokeColor = Color.parseColor("#222E42");
            textPrimary = Color.parseColor("#F1F5F9");
            textSecondary = Color.parseColor("#94A3B8");
            accentColor = Color.parseColor("#3B82F6");
            accentSoftColor = Color.parseColor("#1A2942");
            greenColor = Color.parseColor("#34D399");
            greenSoftColor = Color.parseColor("#102A24");
            amberColor = Color.parseColor("#FBBF24");
            amberSoftColor = Color.parseColor("#2E2311");
            dangerColor = Color.parseColor("#F87171");
            dangerSoftColor = Color.parseColor("#2F1619");
        } else {
            bgColor = Color.parseColor("#F4F6FA");
            cardColor = Color.parseColor("#FFFFFF");
            cardStrokeColor = Color.parseColor("#E2E8F0");
            textPrimary = Color.parseColor("#0F172A");
            textSecondary = Color.parseColor("#64748B");
            accentColor = Color.parseColor("#2563EB");
            accentSoftColor = Color.parseColor("#E8F0FE");
            greenColor = Color.parseColor("#059669");
            greenSoftColor = Color.parseColor("#E6F7F0");
            amberColor = Color.parseColor("#B45309");
            amberSoftColor = Color.parseColor("#FEF3C7");
            dangerColor = Color.parseColor("#DC2626");
            dangerSoftColor = Color.parseColor("#FEE2E2");
        }
    }

    private View buildContent() {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(bgColor);
        scroll.setFillViewport(true);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(16), dp(20), dp(16), dp(32));
        scroll.addView(root);

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(0, 0, 0, dp(16));

        TextView back = new TextView(this);
        back.setText("←");
        back.setTextSize(TypedValue.COMPLEX_UNIT_SP, 22);
        back.setTextColor(textPrimary);
        back.setGravity(Gravity.CENTER);
        back.setBackground(rounded(cardColor, cardStrokeColor, 14, 1));
        back.setOnClickListener(v -> finish());
        LinearLayout.LayoutParams backLp = new LinearLayout.LayoutParams(dp(42), dp(42));
        backLp.rightMargin = dp(12);
        header.addView(back, backLp);

        LinearLayout titleWrap = new LinearLayout(this);
        titleWrap.setOrientation(LinearLayout.VERTICAL);
        titleWrap.addView(makeText("Median Wallet", 20, true, textPrimary));
        titleWrap.addView(makeText("Happy Paisa (Read-Only) · Testnet Lab", 12, false, textSecondary));
        header.addView(titleWrap, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        root.addView(header);

        LinearLayout tabBar = new LinearLayout(this);
        tabBar.setOrientation(LinearLayout.HORIZONTAL);
        tabBar.setPadding(dp(4), dp(4), dp(4), dp(4));
        tabBar.setBackground(rounded(cardColor, cardStrokeColor, 16, 1));
        LinearLayout.LayoutParams tabBarLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        tabBarLp.bottomMargin = dp(16);

        tabHp = new TextView(this);
        tabHp.setText("Happy Paisa");
        tabHp.setGravity(Gravity.CENTER);
        tabHp.setPadding(dp(8), dp(10), dp(8), dp(10));
        tabHp.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        tabHp.setTypeface(Typeface.DEFAULT_BOLD);
        tabHp.setOnClickListener(v -> selectTab(true));

        tabTestnet = new TextView(this);
        tabTestnet.setText("Testnets");
        tabTestnet.setGravity(Gravity.CENTER);
        tabTestnet.setPadding(dp(8), dp(10), dp(8), dp(10));
        tabTestnet.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        tabTestnet.setTypeface(Typeface.DEFAULT_BOLD);
        tabTestnet.setOnClickListener(v -> selectTab(false));

        tabBar.addView(tabHp, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        tabBar.addView(tabTestnet, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        root.addView(tabBar, tabBarLp);

        hpContainer = buildHappyPaisaTab();
        testnetContainer = buildTestnetTab();
        root.addView(hpContainer);
        root.addView(testnetContainer);
        return scroll;
    }

    private LinearLayout buildHappyPaisaTab() {
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);

        LinearLayout banner = makeCard();
        banner.setBackground(rounded(greenSoftColor, greenColor, 16, 1));
        TextView badge = makeText("BSC MAINNET · CHAIN 56 · READ-ONLY", 11, true, greenColor);
        badge.setLetterSpacing(0.06f);
        TextView notice = makeText(
                "No private keys, seed phrases, or signing on mainnet. Balances and decimals are verified directly from chain 56.",
                13, false, textPrimary);
        notice.setPadding(0, dp(4), 0, 0);
        banner.addView(badge);
        banner.addView(notice);
        col.addView(banner, cardParams(14));

        LinearLayout lookupCard = makeCard();
        lookupCard.addView(makeText("Paste BSC Address", 14, true, textPrimary));
        TextView contractNote = makeText(
                "HP contract: " + HappyPaisaReader.HP_CONTRACT, 11, false, textSecondary);
        contractNote.setPadding(0, dp(2), 0, dp(10));
        contractNote.setOnClickListener(v -> copyText("HP contract", HappyPaisaReader.HP_CONTRACT));
        lookupCard.addView(contractNote);

        hpAddressInput = new EditText(this);
        hpAddressInput.setHint("0x...");
        hpAddressInput.setHintTextColor(textSecondary);
        hpAddressInput.setTextColor(textPrimary);
        hpAddressInput.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        hpAddressInput.setSingleLine(true);
        hpAddressInput.setInputType(InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        hpAddressInput.setPadding(dp(12), dp(12), dp(12), dp(12));
        hpAddressInput.setBackground(rounded(bgColor, cardStrokeColor, 12, 1));
        lookupCard.addView(hpAddressInput, matchWrap(10));

        LinearLayout actionRow = new LinearLayout(this);
        actionRow.setOrientation(LinearLayout.HORIZONTAL);

        Button pasteBtn = makeSecondaryButton("Paste");
        pasteBtn.setOnClickListener(v -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null && cm.hasPrimaryClip() && cm.getPrimaryClip() != null
                    && cm.getPrimaryClip().getItemCount() > 0) {
                CharSequence txt = cm.getPrimaryClip().getItemAt(0).coerceToText(this);
                hpAddressInput.setText(txt.toString().trim());
            } else {
                toast("Clipboard is empty");
            }
        });
        LinearLayout.LayoutParams pasteLp = new LinearLayout.LayoutParams(0, dp(46), 1f);
        pasteLp.rightMargin = dp(8);
        actionRow.addView(pasteBtn, pasteLp);

        hpCheckButton = makePrimaryButton("Check Balance");
        hpCheckButton.setOnClickListener(v -> fetchHappyPaisa());
        actionRow.addView(hpCheckButton, new LinearLayout.LayoutParams(0, dp(46), 1.6f));
        lookupCard.addView(actionRow, matchWrap(8));

        hpProgress = new ProgressBar(this);
        hpProgress.setVisibility(View.GONE);
        LinearLayout.LayoutParams progLp = new LinearLayout.LayoutParams(dp(28), dp(28));
        progLp.gravity = Gravity.CENTER_HORIZONTAL;
        progLp.topMargin = dp(8);
        lookupCard.addView(hpProgress, progLp);

        hpErrorText = makeText("", 13, false, dangerColor);
        hpErrorText.setBackground(rounded(dangerSoftColor, dangerColor, 12, 1));
        hpErrorText.setPadding(dp(12), dp(10), dp(12), dp(10));
        hpErrorText.setVisibility(View.GONE);
        lookupCard.addView(hpErrorText, matchWrapTop(10));

        col.addView(lookupCard, cardParams(14));

        hpResultCard = new LinearLayout(this);
        hpResultCard.setOrientation(LinearLayout.VERTICAL);
        hpResultCard.setVisibility(View.GONE);

        hpVerifiedBadge = makeText("✓ eth_chainId verified: 56 (BSC Mainnet)", 12, true, greenColor);
        hpVerifiedBadge.setPadding(dp(12), dp(8), dp(12), dp(8));
        hpVerifiedBadge.setBackground(rounded(greenSoftColor, greenColor, 12, 1));
        hpResultCard.addView(hpVerifiedBadge, matchWrap(12));

        LinearLayout hpCard = makeCard();
        hpCard.addView(makeText("HAPPY PAISA (HP)", 12, true, textSecondary));
        hpBalanceValue = makeText("0 HP", 28, true, textPrimary);
        hpBalanceValue.setPadding(0, dp(4), 0, dp(8));
        hpCard.addView(hpBalanceValue);

        hpDecimalsValue = makeText("Decimals (from contract): —", 12, true, accentColor);
        hpDecimalsValue.setPadding(dp(10), dp(4), dp(10), dp(4));
        hpDecimalsValue.setBackground(rounded(accentSoftColor, accentColor, 10, 1));
        hpCard.addView(hpDecimalsValue, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        hpRawValue = makeText("Raw uint256: —", 12, false, textSecondary);
        hpRawValue.setTypeface(Typeface.MONOSPACE);
        hpRawValue.setPadding(0, dp(8), 0, 0);
        hpCard.addView(hpRawValue);
        hpResultCard.addView(hpCard, cardParams(12));

        LinearLayout bnbCard = makeCard();
        bnbCard.addView(makeText("NATIVE BNB", 12, true, textSecondary));
        bnbBalanceValue = makeText("0 BNB", 24, true, textPrimary);
        bnbBalanceValue.setPadding(0, dp(4), 0, dp(6));
        bnbCard.addView(bnbBalanceValue);
        bnbWeiValue = makeText("Raw wei: —", 12, false, textSecondary);
        bnbWeiValue.setTypeface(Typeface.MONOSPACE);
        bnbCard.addView(bnbWeiValue);
        hpResultCard.addView(bnbCard, cardParams(12));

        col.addView(hpResultCard);
        return col;
    }

    private LinearLayout buildTestnetTab() {
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);

        LinearLayout banner = makeCard();
        banner.setBackground(rounded(amberSoftColor, amberColor, 16, 1));
        testnetBadge = makeText("BSC TESTNET · CHAIN 97 · TEST TOKENS ONLY", 11, true, amberColor);
        testnetBadge.setLetterSpacing(0.06f);
        TextView notice = makeText(
                "Keystore key requires device PIN or biometrics. Mainnet signing and broadcast are rejected in code.",
                13, false, textPrimary);
        notice.setPadding(0, dp(4), 0, 0);
        banner.addView(testnetBadge);
        banner.addView(notice);
        col.addView(banner, cardParams(14));

        LinearLayout chainRow = new LinearLayout(this);
        chainRow.setOrientation(LinearLayout.HORIZONTAL);
        chainRow.setPadding(dp(4), dp(4), dp(4), dp(4));
        chainRow.setBackground(rounded(cardColor, cardStrokeColor, 14, 1));
        testnetChipBsc = new TextView(this);
        testnetChipBsc.setText("BSC Testnet (97)");
        testnetChipBsc.setGravity(Gravity.CENTER);
        testnetChipBsc.setPadding(dp(8), dp(8), dp(8), dp(8));
        testnetChipBsc.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        testnetChipBsc.setTypeface(Typeface.DEFAULT_BOLD);
        testnetChipBsc.setOnClickListener(v -> selectTestnetChain(EvmChains.BSC_TESTNET));

        testnetChipSepolia = new TextView(this);
        testnetChipSepolia.setText("Sepolia (11155111)");
        testnetChipSepolia.setGravity(Gravity.CENTER);
        testnetChipSepolia.setPadding(dp(8), dp(8), dp(8), dp(8));
        testnetChipSepolia.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        testnetChipSepolia.setTypeface(Typeface.DEFAULT_BOLD);
        testnetChipSepolia.setOnClickListener(v -> selectTestnetChain(EvmChains.SEPOLIA));

        chainRow.addView(testnetChipBsc, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        chainRow.addView(testnetChipSepolia, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        col.addView(chainRow, cardParams(14));

        LinearLayout walletCard = makeCard();
        walletCard.addView(makeText("Testnet Wallet", 15, true, textPrimary));
        testnetStatusText = makeText("Checking vault…", 13, false, textSecondary);
        testnetStatusText.setPadding(0, dp(4), 0, dp(8));
        walletCard.addView(testnetStatusText);

        testnetAddressText = makeText("", 12, false, textPrimary);
        testnetAddressText.setTypeface(Typeface.MONOSPACE);
        testnetAddressText.setPadding(dp(10), dp(8), dp(10), dp(8));
        testnetAddressText.setBackground(rounded(bgColor, cardStrokeColor, 10, 1));
        testnetAddressText.setVisibility(View.GONE);
        testnetAddressText.setOnClickListener(v -> {
            String addr = vault.getPrimaryAddress();
            if (addr != null) copyText("Testnet address", addr);
        });
        walletCard.addView(testnetAddressText, matchWrap(8));

        testnetBalanceText = makeText("", 18, true, textPrimary);
        testnetBalanceText.setVisibility(View.GONE);
        walletCard.addView(testnetBalanceText, matchWrap(10));

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        testnetCreateButton = makePrimaryButton("Create Wallet");
        testnetCreateButton.setOnClickListener(v -> confirmOverwriteThen(() ->
                requireDeviceAuth(
                        "Create Wallet",
                        "Create Testnet Wallet",
                        "Authenticate to create your encrypted testnet wallet key.",
                        this::createTestnetWallet)));
        LinearLayout.LayoutParams cLp = new LinearLayout.LayoutParams(0, dp(44), 1f);
        cLp.rightMargin = dp(8);
        btnRow.addView(testnetCreateButton, cLp);

        testnetImportButton = makeSecondaryButton("Import");
        testnetImportButton.setOnClickListener(v -> confirmOverwriteThen(this::promptImportMnemonic));
        btnRow.addView(testnetImportButton, new LinearLayout.LayoutParams(0, dp(44), 1f));
        walletCard.addView(btnRow, matchWrap(8));

        LinearLayout utilRow = new LinearLayout(this);
        utilRow.setOrientation(LinearLayout.HORIZONTAL);
        testnetRefreshButton = makeSecondaryButton("Refresh tBNB");
        testnetRefreshButton.setOnClickListener(v -> refreshTestnetBalance());
        LinearLayout.LayoutParams rLp = new LinearLayout.LayoutParams(0, dp(42), 1f);
        rLp.rightMargin = dp(6);
        utilRow.addView(testnetRefreshButton, rLp);

        testnetRevealButton = makeSecondaryButton("Reveal");
        testnetRevealButton.setOnClickListener(v -> revealPhraseWithAuth());
        LinearLayout.LayoutParams revLp = new LinearLayout.LayoutParams(0, dp(42), 0.9f);
        revLp.rightMargin = dp(6);
        utilRow.addView(testnetRevealButton, revLp);

        testnetDeleteButton = makeSecondaryButton("Delete");
        testnetDeleteButton.setTextColor(dangerColor);
        testnetDeleteButton.setOnClickListener(v -> confirmDeleteWallet());
        utilRow.addView(testnetDeleteButton, new LinearLayout.LayoutParams(0, dp(42), 0.8f));
        walletCard.addView(utilRow, matchWrap(4));

        testnetProgress = new ProgressBar(this);
        testnetProgress.setVisibility(View.GONE);
        LinearLayout.LayoutParams tpLp = new LinearLayout.LayoutParams(dp(26), dp(26));
        tpLp.gravity = Gravity.CENTER_HORIZONTAL;
        tpLp.topMargin = dp(8);
        walletCard.addView(testnetProgress, tpLp);

        col.addView(walletCard, cardParams(14));

        LinearLayout sendCard = makeCard();
        testnetSendTitle = makeText("Send tBNB (BSC Testnet Only)", 15, true, textPrimary);
        sendCard.addView(testnetSendTitle);
        TextView sendSub = makeText(
                "Uses EvmChains.requireTestnetForSend() inside both signing and broadcast, plus device PIN/biometric auth.",
                12, false, textSecondary);
        sendSub.setPadding(0, dp(2), 0, dp(10));
        sendCard.addView(sendSub);

        testnetToInput = new EditText(this);
        testnetToInput.setHint("Recipient 0x...");
        testnetToInput.setHintTextColor(textSecondary);
        testnetToInput.setTextColor(textPrimary);
        testnetToInput.setSingleLine(true);
        testnetToInput.setInputType(InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        testnetToInput.setPadding(dp(12), dp(12), dp(12), dp(12));
        testnetToInput.setBackground(rounded(bgColor, cardStrokeColor, 12, 1));
        sendCard.addView(testnetToInput, matchWrap(8));

        testnetAmountInput = new EditText(this);
        testnetAmountInput.setHint("Amount (e.g. 0.001)");
        testnetAmountInput.setHintTextColor(textSecondary);
        testnetAmountInput.setTextColor(textPrimary);
        testnetAmountInput.setSingleLine(true);
        testnetAmountInput.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_FLAG_DECIMAL);
        testnetAmountInput.setPadding(dp(12), dp(12), dp(12), dp(12));
        testnetAmountInput.setBackground(rounded(bgColor, cardStrokeColor, 12, 1));
        sendCard.addView(testnetAmountInput, matchWrap(12));

        testnetSendButton = makePrimaryButton("Review & Send");
        testnetSendButton.setOnClickListener(v -> prepareTestnetSend());
        sendCard.addView(testnetSendButton, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(46)));

        testnetTxResultText = makeText("", 12, false, textPrimary);
        testnetTxResultText.setTypeface(Typeface.MONOSPACE);
        testnetTxResultText.setPadding(dp(10), dp(8), dp(10), dp(8));
        testnetTxResultText.setBackground(rounded(bgColor, cardStrokeColor, 10, 1));
        testnetTxResultText.setVisibility(View.GONE);
        sendCard.addView(testnetTxResultText, matchWrapTop(10));

        col.addView(sendCard, cardParams(14));
        return col;
    }

    private void setTestnetControlsEnabled(boolean enabled) {
        testnetCreateButton.setEnabled(enabled);
        testnetImportButton.setEnabled(enabled);
        testnetRefreshButton.setEnabled(enabled);
        testnetRevealButton.setEnabled(enabled);
        testnetDeleteButton.setEnabled(enabled);
        testnetSendButton.setEnabled(enabled);
        testnetProgress.setVisibility(enabled ? View.GONE : View.VISIBLE);
    }

    private void confirmOverwriteThen(Runnable action) {
        if (!vault.hasWallet()) {
            action.run();
            return;
        }
        themedDialog()
                .setTitle("Replace existing wallet?")
                .setMessage("A testnet wallet is already stored. Replacing it deletes the current encrypted phrase from this device.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Replace", (d, w) -> action.run())
                .show();
    }

    private void selectTestnetChain(EvmChains.Chain chain) {
        if (chain == null || !EvmChains.isTestnet(chain.chainId)) return;
        selectedTestnet = chain;
        vault.setSelectedChainId(chain.chainId);
        boolean isBsc = chain.chainId == EvmChains.BSC_TESTNET.chainId;
        testnetChipBsc.setBackground(isBsc ? rounded(amberColor, amberColor, 10, 0) : null);
        testnetChipBsc.setTextColor(isBsc ? Color.BLACK : textSecondary);
        testnetChipSepolia.setBackground(!isBsc ? rounded(accentColor, accentColor, 10, 0) : null);
        testnetChipSepolia.setTextColor(!isBsc ? Color.WHITE : textSecondary);

        testnetBadge.setText(chain.name.toUpperCase() + " · CHAIN " + chain.chainId + " · TEST TOKENS ONLY");
        testnetRefreshButton.setText("Refresh " + chain.symbol);
        testnetSendTitle.setText("Send " + chain.symbol + " (" + chain.name + ")");
        testnetAmountInput.setHint("Amount in " + chain.symbol + " (e.g. 0.001)");
        testnetSendButton.setText("Review & Send " + chain.symbol);
        if (vault.hasWallet()) {
            testnetBalanceText.setText(chain.symbol + " balance: —");
        }
        testnetTxResultText.setVisibility(View.GONE);
    }

    private void selectTab(boolean showHp) {
        hpContainer.setVisibility(showHp ? View.VISIBLE : View.GONE);
        testnetContainer.setVisibility(showHp ? View.GONE : View.VISIBLE);

        if (showHp) {
            tabHp.setBackground(rounded(accentColor, accentColor, 12, 0));
            tabHp.setTextColor(Color.WHITE);
            tabTestnet.setBackground(null);
            tabTestnet.setTextColor(textSecondary);
        } else {
            tabTestnet.setBackground(rounded(amberColor, amberColor, 12, 0));
            tabTestnet.setTextColor(Color.BLACK);
            tabHp.setBackground(null);
            tabHp.setTextColor(textSecondary);
        }
    }

    private void fetchHappyPaisa() {
        String rawAddress = hpAddressInput.getText().toString().trim();
        hpErrorText.setVisibility(View.GONE);
        hpResultCard.setVisibility(View.GONE);
        hpProgress.setVisibility(View.VISIBLE);
        hpCheckButton.setEnabled(false);

        executor.execute(() -> {
            try {
                HappyPaisaReader reader = new HappyPaisaReader();
                HappyPaisaReader.Snapshot snap = reader.fetchBalances(rawAddress);
                postUi(() -> {
                    hpProgress.setVisibility(View.GONE);
                    hpCheckButton.setEnabled(true);
                    hpVerifiedBadge.setText("✓ eth_chainId verified: " + snap.chainId + " (BSC Mainnet)");
                    hpBalanceValue.setText(snap.hpBalanceFormatted + " HP");
                    hpDecimalsValue.setText("Decimals (from contract): " + snap.hpDecimals);
                    hpRawValue.setText("Raw uint256: " + snap.hpBalanceRaw.toString());
                    bnbBalanceValue.setText(snap.bnbBalanceFormatted + " BNB");
                    bnbWeiValue.setText("Raw wei: " + snap.bnbBalanceWei.toString());
                    hpResultCard.setVisibility(View.VISIBLE);
                });
            } catch (Exception e) {
                postUi(() -> {
                    hpProgress.setVisibility(View.GONE);
                    hpCheckButton.setEnabled(true);
                    hpErrorText.setText(safeMsg(e));
                    hpErrorText.setVisibility(View.VISIBLE);
                });
            }
        });
    }

    private void refreshTestnetSummary() {
        if (vault.hasWallet()) {
            String addr = vault.getPrimaryAddress();
            testnetStatusText.setText("Encrypted wallet ready (device auth required to reveal or sign)");
            testnetAddressText.setText(addr);
            testnetAddressText.setVisibility(View.VISIBLE);
            testnetBalanceText.setVisibility(View.VISIBLE);
            testnetBalanceText.setText(selectedTestnet.symbol + " balance: —");
        } else {
            testnetStatusText.setText("No testnet wallet yet. Create or import one for testnet testing.");
            testnetAddressText.setVisibility(View.GONE);
            testnetBalanceText.setVisibility(View.GONE);
        }
    }

    private void revealPhraseWithAuth() {
        if (!vault.hasWallet()) {
            toast("No testnet wallet stored");
            return;
        }
        requireDeviceAuth(
                "Reveal",
                "Reveal Recovery Phrase",
                "Authenticate with PIN or biometrics to view your testnet recovery phrase.",
                () -> {
                    setTestnetControlsEnabled(false);
                    executor.execute(() -> {
                        try {
                            String phrase = vault.loadMnemonic();
                            postUi(() -> {
                                setTestnetControlsEnabled(true);
                                showSecureDialog(themedDialog()
                                        .setTitle("Testnet Recovery Phrase")
                                        .setMessage(phrase)
                                        .setPositiveButton("Close", null));
                            });
                        } catch (Exception e) {
                            postUi(() -> {
                                setTestnetControlsEnabled(true);
                                toast("Reveal failed: " + safeMsg(e));
                            });
                        }
                    });
                });
    }

    private void createTestnetWallet() {
        setTestnetControlsEnabled(false);
        executor.execute(() -> {
            try {
                List<String> wordlist = loadWordlist();
                String mnemonic = WalletMnemonic.generate(12, wordlist);
                byte[] seed = WalletMnemonic.toSeed(mnemonic, "");
                Bip32Key account = null;
                String address;
                try {
                    account = Bip32Key.deriveEthereumAccount(seed, 0);
                    address = EvmAddress.toChecksumHex(EvmAddress.fromPrivateKey(account.privateKey));
                } finally {
                    Arrays.fill(seed, (byte) 0);
                    if (account != null) account.clear();
                }
                vault.saveMnemonic(mnemonic, address);
                postUi(() -> {
                    setTestnetControlsEnabled(true);
                    refreshTestnetSummary();
                    showSecureDialog(themedDialog()
                            .setTitle("Testnet Recovery Phrase")
                            .setMessage("Save this ONLY for testnet testing. Never send real mainnet funds here:\n\n" + mnemonic)
                            .setPositiveButton("I Saved It", null));
                });
            } catch (Exception e) {
                postUi(() -> {
                    setTestnetControlsEnabled(true);
                    toast("Create failed: " + safeMsg(e));
                });
            }
        });
    }

    private void promptImportMnemonic() {
        EditText input = new EditText(this);
        input.setHint("Enter 12 or 24 words (space separated)");
        input.setTextColor(textPrimary);
        input.setHintTextColor(textSecondary);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        showSecureDialog(themedDialog()
                .setTitle("Import Testnet Mnemonic")
                .setView(input)
                .setNegativeButton("Cancel", (d, w) -> input.getText().clear())
                .setPositiveButton("Next", (d, w) -> {
                    String phrase = input.getText().toString();
                    input.getText().clear();
                    validateThenImportMnemonic(phrase);
                }));
    }

    private void validateThenImportMnemonic(String rawPhrase) {
        setTestnetControlsEnabled(false);
        executor.execute(() -> {
            try {
                List<String> wordlist = loadWordlist();
                if (!WalletMnemonic.isValid(rawPhrase, wordlist)) {
                    throw new IllegalArgumentException("Invalid BIP-39 mnemonic checksum");
                }
                String normalized = WalletMnemonic.normalize(rawPhrase);
                byte[] seed = WalletMnemonic.toSeed(normalized, "");
                Bip32Key account = null;
                String address;
                try {
                    account = Bip32Key.deriveEthereumAccount(seed, 0);
                    address = EvmAddress.toChecksumHex(EvmAddress.fromPrivateKey(account.privateKey));
                } finally {
                    Arrays.fill(seed, (byte) 0);
                    if (account != null) account.clear();
                }
                // Authenticate AFTER the user has finished typing so the 15s Keystore window never expires mid-input.
                postUi(() -> {
                    setTestnetControlsEnabled(true);
                    requireDeviceAuth(
                            "Import",
                            "Import Testnet Wallet",
                            "Authenticate to encrypt and save your imported testnet wallet.",
                            () -> saveImportedMnemonic(normalized, address));
                });
            } catch (Exception e) {
                postUi(() -> {
                    setTestnetControlsEnabled(true);
                    toast("Import failed: " + safeMsg(e));
                });
            }
        });
    }

    private void saveImportedMnemonic(String normalized, String address) {
        setTestnetControlsEnabled(false);
        executor.execute(() -> {
            try {
                vault.saveMnemonic(normalized, address);
                postUi(() -> {
                    setTestnetControlsEnabled(true);
                    refreshTestnetSummary();
                    toast("Testnet wallet imported");
                });
            } catch (Exception e) {
                postUi(() -> {
                    setTestnetControlsEnabled(true);
                    toast("Save failed: " + safeMsg(e));
                });
            }
        });
    }

    private void confirmDeleteWallet() {
        if (!vault.hasWallet()) return;
        themedDialog()
                .setTitle("Delete Testnet Wallet?")
                .setMessage("Removes the encrypted mnemonic and Keystore key from this device.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Delete", (d, w) -> {
                    setTestnetControlsEnabled(false);
                    executor.execute(() -> {
                        vault.deleteWallet();
                        postUi(() -> {
                            setTestnetControlsEnabled(true);
                            refreshTestnetSummary();
                            toast("Testnet wallet deleted");
                        });
                    });
                })
                .show();
    }

    private void refreshTestnetBalance() {
        if (!vault.hasWallet()) {
            toast("Create or import a testnet wallet first");
            return;
        }
        String addr = vault.getPrimaryAddress();
        EvmChains.Chain chain = selectedTestnet;
        setTestnetControlsEnabled(false);
        executor.execute(() -> {
            try {
                EvmRpcClient rpc = new EvmRpcClient(chain.defaultRpcUrl, chain.chainId);
                long verifiedChain = rpc.verifyChainId();
                BigInteger wei = rpc.getBalanceWei(addr);
                String formatted = EvmTransaction.formatWeiToEther(wei);
                postUi(() -> {
                    setTestnetControlsEnabled(true);
                    if (selectedTestnet.chainId == chain.chainId) {
                        testnetBalanceText.setText(formatted + " " + chain.symbol
                                + " (chainId " + verifiedChain + " verified)");
                    }
                });
            } catch (Exception e) {
                postUi(() -> {
                    setTestnetControlsEnabled(true);
                    toast("Balance error: " + safeMsg(e));
                });
            }
        });
    }

    /** Step 1: Fetch RPC nonce, EIP-1559 fees, and balance BEFORE asking for device auth. */
    private void prepareTestnetSend() {
        if (!vault.hasWallet()) {
            toast("Create or import a testnet wallet first");
            return;
        }
        String to = testnetToInput.getText().toString().trim();
        String amountStr = testnetAmountInput.getText().toString().trim();
        if (!EvmAddress.isValid(to)) {
            toast("Invalid recipient address");
            return;
        }
        BigInteger valueWei;
        try {
            valueWei = EvmTransaction.parseEtherToWei(amountStr);
            if (valueWei.signum() <= 0) {
                toast("Amount must be greater than 0");
                return;
            }
        } catch (Exception e) {
            toast("Invalid amount");
            return;
        }

        EvmChains.Chain chain = selectedTestnet;
        String from = vault.getPrimaryAddress();
        setTestnetControlsEnabled(false);
        testnetTxResultText.setVisibility(View.GONE);

        executor.execute(() -> {
            try {
                EvmChains.requireTestnetForSend(chain.chainId);
                EvmRpcClient rpc = new EvmRpcClient(chain.defaultRpcUrl, chain.chainId);
                rpc.verifyChainId();
                long nonce = rpc.getTransactionCount(from);
                BigInteger gasPrice = rpc.getGasPriceWei();
                BigInteger priority;
                try {
                    priority = rpc.getMaxPriorityFeePerGasWei();
                } catch (Exception ignored) {
                    priority = gasPrice.min(DEFAULT_PRIORITY_FEE_WEI);
                }
                BigInteger maxFee = gasPrice.multiply(BigInteger.valueOf(2)).add(priority);
                BigInteger balance = rpc.getBalanceWei(from);
                PreparedTx prepared = new PreparedTx(chain, to, amountStr, valueWei, nonce, priority, maxFee);
                if (balance.compareTo(prepared.maxTotalWei) < 0) {
                    throw new IllegalStateException("Insufficient " + chain.symbol
                            + " balance for amount + max fee ("
                            + EvmTransaction.formatWeiToEther(prepared.maxTotalWei) + " " + chain.symbol + ")");
                }

                postUi(() -> {
                    setTestnetControlsEnabled(true);
                    BigInteger maxFeeEth = maxFee.multiply(BigInteger.valueOf(TRANSFER_GAS_LIMIT));
                    themedDialog()
                            .setTitle("Confirm " + chain.name + " Send")
                            .setMessage("Network: " + chain.name + " (chainId " + chain.chainId + ")\n"
                                    + "To: " + to + "\n"
                                    + "Amount: " + amountStr + " " + chain.symbol + "\n"
                                    + "Max gas fee: " + EvmTransaction.formatWeiToEther(maxFeeEth) + " " + chain.symbol)
                            .setNegativeButton("Cancel", null)
                            .setPositiveButton("Authenticate & Send", (d, w) -> requireDeviceAuth(
                                    "Send",
                                    "Sign Testnet Transaction",
                                    "Authenticate to sign and send " + amountStr + " " + chain.symbol + " on " + chain.name + ".",
                                    () -> executePreparedSend(prepared, rpc)))
                            .show();
                });
            } catch (Exception e) {
                postUi(() -> {
                    setTestnetControlsEnabled(true);
                    testnetTxResultText.setText("Error: " + safeMsg(e));
                    testnetTxResultText.setVisibility(View.VISIBLE);
                });
            }
        });
    }

    /** Step 2: Immediately decrypt key inside the 15s auth window, sign, wipe, and broadcast. */
    private void executePreparedSend(PreparedTx prepared, EvmRpcClient rpc) {
        setTestnetControlsEnabled(false);
        executor.execute(() -> {
            byte[] privKey = null;
            try {
                EvmChains.requireTestnetForSend(prepared.chain.chainId);
                EvmTransaction tx = new EvmTransaction(
                        prepared.chain.chainId,
                        prepared.nonce,
                        prepared.priorityFee,
                        prepared.maxFee,
                        TRANSFER_GAS_LIMIT,
                        EvmAddress.parseHex20(prepared.to),
                        prepared.valueWei,
                        new byte[0]);
                privKey = vault.derivePrimaryPrivateKey();
                String signedHex = tx.signToHex(privKey);
                Arrays.fill(privKey, (byte) 0);
                privKey = null;

                String txHash = rpc.sendRawTransaction(signedHex);
                postUi(() -> {
                    setTestnetControlsEnabled(true);
                    testnetTxResultText.setText("Sent (" + prepared.chain.name + "):\n" + txHash);
                    testnetTxResultText.setVisibility(View.VISIBLE);
                });
            } catch (Exception e) {
                postUi(() -> {
                    setTestnetControlsEnabled(true);
                    testnetTxResultText.setText("Error: " + safeMsg(e));
                    testnetTxResultText.setVisibility(View.VISIBLE);
                });
            } finally {
                if (privKey != null) Arrays.fill(privKey, (byte) 0);
            }
        });
    }

    private List<String> loadWordlist() throws Exception {
        List<String> words = new ArrayList<>(2048);
        try (BufferedReader br = new BufferedReader(
                new InputStreamReader(getAssets().open("bip39_english.txt"), StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                String trimmed = line.trim();
                if (!trimmed.isEmpty()) words.add(trimmed);
            }
        }
        return words;
    }

    private void copyText(String label, String value) {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) {
            cm.setPrimaryClip(ClipData.newPlainText(label, value));
            toast("Copied " + label);
        }
    }

    private LinearLayout makeCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(14), dp(16), dp(14));
        card.setBackground(rounded(cardColor, cardStrokeColor, 16, 1));
        return card;
    }

    private TextView makeText(String text, float sp, boolean bold, int color) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        tv.setTextColor(color);
        if (bold) tv.setTypeface(Typeface.DEFAULT_BOLD);
        return tv;
    }

    private Button makePrimaryButton(String text) {
        Button btn = new Button(this);
        btn.setText(text);
        btn.setAllCaps(false);
        btn.setTextColor(Color.WHITE);
        btn.setTypeface(Typeface.DEFAULT_BOLD);
        btn.setBackground(rounded(accentColor, accentColor, 12, 0));
        return btn;
    }

    private Button makeSecondaryButton(String text) {
        Button btn = new Button(this);
        btn.setText(text);
        btn.setAllCaps(false);
        btn.setTextColor(textPrimary);
        btn.setBackground(rounded(bgColor, cardStrokeColor, 12, 1));
        return btn;
    }

    private GradientDrawable rounded(int fill, int stroke, int radiusDp, int strokeDp) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fill);
        d.setCornerRadius(dp(radiusDp));
        if (strokeDp > 0) d.setStroke(dp(strokeDp), stroke);
        return d;
    }

    private LinearLayout.LayoutParams cardParams(int bottomDp) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(bottomDp);
        return lp;
    }

    private LinearLayout.LayoutParams matchWrap(int bottomDp) {
        return cardParams(bottomDp);
    }

    private LinearLayout.LayoutParams matchWrapTop(int topDp) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(topDp);
        return lp;
    }

    private int dp(int value) {
        return (int) TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, value, getResources().getDisplayMetrics());
    }

    private String safeMsg(Exception e) {
        String m = e.getMessage();
        return TextUtils.isEmpty(m) ? e.getClass().getSimpleName() : m;
    }

    private void toast(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
    }
}
