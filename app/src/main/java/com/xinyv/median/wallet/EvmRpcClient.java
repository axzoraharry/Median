// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Median Browser contributors

package com.xinyv.median.wallet;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Minimal zero-dependency JSON-RPC 2.0 client for EVM nodes (HTTPS only).
 */
public final class EvmRpcClient {
    private static final int TIMEOUT_MS = 15000;
    private static final int MAX_RESPONSE_BYTES = 1024 * 1024;
    private static final Pattern RESULT_PATTERN = Pattern.compile("\"result\"\\s*:\\s*\"(0x[0-9a-fA-F]*)\"");
    private static final Pattern ERROR_OBJECT_PATTERN = Pattern.compile("\"error\"\\s*:\\s*\\{");
    private static final Pattern ERROR_MSG_PATTERN = Pattern.compile("\"message\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");

    private final String rpcUrl;
    private final long expectedChainId;
    private volatile boolean chainIdVerified;

    public EvmRpcClient(String rpcUrl, long expectedChainId) {
        if (rpcUrl == null || !rpcUrl.startsWith("https://")) {
            throw new IllegalArgumentException("RPC URL must use https://");
        }
        try {
            URL parsed = new URL(rpcUrl);
            if (!"https".equalsIgnoreCase(parsed.getProtocol())
                    || parsed.getHost() == null || parsed.getHost().isEmpty()
                    || parsed.getUserInfo() != null) {
                throw new IllegalArgumentException("Invalid HTTPS RPC URL");
            }
        } catch (IOException e) {
            throw new IllegalArgumentException("Invalid RPC URL: " + rpcUrl, e);
        }
        if (expectedChainId <= 0) {
            throw new IllegalArgumentException("expectedChainId must be positive");
        }
        this.rpcUrl = rpcUrl;
        this.expectedChainId = expectedChainId;
    }

    public long getExpectedChainId() {
        return expectedChainId;
    }

    /** Calls eth_chainId and throws SecurityException if the RPC does not match expectedChainId. */
    public long verifyChainId() throws IOException {
        String payload = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[]}";
        long actual = parseHexQuantity(post(payload)).longValueExact();
        if (actual != expectedChainId) {
            chainIdVerified = false;
            throw new SecurityException("RPC chainId mismatch: expected " + expectedChainId + " but got " + actual);
        }
        chainIdVerified = true;
        return actual;
    }

    private void ensureChainIdVerified() throws IOException {
        if (!chainIdVerified) {
            verifyChainId();
        }
    }

    public BigInteger getBalanceWei(String address) throws IOException {
        ensureChainIdVerified();
        String payload = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBalance\",\"params\":[\""
                + requireSafeHex(address) + "\",\"latest\"]}";
        return parseHexQuantity(post(payload));
    }

    public long getTransactionCount(String address) throws IOException {
        ensureChainIdVerified();
        String payload = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getTransactionCount\",\"params\":[\""
                + requireSafeHex(address) + "\",\"pending\"]}";
        return parseHexQuantity(post(payload)).longValueExact();
    }

    public BigInteger getGasPriceWei() throws IOException {
        ensureChainIdVerified();
        String payload = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_gasPrice\",\"params\":[]}";
        return parseHexQuantity(post(payload));
    }

    public BigInteger getMaxPriorityFeePerGasWei() throws IOException {
        ensureChainIdVerified();
        String payload = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_maxPriorityFeePerGas\",\"params\":[]}";
        return parseHexQuantity(post(payload));
    }

    /** Read-only contract call (eth_call at latest block). Never signs or broadcasts transactions. */
    public String ethCall(String toAddress, String dataHex) throws IOException {
        ensureChainIdVerified();
        String payload = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_call\",\"params\":[{\"to\":\""
                + requireSafeHex(toAddress) + "\",\"data\":\""
                + requireSafeHex(dataHex) + "\"},\"latest\"]}";
        return extractResultHex(post(payload));
    }

    public String sendRawTransaction(String signedTxHex) throws IOException {
        EvmChains.requireTestnetForSend(expectedChainId);
        ensureChainIdVerified();
        String payload = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_sendRawTransaction\",\"params\":[\""
                + requireSafeHex(signedTxHex) + "\"]}";
        return extractResultHex(post(payload));
    }

    private String post(String jsonBody) throws IOException {
        HttpURLConnection conn = (HttpURLConnection) new URL(rpcUrl).openConnection();
        try {
            conn.setInstanceFollowRedirects(false);
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(TIMEOUT_MS);
            conn.setReadTimeout(TIMEOUT_MS);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setRequestProperty("Accept", "application/json");

            byte[] body = jsonBody.getBytes(StandardCharsets.UTF_8);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(body);
            }

            int status = conn.getResponseCode();
            InputStream stream = (status >= 200 && status < 300) ? conn.getInputStream() : conn.getErrorStream();
            if (stream == null) {
                throw new IOException("RPC HTTP " + status + " with empty response");
            }
            StringBuilder sb = new StringBuilder();
            int totalChars = 0;
            try (BufferedReader br = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
                char[] buf = new char[2048];
                int n;
                while ((n = br.read(buf)) >= 0) {
                    totalChars += n;
                    if (totalChars > MAX_RESPONSE_BYTES) {
                        throw new IOException("RPC response exceeds " + MAX_RESPONSE_BYTES + " bytes");
                    }
                    sb.append(buf, 0, n);
                }
            }
            if (status < 200 || status >= 300) {
                throw new IOException("RPC HTTP " + status + ": " + sb);
            }
            return sb.toString();
        } finally {
            conn.disconnect();
        }
    }

    static BigInteger parseHexQuantity(String jsonResponse) throws IOException {
        String hex = extractResultHex(jsonResponse);
        if (hex.equals("0x") || hex.equals("0x0")) {
            return BigInteger.ZERO;
        }
        return new BigInteger(hex.substring(2), 16);
    }

    static String extractResultHex(String jsonResponse) throws IOException {
        if (ERROR_OBJECT_PATTERN.matcher(jsonResponse).find()) {
            Matcher err = ERROR_MSG_PATTERN.matcher(jsonResponse);
            if (err.find()) {
                throw new IOException("RPC error: " + err.group(1));
            }
            throw new IOException("RPC error response: " + jsonResponse);
        }
        Matcher m = RESULT_PATTERN.matcher(jsonResponse);
        if (!m.find()) {
            throw new IOException("Unexpected RPC response: " + jsonResponse);
        }
        return m.group(1);
    }

    private static String requireSafeHex(String s) {
        if (s == null || !s.matches("^0x[0-9a-fA-F]+$")) {
            throw new IllegalArgumentException("Expected 0x-prefixed hex string");
        }
        return s;
    }
}
