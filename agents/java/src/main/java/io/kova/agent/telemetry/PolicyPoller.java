package io.kova.agent.telemetry;

import io.kova.agent.Log;
import io.kova.agent.context.ContextHolder;
import io.kova.agent.json.Json;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Background daemon poller for live runtime policies ({@code GET /api/policy?service=...}).
 * Uses {@code java.base} HttpURLConnection inside {@code ContextHolder.guard()}, never follows
 * redirects, honors {@code If-None-Match} / {@code 304 Not Modified}, and fails open on any error.
 */
public final class PolicyPoller {
    private static final int MAX_POLICY_BYTES = 65536;
    private static final int DEFAULT_TIMEOUT_MS = 3000;

    private static final Object LOCK = new Object();
    private static volatile String targetUrl = null;
    private static volatile String token = "";
    private static volatile int pollSeconds = 0;
    private static volatile String etag = "";
    private static volatile Consumer<Map<String, Object>> onPolicy = null;
    private static volatile ScheduledExecutorService scheduler = null;

    private PolicyPoller() {}

    public static String policyEndpoint(String collector, String service) {
        String base = TelemetrySender.validateCollectorUrl(collector);
        String svc = (service == null || service.trim().isEmpty()) ? "*" : service.trim();
        String encoded = URLEncoder.encode(svc, StandardCharsets.UTF_8).replace("+", "%20");
        return base + "/api/policy?service=" + encoded;
    }

    public static void configure(String collector, String authToken, String service,
                                 int intervalSeconds, Consumer<Map<String, Object>> callback) {
        stop();
        synchronized (LOCK) {
            etag = "";
            onPolicy = callback;
            token = authToken == null ? "" : authToken.trim();
            pollSeconds = Math.max(0, intervalSeconds);
            if (collector != null && !collector.trim().isEmpty()) {
                try {
                    targetUrl = policyEndpoint(collector, service);
                } catch (Exception err) {
                    Log.debug("ignoring invalid collector URL for policy polling " + collector, err);
                    targetUrl = null;
                }
            } else {
                targetUrl = null;
            }
            if (targetUrl != null && pollSeconds > 0 && onPolicy != null) {
                startSchedulerLocked();
            }
        }
    }

    private static void startSchedulerLocked() {
        ScheduledExecutorService exec = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "kova-policy");
            t.setDaemon(true);
            return t;
        });
        scheduler = exec;
        exec.scheduleWithFixedDelay(() -> {
            try {
                syncOnce(DEFAULT_TIMEOUT_MS);
            } catch (Throwable err) {
                Log.debug("policy poll iteration failed", err);
            }
        }, 0L, pollSeconds, TimeUnit.SECONDS);
    }

    public static boolean syncOnce() {
        return syncOnce(DEFAULT_TIMEOUT_MS);
    }

    public static boolean syncOnce(int timeoutMs) {
        final String urlStr;
        final String secret;
        final String currentEtag;
        final Consumer<Map<String, Object>> callback;
        synchronized (LOCK) {
            urlStr = targetUrl;
            secret = token;
            currentEtag = etag;
            callback = onPolicy;
        }
        if (urlStr == null || callback == null) {
            return false;
        }
        int effective = Math.max(50, Math.min(5000, timeoutMs));
        String body;
        String nextEtag;
        try (ContextHolder.Scope ignored = ContextHolder.guard()) {
            HttpURLConnection conn = (HttpURLConnection) new URL(urlStr).openConnection();
            try {
                conn.setInstanceFollowRedirects(false);
                conn.setConnectTimeout(effective);
                conn.setReadTimeout(effective);
                conn.setRequestMethod("GET");
                conn.setRequestProperty("Accept", "application/json");
                if (!secret.isEmpty()) {
                    conn.setRequestProperty("Authorization", "Bearer " + secret);
                }
                if (currentEtag != null && !currentEtag.isEmpty()) {
                    conn.setRequestProperty("If-None-Match", currentEtag);
                }
                int code = conn.getResponseCode();
                if (code == 304) {
                    drainQuietly(conn.getInputStream());
                    return false;
                }
                if (code != 200) {
                    drainQuietly(code >= 400 ? conn.getErrorStream() : conn.getInputStream());
                    Log.debug("policy poll HTTP " + code + " from " + urlStr, null);
                    return false;
                }
                body = readBounded(conn.getInputStream());
                String hdr = conn.getHeaderField("ETag");
                nextEtag = hdr == null ? "" : hdr.trim();
            } finally {
                conn.disconnect();
            }
        } catch (Throwable err) {
            Log.debug("policy poll failed for " + urlStr, err);
            return false;
        }

        Map<String, Object> parsed;
        try {
            parsed = Json.parseObject(body);
        } catch (Throwable err) {
            Log.debug("invalid JSON from policy endpoint " + urlStr, err);
            return false;
        }

        synchronized (LOCK) {
            if (!urlStr.equals(targetUrl)) {
                return false;
            }
            if (!nextEtag.isEmpty()) {
                etag = nextEtag;
            }
        }
        try {
            callback.accept(parsed);
            return true;
        } catch (Throwable err) {
            Log.debug("failed to apply live policy", err);
            return false;
        }
    }

    private static void drainQuietly(InputStream in) {
        if (in == null) return;
        try (InputStream s = in) {
            byte[] buf = new byte[512];
            while (s.read(buf) != -1) {
                // drain
            }
        } catch (IOException ignored) {
            // ignore
        }
    }

    private static String readBounded(InputStream in) throws IOException {
        if (in == null) return "";
        try (InputStream s = in) {
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            byte[] tmp = new byte[2048];
            int total = 0;
            int n;
            while (total < MAX_POLICY_BYTES
                    && (n = s.read(tmp, 0, Math.min(tmp.length, MAX_POLICY_BYTES - total))) != -1) {
                buf.write(tmp, 0, n);
                total += n;
            }
            return buf.toString(StandardCharsets.UTF_8);
        }
    }

    public static void stop() {
        ScheduledExecutorService exec;
        synchronized (LOCK) {
            exec = scheduler;
            scheduler = null;
        }
        if (exec != null) {
            exec.shutdownNow();
        }
    }

    public static void prepareForCheckpoint() {
        stop();
    }

    public static void afterRestore() {
        synchronized (LOCK) {
            if (scheduler == null && targetUrl != null && pollSeconds > 0 && onPolicy != null) {
                startSchedulerLocked();
            }
        }
    }

    public static void reset() {
        stop();
        synchronized (LOCK) {
            targetUrl = null;
            token = "";
            pollSeconds = 0;
            etag = "";
            onPolicy = null;
        }
    }
}
