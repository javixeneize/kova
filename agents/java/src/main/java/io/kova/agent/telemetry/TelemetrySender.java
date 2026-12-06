package io.kova.agent.telemetry;

import io.kova.agent.Identity;
import io.kova.agent.Log;
import io.kova.agent.context.ContextHolder;
import io.kova.agent.json.Json;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Non-blocking HTTP(S) telemetry sender using java.base HttpURLConnection (works in bootstrap
 * classloader across JDK 11/17/21+, redirects NEVER followed, Bearer auth).
 */
public final class TelemetrySender {
    private static final int MAX_BATCH = 50;
    private static final int MAX_QUEUE = 1000;
    private static final int TIMEOUT_MS = 5000;
    private static final int MAX_RESPONSE_BYTES = 65536;

    private static volatile String baseUrl = null;
    private static volatile String token = "";
    private static volatile String environment = "";
    private static volatile String release = "";
    private static volatile int requestTimeoutMs = TIMEOUT_MS;
    private static volatile boolean hitsUnsupported = false;
    private static volatile boolean cryptoUnsupported = false;

    private static final BlockingQueue<Map<String, Object>> QUEUE = new LinkedBlockingQueue<>(MAX_QUEUE);
    private static final AtomicInteger PENDING_FINDINGS = new AtomicInteger(0);
    private static final Object IDLE_LOCK = new Object();
    private static final Set<Future<?>> ROUTE_FUTURES = ConcurrentHashMap.newKeySet();
    private static final AtomicBoolean WORKER_STARTED = new AtomicBoolean(false);
    private static final Object POOL_LOCK = new Object();
    private static volatile Thread workerThread = null;
    private static volatile ExecutorService routePool = null;

    private static ExecutorService routePool() {
        ExecutorService pool = routePool;
        if (pool == null || pool.isShutdown()) {
            synchronized (POOL_LOCK) {
                pool = routePool;
                if (pool == null || pool.isShutdown()) {
                    pool = Executors.newCachedThreadPool(r -> {
                        Thread t = new Thread(r, "kova-routes");
                        t.setDaemon(true);
                        return t;
                    });
                    routePool = pool;
                }
            }
        }
        return pool;
    }

    private TelemetrySender() {}

    public static String validateCollectorUrl(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            throw new IllegalArgumentException("collector URL is empty");
        }
        String trimmed = raw.trim();
        URI uri = URI.create(trimmed);
        String scheme = uri.getScheme();
        if ((!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))
                || uri.getHost() == null || uri.getHost().isEmpty()) {
            throw new IllegalArgumentException("collector URL must be http:// or https:// (got " + raw + ")");
        }
        return trimmed.replaceAll("/+$", "");
    }

    public static void configure(String collector, String authToken) {
        configure(collector, authToken, TIMEOUT_MS, "", "");
    }

    public static void configure(String collector, String authToken, int reqTimeoutMs) {
        configure(collector, authToken, reqTimeoutMs, "", "");
    }

    public static void configure(String collector, String authToken, int reqTimeoutMs,
                                 String envTag, String releaseTag) {
        hitsUnsupported = false;
        cryptoUnsupported = false;
        requestTimeoutMs = Math.max(50, Math.min(TIMEOUT_MS, reqTimeoutMs));
        if (collector != null && !collector.trim().isEmpty()) {
            try {
                baseUrl = validateCollectorUrl(collector);
                ensureWorker();
            } catch (Exception err) {
                Log.debug("ignoring invalid collector URL " + collector, err);
                baseUrl = null;
            }
        } else {
            baseUrl = null;
        }
        token = authToken == null ? "" : authToken.trim();
        environment = envTag == null ? "" : envTag.trim();
        release = releaseTag == null ? "" : releaseTag.trim();
    }

    private static void ensureWorker() {
        if (WORKER_STARTED.compareAndSet(false, true)) {
            Thread worker = new Thread(TelemetrySender::drainLoop, "kova-sender");
            worker.setDaemon(true);
            workerThread = worker;
            worker.start();
        }
    }

    private static void completePending(int count) {
        if (count <= 0) return;
        int remaining = PENDING_FINDINGS.updateAndGet(v -> Math.max(0, v - count));
        if (remaining == 0) {
            synchronized (IDLE_LOCK) {
                IDLE_LOCK.notifyAll();
            }
        }
    }

    private static void drainLoop() {
        try {
            while (!Thread.currentThread().isInterrupted()) {
                try {
                    Map<String, Object> first = QUEUE.take();
                    List<Map<String, Object>> batch = new ArrayList<>(MAX_BATCH);
                    batch.add(first);
                    QUEUE.drainTo(batch, MAX_BATCH - 1);
                    try {
                        String target = baseUrl;
                        if (target != null) {
                            try {
                                postJson(target + "/api/findings", batch, token, requestTimeoutMs);
                            } catch (Exception err) {
                                Log.debug("could not send " + batch.size() + " finding(s)", err);
                            }
                        }
                    } finally {
                        completePending(batch.size());
                    }
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                    return;
                } catch (Throwable err) {
                    Log.debug("sender worker error", err);
                }
            }
        } finally {
            WORKER_STARTED.set(false);
        }
    }

    public static void send(Map<String, Object> finding) {
        if (baseUrl == null || finding == null) return;
        ensureWorker();
        PENDING_FINDINGS.incrementAndGet();
        if (!QUEUE.offer(finding)) {
            completePending(1);
            Log.debug("too many findings waiting for the collector; one was dropped", null);
        }
    }

    public static void sendRoutes(String service, String framework, List<Map<String, Object>> routes) {
        String target = baseUrl;
        if (target == null || routes == null || routes.isEmpty()) return;
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("service", service);
        payload.put("framework", framework);
        String env = environment;
        if (env != null && !env.isEmpty()) {
            payload.put("environment", env);
        }
        String rel = release;
        if (rel != null && !rel.isEmpty()) {
            payload.put("release", rel);
        }
        payload.putAll(Identity.fields());
        payload.put("routes", routes);
        final String url = target + "/api/routes";
        final String secret = token;
        final int timeout = requestTimeoutMs;

        Future<?> fut = routePool().submit(() -> {
            try {
                postJson(url, payload, secret, timeout);
            } catch (Exception err) {
                Log.debug("could not send " + routes.size() + " route(s) to " + url, err);
            }
        });
        ROUTE_FUTURES.add(fut);
    }

    public static void waitForRoutes(long timeoutMs) {
        long deadline = System.currentTimeMillis() + Math.max(0L, timeoutMs);
        for (Future<?> fut : new ArrayList<>(ROUTE_FUTURES)) {
            long rem = deadline - System.currentTimeMillis();
            if (rem <= 0) break;
            try {
                fut.get(rem, TimeUnit.MILLISECONDS);
            } catch (Exception ignored) {
                // Fail open
            } finally {
                if (fut.isDone()) {
                    ROUTE_FUTURES.remove(fut);
                }
            }
        }
    }

    public static void postHits(String service, List<Map<String, Object>> hits) throws IOException {
        postHits(service, hits, requestTimeoutMs);
    }

    public static void postHits(String service, List<Map<String, Object>> hits, int timeoutMs) throws IOException {
        String target = baseUrl;
        if (target == null || hits == null || hits.isEmpty() || hitsUnsupported) return;
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("service", service);
        payload.put("language", Identity.LANGUAGE);
        payload.put("hits", hits);
        try {
            postJson(target + "/api/hits", payload, token, timeoutMs);
        } catch (HttpStatusException e) {
            if (e.statusCode == 404) {
                hitsUnsupported = true;
                return;
            }
            throw e;
        }
    }

    public static void postCrypto(String service, List<Map<String, Object>> assets, int timeoutMs) throws IOException {
        String target = baseUrl;
        if (target == null || assets == null || assets.isEmpty() || cryptoUnsupported) return;
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("service", service);
        payload.put("language", Identity.LANGUAGE);
        String env = environment;
        if (env != null && !env.isEmpty()) {
            payload.put("environment", env);
        }
        String rel = release;
        if (rel != null && !rel.isEmpty()) {
            payload.put("release", rel);
        }
        payload.put("assets", assets);
        try {
            postJson(target + "/api/crypto", payload, token, timeoutMs);
        } catch (HttpStatusException e) {
            if (e.statusCode == 404) {
                cryptoUnsupported = true;
                return;
            }
            throw e;
        }
    }

    public static String postJson(String targetUrl, Object payload, String overrideToken) throws IOException {
        return postJson(targetUrl, payload, overrideToken, requestTimeoutMs);
    }

    public static String postJson(String targetUrl, Object payload, String overrideToken, int timeoutMs) throws IOException {
        String validated = validateCollectorUrl(targetUrl);
        byte[] body = Json.stringify(payload).getBytes(StandardCharsets.UTF_8);
        String secret = overrideToken != null ? overrideToken.trim() : token;
        int effective = Math.max(50, Math.min(TIMEOUT_MS, timeoutMs));

        try (ContextHolder.Scope ignored = ContextHolder.guard()) {
            HttpURLConnection conn = (HttpURLConnection) new URL(validated).openConnection();
            try {
                conn.setInstanceFollowRedirects(false);
                conn.setConnectTimeout(effective);
                conn.setReadTimeout(effective);
                conn.setRequestMethod("POST");
                conn.setDoOutput(true);
                conn.setRequestProperty("Content-Type", "application/json");
                conn.setRequestProperty("Content-Length", String.valueOf(body.length));
                if (!secret.isEmpty()) {
                    conn.setRequestProperty("Authorization", "Bearer " + secret);
                }
                try (OutputStream out = conn.getOutputStream()) {
                    out.write(body);
                }
                int code = conn.getResponseCode();
                InputStream in = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
                String respText = readBounded(in);
                if (code >= 300 && code < 400) {
                    throw new HttpStatusException(code, "unexpected redirect (" + code + ")");
                }
                if (code >= 400) {
                    throw new HttpStatusException(code, "collector returned HTTP " + code);
                }
                return respText;
            } finally {
                conn.disconnect();
            }
        }
    }

    private static String readBounded(InputStream in) throws IOException {
        if (in == null) return "";
        try (InputStream s = in) {
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            byte[] tmp = new byte[2048];
            int total = 0;
            int n;
            while (total < MAX_RESPONSE_BYTES
                    && (n = s.read(tmp, 0, Math.min(tmp.length, MAX_RESPONSE_BYTES - total))) != -1) {
                buf.write(tmp, 0, n);
                total += n;
            }
            return buf.toString(StandardCharsets.UTF_8);
        }
    }

    public static void flush(long timeoutMs) {
        long deadline = System.currentTimeMillis() + Math.max(50L, timeoutMs);
        String target = baseUrl;
        if (target != null) {
            while (!QUEUE.isEmpty()) {
                long rem = deadline - System.currentTimeMillis();
                if (rem <= 0) break;
                List<Map<String, Object>> batch = new ArrayList<>(MAX_BATCH);
                QUEUE.drainTo(batch, MAX_BATCH);
                if (!batch.isEmpty()) {
                    try {
                        postJson(target + "/api/findings", batch, token, (int) Math.min(Integer.MAX_VALUE, rem));
                    } catch (Exception err) {
                        Log.debug("flush failed for " + batch.size() + " finding(s)", err);
                    } finally {
                        completePending(batch.size());
                    }
                }
            }
            synchronized (IDLE_LOCK) {
                while (PENDING_FINDINGS.get() > 0) {
                    long rem = deadline - System.currentTimeMillis();
                    if (rem <= 0) break;
                    try {
                        IDLE_LOCK.wait(rem);
                    } catch (InterruptedException ignored) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
        }
        long rem = deadline - System.currentTimeMillis();
        if (rem > 0) {
            waitForRoutes(rem);
        }
    }

    public static void prepareForCheckpoint() {
        Thread worker = workerThread;
        if (worker != null) {
            worker.interrupt();
            try {
                worker.join(250);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            workerThread = null;
        }
        WORKER_STARTED.set(false);
        synchronized (POOL_LOCK) {
            if (routePool != null) {
                routePool.shutdownNow();
                routePool = null;
            }
        }
        ROUTE_FUTURES.clear();
    }

    public static void afterRestore() {
        WORKER_STARTED.set(false);
        ROUTE_FUTURES.clear();
        if (baseUrl != null) {
            ensureWorker();
        }
    }

    public static void reset() {
        baseUrl = null;
        token = "";
        environment = "";
        release = "";
        requestTimeoutMs = TIMEOUT_MS;
        hitsUnsupported = false;
        cryptoUnsupported = false;
        QUEUE.clear();
        PENDING_FINDINGS.set(0);
        synchronized (IDLE_LOCK) {
            IDLE_LOCK.notifyAll();
        }
        ROUTE_FUTURES.clear();
    }

    public static final class HttpStatusException extends IOException {
        private static final long serialVersionUID = 1L;
        public final int statusCode;

        public HttpStatusException(int statusCode, String message) {
            super(message);
            this.statusCode = statusCode;
        }
    }
}
