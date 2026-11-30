package io.kova.agent.telemetry;

import io.kova.agent.Identity;
import io.kova.agent.Log;
import io.kova.agent.context.ContextHolder;
import io.kova.agent.json.Json;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Non-blocking HTTP(S) telemetry sender (http/https only, redirects NEVER followed, Bearer auth).
 */
public final class TelemetrySender {
    private static final int MAX_BATCH = 50;
    private static final int MAX_QUEUE = 1000;
    private static final Duration TIMEOUT = Duration.ofSeconds(5);

    private static volatile String baseUrl = null;
    private static volatile String token = "";
    private static volatile boolean hitsUnsupported = false;

    private static final BlockingQueue<Map<String, Object>> QUEUE = new LinkedBlockingQueue<>(MAX_QUEUE);
    private static final Set<Future<?>> ROUTE_FUTURES = ConcurrentHashMap.newKeySet();
    private static final AtomicBoolean WORKER_STARTED = new AtomicBoolean(false);

    private static final HttpClient HTTP_CLIENT = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(TIMEOUT)
            .build();

    private static final ExecutorService ROUTE_POOL = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "kova-routes");
        t.setDaemon(true);
        return t;
    });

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
        hitsUnsupported = false;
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
    }

    private static void ensureWorker() {
        if (WORKER_STARTED.compareAndSet(false, true)) {
            Thread worker = new Thread(TelemetrySender::drainLoop, "kova-sender");
            worker.setDaemon(true);
            worker.start();
        }
    }

    private static void drainLoop() {
        while (true) {
            try {
                Map<String, Object> first = QUEUE.take();
                List<Map<String, Object>> batch = new ArrayList<>(MAX_BATCH);
                batch.add(first);
                QUEUE.drainTo(batch, MAX_BATCH - 1);
                String target = baseUrl;
                if (target != null) {
                    try {
                        postJson(target + "/api/findings", batch, token);
                    } catch (Exception err) {
                        Log.debug("could not send " + batch.size() + " finding(s)", err);
                    }
                }
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
                return;
            } catch (Throwable err) {
                Log.debug("sender worker error", err);
            }
        }
    }

    public static void send(Map<String, Object> finding) {
        if (baseUrl == null || finding == null) return;
        ensureWorker();
        if (!QUEUE.offer(finding)) {
            Log.debug("too many findings waiting for the collector; one was dropped", null);
        }
    }

    public static void sendRoutes(String service, String framework, List<Map<String, Object>> routes) {
        String target = baseUrl;
        if (target == null || routes == null || routes.isEmpty()) return;
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("service", service);
        payload.put("framework", framework);
        payload.putAll(Identity.fields());
        payload.put("routes", routes);
        final String url = target + "/api/routes";
        final String secret = token;

        Future<?> fut = ROUTE_POOL.submit(() -> {
            try {
                postJson(url, payload, secret);
            } catch (Exception err) {
                Log.debug("could not send " + routes.size() + " route(s) to " + url, err);
            }
        });
        ROUTE_FUTURES.add(fut);
    }

    public static void waitForRoutes(long timeoutMs) {
        long deadline = System.currentTimeMillis() + timeoutMs;
        for (Future<?> fut : new ArrayList<>(ROUTE_FUTURES)) {
            long rem = deadline - System.currentTimeMillis();
            if (rem <= 0) break;
            try {
                fut.get(rem, TimeUnit.MILLISECONDS);
            } catch (Exception ignored) {
                // Fail open
            } finally {
                ROUTE_FUTURES.remove(fut);
            }
        }
    }

    public static void postHits(String service, List<Map<String, Object>> hits) throws IOException, InterruptedException {
        String target = baseUrl;
        if (target == null || hits == null || hits.isEmpty() || hitsUnsupported) return;
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("service", service);
        payload.put("language", Identity.LANGUAGE);
        payload.put("hits", hits);
        try {
            postJson(target + "/api/hits", payload, token);
        } catch (HttpStatusException e) {
            if (e.statusCode == 404) {
                hitsUnsupported = true;
                return;
            }
            throw e;
        }
    }

    public static String postJson(String targetUrl, Object payload, String overrideToken)
            throws IOException, InterruptedException {
        String validated = validateCollectorUrl(targetUrl);
        String json = Json.stringify(payload);
        HttpRequest.Builder req = HttpRequest.newBuilder(URI.create(validated))
                .timeout(TIMEOUT)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8));
        String secret = overrideToken != null ? overrideToken.trim() : token;
        if (!secret.isEmpty()) {
            req.header("Authorization", "Bearer " + secret);
        }

        try (ContextHolder.Scope ignored = ContextHolder.guard()) {
            HttpResponse<String> resp = HTTP_CLIENT.send(req.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            int code = resp.statusCode();
            if (code >= 300 && code < 400) {
                throw new HttpStatusException(code, "unexpected redirect (" + code + ")");
            }
            if (code >= 400) {
                throw new HttpStatusException(code, "collector returned HTTP " + code);
            }
            return resp.body();
        }
    }

    public static void flush(long timeoutMs) {
        long deadline = System.currentTimeMillis() + timeoutMs;
        String target = baseUrl;
        if (target != null) {
            while (!QUEUE.isEmpty() && System.currentTimeMillis() < deadline) {
                List<Map<String, Object>> batch = new ArrayList<>(MAX_BATCH);
                QUEUE.drainTo(batch, MAX_BATCH);
                if (!batch.isEmpty()) {
                    try {
                        postJson(target + "/api/findings", batch, token);
                    } catch (Exception err) {
                        Log.debug("flush failed for " + batch.size() + " finding(s)", err);
                    }
                }
            }
        }
        long rem = deadline - System.currentTimeMillis();
        if (rem > 0) {
            waitForRoutes(rem);
        }
    }

    public static void reset() {
        baseUrl = null;
        token = "";
        hitsUnsupported = false;
        QUEUE.clear();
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
