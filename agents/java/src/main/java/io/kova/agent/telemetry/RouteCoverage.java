package io.kova.agent.telemetry;

import io.kova.agent.Log;
import io.kova.agent.context.RequestContext;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

/**
 * Counts served requests per route template and flushes periodically to POST /api/hits.
 * Caps unmatched raw paths at MAX_UNMATCHED so scanner 404 floods never starve matched routes.
 */
public final class RouteCoverage {
    public static final int MAX_KEYS = 1000;
    public static final int MAX_UNMATCHED = 200;
    private static final long INTERVAL_SECONDS = 10L;

    private static final Object LOCK = new Object();
    private static Map<String, Integer> counts = new HashMap<>();
    private static Set<String> unmatchedKeys = new HashSet<>();

    private static volatile Supplier<String> serviceSupplier = () -> "java-app";
    private static volatile BooleanSupplier collectorEnabled = () -> false;
    private static volatile BooleanSupplier flushOnRequest = () -> false;

    private static ScheduledExecutorService scheduler;
    private static ScheduledFuture<?> task;

    private RouteCoverage() {}

    public static void configure(Supplier<String> getService, BooleanSupplier hasCollector) {
        configure(getService, hasCollector, null);
    }

    public static void configure(Supplier<String> getService, BooleanSupplier hasCollector,
                                 BooleanSupplier isFlushOnRequest) {
        if (getService != null) serviceSupplier = getService;
        if (hasCollector != null) collectorEnabled = hasCollector;
        if (isFlushOnRequest != null) flushOnRequest = isFlushOnRequest;
    }

    private static void ensureSchedulerLocked() {
        if (flushOnRequest.getAsBoolean()) {
            return;
        }
        if (scheduler == null) {
            scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "kova-coverage");
                t.setDaemon(true);
                return t;
            });
        }
        if (task == null || task.isCancelled()) {
            task = scheduler.scheduleAtFixedRate(RouteCoverage::report, INTERVAL_SECONDS, INTERVAL_SECONDS, TimeUnit.SECONDS);
        }
    }

    public static void record(RequestContext ctx) {
        if (ctx == null || !collectorEnabled.getAsBoolean()) return;
        boolean matched = ctx.isMatchedRoute();
        String method = ctx.getMethod() == null ? "GET" : ctx.getMethod().toUpperCase(Locale.ROOT);
        String path = ctx.getPath() == null ? "/" : ctx.getPath();
        String key = method + "\0" + path;

        synchronized (LOCK) {
            ensureSchedulerLocked();
            if (counts.containsKey(key)) {
                counts.put(key, counts.get(key) + 1);
            } else if (matched) {
                if (counts.size() >= MAX_KEYS && !unmatchedKeys.isEmpty()) {
                    String victim = unmatchedKeys.iterator().next();
                    unmatchedKeys.remove(victim);
                    counts.remove(victim);
                }
                if (counts.size() < MAX_KEYS) {
                    counts.put(key, 1);
                }
            } else if (unmatchedKeys.size() < MAX_UNMATCHED && counts.size() < MAX_KEYS) {
                counts.put(key, 1);
                unmatchedKeys.add(key);
            }
        }
    }

    public static List<Map<String, Object>> take() {
        Map<String, Integer> snapshot;
        synchronized (LOCK) {
            snapshot = counts;
            counts = new HashMap<>();
            unmatchedKeys = new HashSet<>();
        }
        List<Map<String, Object>> out = new ArrayList<>(snapshot.size());
        for (Map.Entry<String, Integer> e : snapshot.entrySet()) {
            int sep = e.getKey().indexOf('\0');
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("method", e.getKey().substring(0, sep));
            item.put("path", e.getKey().substring(sep + 1));
            item.put("count", e.getValue());
            out.add(item);
        }
        return out;
    }

    private static void putBack(List<Map<String, Object>> hits) {
        synchronized (LOCK) {
            for (Map<String, Object> h : hits) {
                String key = h.get("method") + "\0" + h.get("path");
                int c = ((Number) h.get("count")).intValue();
                if (counts.containsKey(key)) {
                    counts.put(key, counts.get(key) + c);
                } else if (counts.size() < MAX_KEYS) {
                    counts.put(key, c);
                }
            }
        }
    }

    public static void report() {
        report(5000L);
    }

    public static void report(long timeoutMs) {
        List<Map<String, Object>> hits = take();
        if (hits.isEmpty()) return;
        long deadline = System.currentTimeMillis() + Math.max(0L, timeoutMs);
        try {
            TelemetrySender.waitForRoutes(Math.max(0L, deadline - System.currentTimeMillis()));
            long rem = deadline - System.currentTimeMillis();
            if (rem <= 0) {
                putBack(hits);
                return;
            }
            TelemetrySender.postHits(serviceSupplier.get(), hits, (int) Math.min(Integer.MAX_VALUE, rem));
        } catch (Exception err) {
            putBack(hits);
            Log.debug("could not send request counts of " + hits.size() + " route(s)", err);
        }
    }

    public static void prepareForCheckpoint() {
        synchronized (LOCK) {
            if (task != null) {
                task.cancel(false);
                task = null;
            }
            if (scheduler != null) {
                scheduler.shutdownNow();
                scheduler = null;
            }
        }
    }

    public static void afterRestore() {
        synchronized (LOCK) {
            task = null;
            scheduler = null;
        }
    }

    public static void reset() {
        synchronized (LOCK) {
            counts.clear();
            unmatchedKeys.clear();
            if (task != null) {
                task.cancel(false);
                task = null;
            }
        }
    }
}
