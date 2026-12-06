package io.kova.agent;

import io.kova.agent.context.ContextHolder;
import io.kova.agent.context.RequestContext;
import io.kova.agent.context.Source;
import io.kova.agent.scrub.SecretScrubber;
import io.kova.agent.telemetry.CbomRegistry;
import io.kova.agent.telemetry.FindingReporter;
import io.kova.agent.telemetry.PolicyPoller;
import io.kova.agent.telemetry.RouteCoverage;
import io.kova.agent.telemetry.SarifWriter;
import io.kova.agent.telemetry.TelemetrySender;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;

/**
 * Central runtime engine coordinating configuration, finding emission, RASP blocking, and shutdown.
 */
public final class RuntimeEngine {
    private static volatile Config baseConfig = Config.fromEnv();
    private static volatile Config currentConfig = baseConfig;
    private static final AtomicBoolean INSTALLED = new AtomicBoolean(false);
    private static final AtomicBoolean SHUTDOWN_REGISTERED = new AtomicBoolean(false);

    private RuntimeEngine() {}

    public static Config config() {
        return currentConfig;
    }

    public static void setConfig(Config cfg) {
        Config resolved = cfg == null ? Config.fromEnv() : cfg;
        baseConfig = resolved;
        currentConfig = resolved;
        Log.setDebug(currentConfig.debug);
        int senderTimeout = currentConfig.flushOnRequest
                ? Math.min(5000, currentConfig.flushTimeoutMs)
                : 5000;
        TelemetrySender.configure(
                currentConfig.collector,
                currentConfig.token,
                senderTimeout,
                currentConfig.environment,
                currentConfig.release);
        RouteCoverage.configure(
                RuntimeEngine::serviceName,
                () -> !currentConfig.collector.isEmpty(),
                () -> currentConfig.flushOnRequest);
        CbomRegistry.configure(
                currentConfig.cbomEnabled,
                RuntimeEngine::serviceName,
                () -> currentConfig.environment,
                () -> currentConfig.release,
                () -> currentConfig.appPackages,
                () -> !currentConfig.collector.isEmpty(),
                () -> currentConfig.flushOnRequest);
        PolicyPoller.configure(
                currentConfig.collector,
                currentConfig.token,
                serviceName(),
                currentConfig.policyPollSeconds,
                RuntimeEngine::applyPolicy);
    }

    public static Config applyPolicy(Map<String, Object> policyData) {
        Config base = baseConfig;
        if (base == null) {
            base = Config.fromEnv();
            baseConfig = base;
        }
        Config next = base.withPolicy(policyData);
        currentConfig = next;
        return next;
    }

    public static boolean syncPolicy() {
        return PolicyPoller.syncOnce();
    }

    public static boolean syncPolicy(int timeoutMs) {
        return PolicyPoller.syncOnce(timeoutMs);
    }

    public static boolean isInstalled() {
        return INSTALLED.get();
    }

    public static String serviceName() {
        String s = currentConfig.service;
        if (s != null && !s.isEmpty()) return s;
        String cmd = System.getProperty("sun.java.command", "");
        if (!cmd.isEmpty()) {
            String first = cmd.split("\\s+")[0];
            int slash = Math.max(first.lastIndexOf('/'), first.lastIndexOf('\\'));
            String base = slash >= 0 ? first.substring(slash + 1) : first;
            if (!base.isEmpty()) return base;
        }
        return "java-app";
    }

    /**
     * Deterministically drains queued findings, route discovery, and route hits within a strict
     * fail-open budget so FaaS / AWS Lambda runtimes do not freeze before telemetry leaves the JVM.
     */
    public static void flush() {
        Config cfg = currentConfig;
        flush(cfg != null ? cfg.flushTimeoutMs : Config.DEFAULT_FLUSH_TIMEOUT_MS);
    }

    public static void flush(long timeoutMs) {
        Config cfg = currentConfig;
        if (cfg == null || cfg.collector.isEmpty()) {
            return;
        }
        long budget = Math.max(50L, timeoutMs);
        long deadline = System.currentTimeMillis() + budget;
        try {
            long rem = deadline - System.currentTimeMillis();
            if (rem > 0) {
                TelemetrySender.waitForRoutes(rem);
            }
            rem = deadline - System.currentTimeMillis();
            if (rem > 0) {
                TelemetrySender.flush(rem);
            }
            rem = deadline - System.currentTimeMillis();
            if (rem > 0) {
                RouteCoverage.report(rem);
            }
            rem = deadline - System.currentTimeMillis();
            if (rem > 0 && cfg.cbomEnabled) {
                CbomRegistry.report(rem);
            }
        } catch (Throwable err) {
            Log.debug("flush failed", err);
        }
    }

    public static boolean install(Config cfg) {
        setConfig(cfg);
        if (!currentConfig.enabled) {
            return false;
        }
        if (!INSTALLED.compareAndSet(false, true)) {
            return true;
        }
        ContextHolder.onRequestEnd(ctx -> {
            RouteCoverage.record(ctx);
            Config active = currentConfig;
            if (active != null && !active.collector.isEmpty() && active.flushOnRequest) {
                flush(active.flushTimeoutMs);
            }
        });

        if (SHUTDOWN_REGISTERED.compareAndSet(false, true)) {
            Runtime.getRuntime().addShutdownHook(new Thread(RuntimeEngine::shutdown, "kova-shutdown"));
        }
        return true;
    }

    public static void shutdown() {
        try {
            flush(3000);
            Config cfg = currentConfig;
            if (cfg != null && !cfg.sarif.isEmpty() && !"/dev/null".equals(cfg.output)) {
                List<Map<String, Object>> loaded = SarifWriter.load(cfg.output);
                SarifWriter.write(loaded, cfg.sarif);
            }
            if (cfg != null && cfg.cbomEnabled && !cfg.cbomOutput.isEmpty() && !"/dev/null".equals(cfg.cbomOutput)) {
                CbomRegistry.writeCbom(cfg.cbomOutput);
            }
            if (cfg != null && !cfg.quiet && FindingReporter.count() > 0) {
                Log.info(FindingReporter.count() + " finding(s) written to " + cfg.output);
            }
        } catch (Throwable err) {
            Log.debug("shutdown flush failed", err);
        }
    }

    public static Map<String, Object> emit(RequestContext ctx, String ruleName, int cwe, String kind,
                                           String confidence, String message, String sink,
                                           String sinkValue, Source source) {
        return emit(ctx, ruleName, cwe, kind, confidence, message, sink, sinkValue, source, null, true, false, true);
    }

    public static Map<String, Object> emit(RequestContext ctx, String ruleName, int cwe, String kind,
                                           String confidence, String message, String sink,
                                           String sinkValue, Source source,
                                           Map<String, Object> explicitLocation,
                                           boolean blockable, boolean redact, boolean repeat) {
        Config cfg = currentConfig;
        if (!cfg.enabled || cfg.disabled.contains(ruleName)) {
            return null;
        }
        Rules.Rule known = Rules.ALL.get(ruleName);
        String severity = known != null ? known.severity : "medium";
        int resolvedCwe = cwe > 0 ? cwe : (known != null ? known.cwe : 0);

        String safeSinkValue = sinkValue == null ? "" : sinkValue;
        String safeVal = (source != null && source.value != null) ? source.value : "";
        if (!safeVal.isEmpty() && (redact || SecretScrubber.isSensitiveSource(source))) {
            safeSinkValue = safeSinkValue.replace(safeVal, "<redacted>");
            safeVal = "<redacted>";
        }
        safeSinkValue = SecretScrubber.scrubSecrets(ctx, safeSinkValue);

        Map<String, Object> srcMap = new LinkedHashMap<>();
        srcMap.put("origin", source != null ? source.origin : "unknown");
        srcMap.put("name", source != null ? source.name : "");
        srcMap.put("value", clip(safeVal, 200));

        Map<String, Object> reqMap = new LinkedHashMap<>();
        reqMap.put("method", ctx != null ? ctx.getMethod() : "GET");
        reqMap.put("path", ctx != null ? ctx.getPath() : "/");
        reqMap.put("framework", ctx != null ? ctx.getFramework() : "servlet");

        boolean blocked = cfg.shouldBlock(ruleName, kind, blockable);

        Map<String, Object> finding = new LinkedHashMap<>();
        finding.put("rule", ruleName);
        if (resolvedCwe > 0) {
            finding.put("cwe", "CWE-" + resolvedCwe);
        }
        finding.put("kind", kind);
        finding.put("severity", severity);
        finding.put("confidence", confidence == null ? "high" : confidence);
        finding.put("message", message == null ? ruleName : message);
        finding.put("sink", sink == null ? "" : sink);
        finding.put("sink_value", clip(safeSinkValue, 500));
        finding.put("source", srcMap);
        finding.put("request", reqMap);
        finding.put("service", serviceName());
        finding.put("mode", cfg.mode);
        finding.put("blocked", blocked);
        if (!cfg.environment.isEmpty()) {
            finding.put("environment", cfg.environment);
        }
        if (!cfg.release.isEmpty()) {
            finding.put("release", cfg.release);
        }
        finding.putAll(Identity.fields());

        FindingReporter.record(finding, cfg.output, cfg.quiet, cfg.appPackages, explicitLocation, repeat);
        return finding;
    }

    /**
     * Fail-open sink guard: runs analysis under ContextHolder.guard() and throws KovaBlockedException
     * if block mode triggers an exploit finding.
     */
    public static Map<String, Object> guarded(Function<RequestContext, Map<String, Object>> analyzer) {
        if (!currentConfig.enabled || ContextHolder.isBusy()) return null;
        RequestContext ctx = ContextHolder.current();
        if (ctx == null) return null;
        Map<String, Object> finding = null;
        try (ContextHolder.Scope ignored = ContextHolder.guard()) {
            finding = analyzer.apply(ctx);
        } catch (Throwable err) {
            Log.debug("analysis failed", err);
            return null;
        }
        if (finding != null && Boolean.TRUE.equals(finding.get("blocked"))) {
            ctx.getNotes().put("blocked", finding);
            throw new KovaBlockedException(finding);
        }
        return finding;
    }

    public static void reset() {
        PolicyPoller.reset();
        FindingReporter.reset();
        RouteCoverage.reset();
        CbomRegistry.reset();
        TelemetrySender.reset();
        ContextHolder.clearForTests();
    }

    private static String clip(String text, int limit) {
        if (text == null) return "";
        return text.length() <= limit ? text : text.substring(0, limit - 3) + "...";
    }
}
