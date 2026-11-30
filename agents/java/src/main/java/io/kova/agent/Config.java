package io.kova.agent;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Configuration parsed from IAST_* environment variables and optional -javaagent arguments.
 */
public final class Config {
    public static final int DEFAULT_FLUSH_TIMEOUT_MS = 1500;
    public static final int MIN_FLUSH_TIMEOUT_MS = 50;
    public static final int MAX_FLUSH_TIMEOUT_MS = 10000;

    public final boolean enabled;
    public final String mode;
    public final String output;
    public final String sarif;
    public final String service;
    public final int minLength;
    public final boolean quiet;
    public final boolean debug;
    public final String collector;
    public final String token;
    public final Set<String> disabled;
    public final Set<String> appPackages;
    public final boolean flushOnRequest;
    public final int flushTimeoutMs;

    private Config(Builder b) {
        this.enabled = b.enabled;
        String m = b.mode == null ? "report" : b.mode.trim().toLowerCase(Locale.ROOT);
        this.mode = ("block".equals(m) || "report".equals(m)) ? m : "report";
        String out = (b.output == null || b.output.trim().isEmpty()) ? "iast-findings.jsonl" : b.output.trim();
        this.output = "/dev/null".equals(out) ? out : toAbsPath(out);
        this.sarif = (b.sarif == null || b.sarif.trim().isEmpty()) ? "" : toAbsPath(b.sarif.trim());
        this.service = b.service == null ? "" : b.service.trim();
        this.minLength = Math.max(1, b.minLength);
        this.quiet = b.quiet;
        this.debug = b.debug;
        this.collector = b.collector == null ? "" : b.collector.trim();
        this.token = b.token == null ? "" : b.token.trim();
        this.disabled = Collections.unmodifiableSet(new HashSet<>(b.disabled));
        this.appPackages = Collections.unmodifiableSet(new HashSet<>(b.appPackages));
        this.flushOnRequest = b.flushOnRequest;
        this.flushTimeoutMs = clampFlushTimeout(b.flushTimeoutMs);
    }

    public static String detectServerlessPlatform(Map<String, String> env) {
        Map<String, String> src = env == null ? System.getenv() : env;
        if (nonEmpty(src.get("AWS_LAMBDA_FUNCTION_NAME"))) {
            return "aws-lambda";
        }
        if (nonEmpty(src.get("FUNCTION_TARGET"))) {
            return "gcp-functions";
        }
        if (nonEmpty(src.get("K_SERVICE"))) {
            if (nonEmpty(src.get("FUNCTION_SIGNATURE_TYPE"))) {
                return "gcp-functions";
            }
            return "gcp-cloud-run";
        }
        if (nonEmpty(src.get("FUNCTIONS_WORKER_RUNTIME"))) {
            return "azure-functions";
        }
        return "";
    }

    public static boolean isServerless(Map<String, String> env) {
        return !detectServerlessPlatform(env).isEmpty();
    }

    public static String serverlessServiceName(Map<String, String> env) {
        Map<String, String> src = env == null ? System.getenv() : env;
        String[] keys = {"AWS_LAMBDA_FUNCTION_NAME", "K_SERVICE", "FUNCTION_TARGET"};
        for (String key : keys) {
            String val = src.get(key);
            if (nonEmpty(val)) {
                return val.trim();
            }
        }
        if (nonEmpty(src.get("FUNCTIONS_WORKER_RUNTIME"))) {
            String site = src.get("WEBSITE_SITE_NAME");
            if (nonEmpty(site)) {
                return site.trim();
            }
        }
        return "";
    }

    private static boolean nonEmpty(String s) {
        return s != null && !s.trim().isEmpty();
    }

    private static int clampFlushTimeout(int ms) {
        return Math.max(MIN_FLUSH_TIMEOUT_MS, Math.min(MAX_FLUSH_TIMEOUT_MS, ms));
    }

    private static String toAbsPath(String p) {
        try {
            Path path = Paths.get(p).toAbsolutePath().normalize();
            return path.toString();
        } catch (Exception ignored) {
            return p;
        }
    }

    public static Config fromEnv() {
        return fromEnv(System.getenv(), null);
    }

    public static Config fromEnv(Map<String, String> env, String agentArgs) {
        Map<String, String> argsMap = parseAgentArgs(agentArgs);
        boolean serverless = isServerless(env);
        String defaultOutput = serverless
                ? Paths.get(System.getProperty("java.io.tmpdir", "/tmp"), "iast-findings.jsonl").toString()
                : "iast-findings.jsonl";
        String svc = pick("service", "IAST_SERVICE", argsMap, env, "");
        if (!nonEmpty(svc)) {
            svc = serverlessServiceName(env);
        }
        String out = pick("output", "IAST_OUTPUT", argsMap, env, "");
        if (!nonEmpty(out)) {
            out = defaultOutput;
        }

        Builder b = new Builder();
        b.enabled = parseFlag(pick("enabled", "IAST_ENABLED", argsMap, env), true);
        b.mode = pick("mode", "IAST_MODE", argsMap, env, "report");
        b.output = out;
        b.sarif = pick("sarif", "IAST_SARIF", argsMap, env, "");
        b.service = svc;
        b.minLength = parseInt(pick("minLength", "IAST_MIN_LENGTH", argsMap, env), 3);
        b.quiet = parseFlag(pick("quiet", "IAST_QUIET", argsMap, env), false);
        b.debug = parseFlag(pick("debug", "IAST_DEBUG", argsMap, env), false);
        b.collector = pick("collector", "IAST_COLLECTOR", argsMap, env, "");
        b.token = pick("token", "IAST_TOKEN", argsMap, env, "");
        b.disabled = parseCsv(pick("disable", "IAST_DISABLE", argsMap, env, ""));
        b.appPackages = parseCsv(pick("appPackages", "IAST_APP_PACKAGES", argsMap, env, ""));
        b.flushOnRequest = parseFlag(pick("flushOnRequest", "IAST_FLUSH_ON_REQUEST", argsMap, env), serverless);
        b.flushTimeoutMs = clampFlushTimeout(parseInt(pick("flushTimeoutMs", "IAST_FLUSH_TIMEOUT_MS", argsMap, env), DEFAULT_FLUSH_TIMEOUT_MS));
        return b.build();
    }

    private static Map<String, String> parseAgentArgs(String agentArgs) {
        Map<String, String> out = new HashMap<>();
        if (agentArgs == null || agentArgs.trim().isEmpty()) {
            return out;
        }
        for (String pair : agentArgs.split(",")) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                out.put(pair.substring(0, eq).trim(), pair.substring(eq + 1).trim());
            }
        }
        return out;
    }

    private static String pick(String argKey, String envKey, Map<String, String> args, Map<String, String> env) {
        return pick(argKey, envKey, args, env, null);
    }

    private static String pick(String argKey, String envKey, Map<String, String> args, Map<String, String> env, String def) {
        if (args != null && args.containsKey(argKey)) {
            return args.get(argKey);
        }
        if (env != null && env.containsKey(envKey)) {
            return env.get(envKey);
        }
        return def;
    }

    private static boolean parseFlag(String raw, boolean def) {
        if (raw == null || raw.trim().isEmpty()) return def;
        String v = raw.trim().toLowerCase(Locale.ROOT);
        return "1".equals(v) || "true".equals(v) || "yes".equals(v) || "on".equals(v);
    }

    private static int parseInt(String raw, int def) {
        if (raw == null || raw.trim().isEmpty()) return def;
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException ignored) {
            return def;
        }
    }

    private static Set<String> parseCsv(String raw) {
        Set<String> set = new HashSet<>();
        if (raw == null || raw.trim().isEmpty()) return set;
        for (String part : raw.split(",")) {
            String clean = part.trim();
            if (!clean.isEmpty()) set.add(clean);
        }
        return set;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        public boolean enabled = true;
        public String mode = "report";
        public String output = "iast-findings.jsonl";
        public String sarif = "";
        public String service = "";
        public int minLength = 3;
        public boolean quiet = false;
        public boolean debug = false;
        public String collector = "";
        public String token = "";
        public Set<String> disabled = new HashSet<>();
        public Set<String> appPackages = new HashSet<>();
        public boolean flushOnRequest = false;
        public int flushTimeoutMs = DEFAULT_FLUSH_TIMEOUT_MS;

        public Builder enabled(boolean v) { this.enabled = v; return this; }
        public Builder mode(String v) { this.mode = v; return this; }
        public Builder output(String v) { this.output = v; return this; }
        public Builder sarif(String v) { this.sarif = v; return this; }
        public Builder service(String v) { this.service = v; return this; }
        public Builder minLength(int v) { this.minLength = v; return this; }
        public Builder quiet(boolean v) { this.quiet = v; return this; }
        public Builder debug(boolean v) { this.debug = v; return this; }
        public Builder collector(String v) { this.collector = v; return this; }
        public Builder token(String v) { this.token = v; return this; }
        public Builder disabled(Set<String> v) { this.disabled = v == null ? new HashSet<>() : new HashSet<>(v); return this; }
        public Builder appPackages(Set<String> v) { this.appPackages = v == null ? new HashSet<>() : new HashSet<>(v); return this; }
        public Builder flushOnRequest(boolean v) { this.flushOnRequest = v; return this; }
        public Builder flushTimeoutMs(int v) { this.flushTimeoutMs = v; return this; }

        public Config build() {
            return new Config(this);
        }
    }
}
