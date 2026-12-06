package io.kova.agent;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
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
    public static final int DEFAULT_POLICY_POLL_SECONDS = 30;
    public static final int MAX_POLICY_POLL_SECONDS = 3600;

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
    public final Set<String> blockRules;
    public final Set<String> unblockRules;
    public final List<String> excludePaths;
    public final String environment;
    public final String release;
    public final int policyPollSeconds;
    public final Set<String> appPackages;
    public final boolean flushOnRequest;
    public final int flushTimeoutMs;
    public final boolean cbomEnabled;
    public final String cbomOutput;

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
        this.disabled = Collections.unmodifiableSet(normalizeRuleSet(b.disabled));
        this.blockRules = Collections.unmodifiableSet(normalizeRuleSet(b.blockRules));
        this.unblockRules = Collections.unmodifiableSet(normalizeRuleSet(b.unblockRules));
        this.excludePaths = Collections.unmodifiableList(normalizePathList(b.excludePaths));
        this.environment = cleanEnvTag(b.environment);
        this.release = cleanReleaseTag(b.release);
        this.policyPollSeconds = clampPollSeconds(b.policyPollSeconds);
        this.appPackages = Collections.unmodifiableSet(new HashSet<>(b.appPackages));
        this.flushOnRequest = b.flushOnRequest;
        this.flushTimeoutMs = clampFlushTimeout(b.flushTimeoutMs);
        this.cbomEnabled = b.cbomEnabled;
        String rawCbom = b.cbomOutput == null ? "" : b.cbomOutput.trim();
        this.cbomOutput = (rawCbom.isEmpty() || "/dev/null".equals(rawCbom)) ? rawCbom : toAbsPath(rawCbom);
    }

    /**
     * True when a finding must be blocked. In block mode, ALL blockable exploit rules are blocked
     * by default unless listed in {@code unblockRules} (or narrowed by a non-empty {@code blockRules}).
     */
    public boolean shouldBlock(String ruleName, String kind, boolean blockable) {
        if (!blockable || !"exploit".equals(kind)) {
            return false;
        }
        if (!"block".equals(mode)) {
            return false;
        }
        if (ruleName == null) {
            return false;
        }
        String name = ruleName.trim().toLowerCase(Locale.ROOT);
        if (name.isEmpty() || disabled.contains(name) || unblockRules.contains(name)) {
            return false;
        }
        if (!blockRules.isEmpty()) {
            return blockRules.contains(name);
        }
        return true;
    }

    public boolean isPathExcluded(String path) {
        if (excludePaths.isEmpty()) {
            return false;
        }
        String clean = (path == null || path.isEmpty()) ? "/" : path;
        int q = clean.indexOf('?');
        if (q >= 0) {
            clean = clean.substring(0, q);
            if (clean.isEmpty()) clean = "/";
        }
        for (String pattern : excludePaths) {
            if (globMatch(pattern, clean)) {
                return true;
            }
        }
        return false;
    }

    public boolean shouldInspectPath(String path) {
        return enabled && !isPathExcluded(path);
    }

    /**
     * Linear-time wildcard ('*') glob match without regex backtracking (ReDoS-safe).
     */
    public static boolean globMatch(String pattern, String text) {
        if (pattern == null || text == null) return false;
        int p = 0;
        int t = 0;
        int star = -1;
        int match = 0;
        int plen = pattern.length();
        int tlen = text.length();
        while (t < tlen) {
            if (p < plen && pattern.charAt(p) == text.charAt(t)) {
                p++;
                t++;
            } else if (p < plen && pattern.charAt(p) == '*') {
                star = p;
                match = t;
                p++;
            } else if (star != -1) {
                p = star + 1;
                match++;
                t = match;
            } else {
                return false;
            }
        }
        while (p < plen && pattern.charAt(p) == '*') {
            p++;
        }
        return p == plen;
    }

    /**
     * Overlay non-null live policy fields onto this (baseline) Config.
     */
    public Config withPolicy(Map<String, Object> policy) {
        if (policy == null) {
            return this;
        }
        Builder b = toBuilder();
        Object en = policy.get("enabled");
        if (en instanceof Boolean) {
            b.enabled = (Boolean) en;
        }
        Object mObj = policy.get("mode");
        if (mObj instanceof String) {
            String m = ((String) mObj).trim().toLowerCase(Locale.ROOT);
            if ("block".equals(m) || "report".equals(m)) {
                b.mode = m;
            }
        }
        if (policy.get("block_rules") instanceof Collection<?>) {
            b.blockRules = toStringSet((Collection<?>) policy.get("block_rules"));
        }
        if (policy.get("unblock_rules") instanceof Collection<?>) {
            b.unblockRules = toStringSet((Collection<?>) policy.get("unblock_rules"));
        }
        if (policy.get("disabled_rules") instanceof Collection<?>) {
            b.disabled = toStringSet((Collection<?>) policy.get("disabled_rules"));
        }
        if (policy.get("exclude_paths") instanceof Collection<?>) {
            b.excludePaths = toStringList((Collection<?>) policy.get("exclude_paths"));
        }
        return b.build();
    }

    public Builder toBuilder() {
        Builder b = new Builder();
        b.enabled = this.enabled;
        b.mode = this.mode;
        b.output = this.output;
        b.sarif = this.sarif;
        b.service = this.service;
        b.minLength = this.minLength;
        b.quiet = this.quiet;
        b.debug = this.debug;
        b.collector = this.collector;
        b.token = this.token;
        b.disabled = new HashSet<>(this.disabled);
        b.blockRules = new HashSet<>(this.blockRules);
        b.unblockRules = new HashSet<>(this.unblockRules);
        b.excludePaths = new ArrayList<>(this.excludePaths);
        b.environment = this.environment;
        b.release = this.release;
        b.policyPollSeconds = this.policyPollSeconds;
        b.appPackages = new HashSet<>(this.appPackages);
        b.flushOnRequest = this.flushOnRequest;
        b.flushTimeoutMs = this.flushTimeoutMs;
        b.cbomEnabled = this.cbomEnabled;
        b.cbomOutput = this.cbomOutput;
        return b;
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

    private static int clampPollSeconds(int secs) {
        if (secs <= 0) return 0;
        return Math.min(MAX_POLICY_POLL_SECONDS, secs);
    }

    private static Set<String> normalizeRuleSet(Collection<String> raw) {
        Set<String> out = new HashSet<>();
        if (raw == null) return out;
        for (String s : raw) {
            if (s == null) continue;
            String clean = s.trim().toLowerCase(Locale.ROOT);
            if (!clean.isEmpty()) out.add(clean);
        }
        return out;
    }

    private static List<String> normalizePathList(Collection<String> raw) {
        LinkedHashSet<String> seen = new LinkedHashSet<>();
        if (raw != null) {
            for (String s : raw) {
                if (s == null) continue;
                String pat = s.trim();
                if (pat.isEmpty()) continue;
                if (!pat.startsWith("/") && !pat.startsWith("*")) {
                    pat = "/" + pat;
                }
                seen.add(pat);
            }
        }
        return new ArrayList<>(seen);
    }

    private static Set<String> toStringSet(Collection<?> raw) {
        Set<String> out = new HashSet<>();
        for (Object item : raw) {
            if (item instanceof String) {
                String clean = ((String) item).trim().toLowerCase(Locale.ROOT);
                if (!clean.isEmpty()) out.add(clean);
            }
        }
        return out;
    }

    private static List<String> toStringList(Collection<?> raw) {
        List<String> out = new ArrayList<>();
        for (Object item : raw) {
            if (item instanceof String) {
                String clean = ((String) item).trim();
                if (!clean.isEmpty()) out.add(clean);
            }
        }
        return out;
    }

    private static String cleanEnvTag(String raw) {
        if (raw == null) return "";
        String lower = raw.trim().toLowerCase(Locale.ROOT);
        if (lower.isEmpty()) return "";
        StringBuilder sb = new StringBuilder(Math.min(40, lower.length()));
        for (int i = 0; i < lower.length() && sb.length() < 40; i++) {
            char c = lower.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static String cleanReleaseTag(String raw) {
        if (raw == null) return "";
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) return "";
        StringBuilder sb = new StringBuilder(Math.min(80, trimmed.length()));
        for (int i = 0; i < trimmed.length() && sb.length() < 80; i++) {
            char c = trimmed.charAt(i);
            if (c >= 0x20 && c != 0x7f) {
                sb.append(c);
            }
        }
        return sb.toString();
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
        int defaultPoll = serverless ? 0 : DEFAULT_POLICY_POLL_SECONDS;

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
        b.blockRules = parseCsv(pick("blockRules", "IAST_BLOCK_RULES", argsMap, env, ""));
        b.unblockRules = parseCsv(pick("unblockRules", "IAST_UNBLOCK_RULES", argsMap, env, ""));
        b.excludePaths = parseCsvList(pick("excludePaths", "IAST_EXCLUDE_PATHS", argsMap, env, ""));
        b.environment = pick("env", "IAST_ENV", argsMap, env, "");
        b.release = pick("release", "IAST_RELEASE", argsMap, env, "");
        b.policyPollSeconds = clampPollSeconds(
                parseInt(pick("policyPollSeconds", "IAST_POLICY_POLL_SECONDS", argsMap, env), defaultPoll));
        b.appPackages = parseCsv(pick("appPackages", "IAST_APP_PACKAGES", argsMap, env, ""));
        b.flushOnRequest = parseFlag(pick("flushOnRequest", "IAST_FLUSH_ON_REQUEST", argsMap, env), serverless);
        b.flushTimeoutMs = clampFlushTimeout(parseInt(pick("flushTimeoutMs", "IAST_FLUSH_TIMEOUT_MS", argsMap, env), DEFAULT_FLUSH_TIMEOUT_MS));
        b.cbomEnabled = parseFlag(pick("cbomEnabled", "IAST_CBOM", argsMap, env), true);
        b.cbomOutput = pick("cbom", "IAST_CBOM_OUTPUT", argsMap, env, "");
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
        for (String part : raw.split("[,;]")) {
            String clean = part.trim();
            if (!clean.isEmpty()) set.add(clean);
        }
        return set;
    }

    private static List<String> parseCsvList(String raw) {
        List<String> list = new ArrayList<>();
        if (raw == null || raw.trim().isEmpty()) return list;
        for (String part : raw.split("[,;]")) {
            String clean = part.trim();
            if (!clean.isEmpty()) list.add(clean);
        }
        return list;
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
        public Set<String> blockRules = new HashSet<>();
        public Set<String> unblockRules = new HashSet<>();
        public List<String> excludePaths = new ArrayList<>();
        public String environment = "";
        public String release = "";
        public int policyPollSeconds = DEFAULT_POLICY_POLL_SECONDS;
        public Set<String> appPackages = new HashSet<>();
        public boolean flushOnRequest = false;
        public int flushTimeoutMs = DEFAULT_FLUSH_TIMEOUT_MS;
        public boolean cbomEnabled = true;
        public String cbomOutput = "";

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
        public Builder blockRules(Set<String> v) { this.blockRules = v == null ? new HashSet<>() : new HashSet<>(v); return this; }
        public Builder unblockRules(Set<String> v) { this.unblockRules = v == null ? new HashSet<>() : new HashSet<>(v); return this; }
        public Builder excludePaths(List<String> v) { this.excludePaths = v == null ? new ArrayList<>() : new ArrayList<>(v); return this; }
        public Builder environment(String v) { this.environment = v == null ? "" : v; return this; }
        public Builder release(String v) { this.release = v == null ? "" : v; return this; }
        public Builder policyPollSeconds(int v) { this.policyPollSeconds = v; return this; }
        public Builder appPackages(Set<String> v) { this.appPackages = v == null ? new HashSet<>() : new HashSet<>(v); return this; }
        public Builder flushOnRequest(boolean v) { this.flushOnRequest = v; return this; }
        public Builder flushTimeoutMs(int v) { this.flushTimeoutMs = v; return this; }
        public Builder cbomEnabled(boolean v) { this.cbomEnabled = v; return this; }
        public Builder cbomOutput(String v) { this.cbomOutput = v == null ? "" : v; return this; }

        public Config build() {
            return new Config(this);
        }
    }
}
