package io.kova.agent.telemetry;

import io.kova.agent.Identity;
import io.kova.agent.Rules;
import io.kova.agent.json.Json;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Loads deduplicated JSONL findings and exports SARIF 2.1.0 matching Python and Node.js agents.
 */
public final class SarifWriter {
    private static final Map<String, String> LEVEL = Map.of(
            "critical", "error", "high", "error", "medium", "warning", "low", "note"
    );
    private static final Map<String, String> SCORE = Map.of(
            "critical", "9.5", "high", "8.0", "medium", "5.5", "low", "3.0"
    );

    private SarifWriter() {}

    public static String escapeSarifText(Object value) {
        if (value == null) return "";
        String s = value.toString();
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' || c == '[' || c == ']' || c == '{' || c == '}') {
                sb.append('\\');
            }
            sb.append(c);
        }
        return sb.toString();
    }

    @SuppressWarnings("unchecked")
    public static List<Map<String, Object>> load(String jsonlPath) {
        Path path = Paths.get(jsonlPath);
        if (!Files.exists(path)) return List.of();
        List<Map<String, Object>> findings = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        try {
            for (String line : Files.readAllLines(path, StandardCharsets.UTF_8)) {
                if (line.trim().isEmpty()) continue;
                try {
                    Object parsed = Json.parse(line);
                    if (parsed instanceof Map) {
                        Map<String, Object> f = (Map<String, Object>) parsed;
                        String k = FindingReporter.findingKey(f);
                        if (seen.add(k)) {
                            findings.add(f);
                        }
                    }
                } catch (Exception ignored) {
                    // skip malformed line
                }
            }
        } catch (IOException ignored) {
            return List.of();
        }

        findings.sort(Comparator
                .comparingInt((Map<String, Object> f) -> severityRank(f.get("severity")))
                .thenComparing(f -> {
                    Map<String, Object> loc = (Map<String, Object>) f.get("location");
                    return loc == null || loc.get("file") == null ? "" : loc.get("file").toString();
                })
                .thenComparingInt(f -> {
                    Map<String, Object> loc = (Map<String, Object>) f.get("location");
                    return loc == null ? 0 : safeInt(loc.get("line"), 0);
                }));
        return findings;
    }

    private static int severityRank(Object sev) {
        if (sev == null) return Rules.SEVERITY_ORDER.size();
        int idx = Rules.SEVERITY_ORDER.indexOf(sev.toString());
        return idx >= 0 ? idx : Rules.SEVERITY_ORDER.size();
    }

    private static int safeInt(Object v, int def) {
        if (v instanceof Number) return ((Number) v).intValue();
        if (v == null) return def;
        try {
            return Integer.parseInt(v.toString());
        } catch (NumberFormatException ignored) {
            return def;
        }
    }

    private static String pascalCase(String ruleId) {
        StringBuilder sb = new StringBuilder();
        for (String part : ruleId.split("-")) {
            if (!part.isEmpty()) {
                sb.append(Character.toUpperCase(part.charAt(0))).append(part.substring(1));
            }
        }
        return sb.length() == 0 ? "Finding" : sb.toString();
    }

    @SuppressWarnings("unchecked")
    private static String fingerprint(Map<String, Object> f, String uri) {
        Map<String, Object> loc = (Map<String, Object>) f.get("location");
        Map<String, Object> src = (Map<String, Object>) f.get("source");
        List<Object> parts = new ArrayList<>();
        parts.add(f.get("rule"));
        parts.add(f.get("kind"));
        parts.add(uri);
        parts.add(loc == null ? null : loc.get("function"));
        parts.add(f.get("sink"));
        parts.add(src == null ? null : src.get("origin"));
        parts.add(src == null ? null : src.get("name"));
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(Json.stringify(parts).getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(32);
            for (int i = 0; i < 16; i++) {
                hex.append(String.format("%02x", digest[i]));
            }
            return hex.toString();
        } catch (Exception e) {
            return Integer.toHexString(parts.hashCode());
        }
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> toSarif(List<Map<String, Object>> findings) {
        Map<String, Map<String, Object>> rulesMap = new LinkedHashMap<>();
        for (Map.Entry<String, Rules.Rule> e : Rules.ALL.entrySet()) {
            String id = e.getKey();
            Rules.Rule r = e.getValue();
            Map<String, Object> ruleObj = new LinkedHashMap<>();
            ruleObj.put("id", id);
            ruleObj.put("name", pascalCase(id));
            ruleObj.put("shortDescription", Map.of("text", r.title));
            ruleObj.put("fullDescription", Map.of("text", r.summary + " Found at runtime by Kova (CWE-" + r.cwe + ")."));
            ruleObj.put("helpUri", "https://cwe.mitre.org/data/definitions/" + r.cwe + ".html");
            ruleObj.put("defaultConfiguration", Map.of("level", LEVEL.getOrDefault(r.severity, "warning")));
            ruleObj.put("properties", Map.of(
                    "tags", List.of("security", "external/cwe/cwe-" + r.cwe),
                    "security-severity", SCORE.getOrDefault(r.severity, "5.5")
            ));
            rulesMap.put(id, ruleObj);
        }

        List<Map<String, Object>> results = new ArrayList<>();
        for (Map<String, Object> f : findings) {
            String ruleId = f.get("rule") == null ? "finding" : f.get("rule").toString();
            String sev = f.get("severity") == null ? "medium" : f.get("severity").toString();
            if (!rulesMap.containsKey(ruleId)) {
                Map<String, Object> custom = new LinkedHashMap<>();
                custom.put("id", ruleId);
                custom.put("name", pascalCase(ruleId));
                custom.put("shortDescription", Map.of("text", ruleId.replace('-', ' ')));
                custom.put("defaultConfiguration", Map.of("level", LEVEL.getOrDefault(sev, "warning")));
                custom.put("properties", Map.of(
                        "tags", List.of("security"),
                        "security-severity", SCORE.getOrDefault(sev, "5.5")
                ));
                rulesMap.put(ruleId, custom);
            }

            Map<String, Object> loc = (Map<String, Object>) f.get("location");
            Map<String, Object> src = (Map<String, Object>) f.get("source");
            String uri = (loc == null || loc.get("relative") == null || "?".equals(loc.get("relative")))
                    ? "unknown" : loc.get("relative").toString().replace('\\', '/');
            int line = Math.max(1, loc == null ? 1 : safeInt(loc.get("line"), 1));

            String msgText = escapeSarifText(f.getOrDefault("message", ruleId)) + ": "
                    + escapeSarifText(src == null ? "" : src.get("origin"))
                    + " value '" + escapeSarifText(src == null ? "" : src.get("name"))
                    + "' reached " + escapeSarifText(f.get("sink"));
            if (Boolean.TRUE.equals(f.get("blocked"))) {
                msgText += " (blocked)";
            }

            Map<String, Object> props = new LinkedHashMap<>();
            for (String k : List.of("kind", "severity", "confidence", "cwe", "sink", "sink_value",
                    "source", "request", "blocked", "service", "stack")) {
                props.put(k, f.get(k));
            }

            Map<String, Object> result = new LinkedHashMap<>();
            result.put("ruleId", ruleId);
            result.put("level", LEVEL.getOrDefault(sev, "warning"));
            result.put("message", Map.of("text", msgText));
            result.put("locations", List.of(Map.of(
                    "physicalLocation", Map.of(
                            "artifactLocation", Map.of("uri", uri),
                            "region", Map.of("startLine", line)
                    )
            )));
            result.put("partialFingerprints", Map.of("iastFinding/v2", fingerprint(f, uri)));
            result.put("properties", props);
            results.add(result);
        }

        Map<String, Object> driver = new LinkedHashMap<>();
        driver.put("name", "kova");
        driver.put("version", Identity.AGENT_VERSION);
        driver.put("rules", new ArrayList<>(rulesMap.values()));

        Map<String, Object> run = new LinkedHashMap<>();
        run.put("tool", Map.of("driver", driver));
        run.put("results", results);

        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("$schema", "https://json.schemastore.org/sarif-2.1.0.json");
        doc.put("version", "2.1.0");
        doc.put("runs", List.of(run));
        return doc;
    }

    public static void write(List<Map<String, Object>> findings, String outputPath) throws IOException {
        Path p = Paths.get(outputPath).toAbsolutePath();
        if (p.getParent() != null && !Files.isDirectory(p.getParent())) {
            Files.createDirectories(p.getParent());
        }
        String content = Json.stringifyPretty(toSarif(findings)) + "\n";
        Files.writeString(p, content, StandardCharsets.UTF_8);
    }
}
