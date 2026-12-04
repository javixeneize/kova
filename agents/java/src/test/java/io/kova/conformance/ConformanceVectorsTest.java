package io.kova.conformance;

import io.kova.agent.Config;
import io.kova.agent.RuntimeEngine;
import io.kova.agent.context.ContextHolder;
import io.kova.agent.context.RequestContext;
import io.kova.agent.context.Source;
import io.kova.agent.json.Json;
import io.kova.agent.sinks.ResponseInspector;
import io.kova.agent.sinks.SinkAnalyzer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Kova cross-language conformance runner for Java: executes every applicable vector in
 * `spec/vectors/*.json` and asserts 100% agreement with Python and Node.js agents.
 */
class ConformanceVectorsTest {
    private static final String LANGUAGE = "java";
    private static final Map<String, Integer> RANK = Map.of("none", 0, "vulnerable", 1, "exploit", 2);

    @TempDir
    static Path tempDir;

    @BeforeAll
    static void setup() {
        RuntimeEngine.reset();
        RuntimeEngine.setConfig(Config.builder()
                .output(tempDir.resolve("conformance.jsonl").toString())
                .service("conformance")
                .mode("report")
                .quiet(true)
                .build());
    }

    @AfterAll
    static void tearDown() {
        RuntimeEngine.reset();
    }

    private static Path resolveVectorsDir() {
        Path p = Paths.get("..", "..", "spec", "vectors").toAbsolutePath().normalize();
        if (Files.isDirectory(p)) return p;
        return Paths.get("spec", "vectors").toAbsolutePath().normalize();
    }

    @SuppressWarnings("unchecked")
    private static boolean applies(Map<String, Object> vector) {
        Object langs = vector.get("languages");
        if (!(langs instanceof List<?>)) return true;
        return ((List<?>) langs).contains(LANGUAGE);
    }

    @SuppressWarnings("unchecked")
    private static String[] runVector(Map<String, Object> vector) {
        List<String> values = new ArrayList<>();
        Object rawInput = vector.get("input");
        if (rawInput instanceof String) {
            values.add((String) rawInput);
        } else if (rawInput instanceof List<?>) {
            for (Object item : (List<?>) rawInput) {
                if (item != null) values.add(item.toString());
            }
        }
        List<Source> sources = new ArrayList<>();
        for (int i = 0; i < values.size(); i++) {
            sources.add(new Source("query", "p" + i, values.get(i)));
        }

        RequestContext ctx = new RequestContext("conformance", "GET", "/conformance", () -> sources);
        Object escaped = vector.get("escaped");
        if ("filter".equals(escaped)) {
            ctx.getNotes().put(SinkAnalyzer.LDAP_FILTER_ESCAPED, new HashSet<>(values));
        } else if ("dn".equals(escaped)) {
            ctx.getNotes().put(SinkAnalyzer.LDAP_DN_ESCAPED, new HashSet<>(values));
        }

        List<Map<String, Object>> findings = new ArrayList<>();
        try (ContextHolder.Scope ignored = ContextHolder.enter(ctx, false)) {
            String sink = String.valueOf(vector.get("sink"));
            switch (sink) {
                case "sql":
                    addIfNotNull(findings, SinkAnalyzer.analyzeSql(ctx, str(vector.get("statement")), "sql",
                            vector.get("dialect") == null ? "sqlite" : str(vector.get("dialect"))));
                    break;
                case "shell":
                    addIfNotNull(findings, SinkAnalyzer.analyzeShell(ctx, str(vector.get("command")), "shell"));
                    break;
                case "argv": {
                    List<String> argv = new ArrayList<>();
                    for (Object o : (List<?>) vector.get("argv")) argv.add(o.toString());
                    addIfNotNull(findings, SinkAnalyzer.checkArgvOrSubshell(ctx, argv, "exec"));
                    break;
                }
                case "path":
                    addIfNotNull(findings, SinkAnalyzer.analyzePath(ctx, str(vector.get("path")), "file"));
                    break;
                case "fetch": {
                    String url = str(vector.get("url"));
                    addIfNotNull(findings, SinkAnalyzer.analyzeFetch(ctx, url, "fetch"));
                    Source src = SinkAnalyzer.sourceForFetch(ctx, url);
                    if (src != null && vector.get("redirects") instanceof List<?>) {
                        ctx.getNotes().put(SinkAnalyzer.ACTIVE_FETCH_SOURCE, src);
                        for (Object hop : (List<?>) vector.get("redirects")) {
                            addIfNotNull(findings, SinkAnalyzer.checkRedirectTarget(ctx, hop.toString(), "fetch (redirect)"));
                        }
                    }
                    break;
                }
                case "template":
                    addIfNotNull(findings, SinkAnalyzer.analyzeTemplate(ctx, str(vector.get("template")), "template"));
                    break;
                case "regex":
                    addIfNotNull(findings, SinkAnalyzer.analyzeRegex(ctx, str(vector.get("pattern")), "regex"));
                    break;
                case "mongo":
                    addIfNotNull(findings, SinkAnalyzer.analyzeMongo(ctx, (List<?>) vector.get("query"), "mongo"));
                    break;
                case "ldap-filter":
                    addIfNotNull(findings, SinkAnalyzer.analyzeLdapFilter(ctx, str(vector.get("filter")), "ldap (filter)"));
                    break;
                case "ldap-dn":
                    addIfNotNull(findings, SinkAnalyzer.analyzeLdapDn(ctx, str(vector.get("dn")), "ldap (dn)"));
                    break;
                case "xml":
                    addIfNotNull(findings, SinkAnalyzer.analyzeXml(ctx, str(vector.get("document")), "xml"));
                    break;
                case "deserialize":
                    addIfNotNull(findings, SinkAnalyzer.analyzeYaml(ctx, str(vector.get("data")), "deserialize"));
                    break;
                case "hash":
                    addIfNotNull(findings, SinkAnalyzer.analyzeHash(ctx,
                            str(vector.get("data")).getBytes(StandardCharsets.UTF_8),
                            str(vector.get("algorithm")), "hash"));
                    break;
                case "redirect":
                    addIfNotNull(findings, ResponseInspector.analyzeRedirect(ctx,
                            str(vector.get("location")), str(vector.get("host")), null, true));
                    break;
                case "html":
                    addIfNotNull(findings, ResponseInspector.analyzeReflection(ctx,
                            str(vector.get("body")), null, true));
                    break;
                case "cookie": {
                    boolean https = Boolean.TRUE.equals(vector.get("https"));
                    for (ResponseInspector.CookieEntry ce : ResponseInspector.parseSetCookies(
                            List.of(Map.entry("Set-Cookie", str(vector.get("set_cookie")))))) {
                        addIfNotNull(findings, ResponseInspector.analyzeCookie(ctx, ce.name, ce.attributes, https, null));
                    }
                    break;
                }
                case "cors": {
                    boolean creds = Boolean.TRUE.equals(vector.get("allow_credentials"));
                    addIfNotNull(findings, ResponseInspector.analyzeCors(ctx,
                            str(vector.get("allow_origin")), creds, str(vector.get("host")),
                            null, true, str(vector.get("origin"))));
                    break;
                }
                case "jwt": {
                    int status = vector.get("status") instanceof Number ? ((Number) vector.get("status")).intValue() : 200;
                    addIfNotNull(findings, ResponseInspector.analyzeJwt(ctx, status, null, true, str(vector.get("token"))));
                    break;
                }
                default:
                    fail("Unsupported sink in conformance vector: " + sink);
            }
        }

        if (findings.isEmpty()) return new String[]{null, "none"};
        Map<String, Object> worst = findings.get(0);
        for (Map<String, Object> f : findings) {
            if (RANK.getOrDefault(str(f.get("kind")), 0) > RANK.getOrDefault(str(worst.get("kind")), 0)) {
                worst = f;
            }
        }
        return new String[]{str(worst.get("rule")), str(worst.get("kind"))};
    }

    private static void addIfNotNull(List<Map<String, Object>> list, Map<String, Object> f) {
        if (f != null) list.add(f);
    }

    private static String str(Object o) {
        return o == null ? "" : o.toString();
    }

    @TestFactory
    @SuppressWarnings("unchecked")
    List<DynamicTest> javaAgentPassesEveryApplicableConformanceVector() throws IOException {
        Path vectorsDir = resolveVectorsDir();
        assertTrue(Files.isDirectory(vectorsDir), "spec/vectors directory not found at " + vectorsDir);

        List<Path> files;
        try (Stream<Path> s = Files.list(vectorsDir)) {
            files = s.filter(p -> p.getFileName().toString().endsWith(".json")
                            && !"vectors.schema.json".equals(p.getFileName().toString()))
                    .sorted()
                    .collect(java.util.stream.Collectors.toList());
        }

        List<DynamicTest> tests = new ArrayList<>();
        for (Path file : files) {
            Map<String, Object> suite = Json.parseObject(Files.readString(file, StandardCharsets.UTF_8));
            String suiteRule = str(suite.get("rule"));
            List<Map<String, Object>> vectors = (List<Map<String, Object>>) suite.get("vectors");
            for (Map<String, Object> v : vectors) {
                if (!applies(v)) continue;
                String id = str(v.get("id"));
                String expect = str(v.get("expect"));
                String about = str(v.get("about"));
                tests.add(DynamicTest.dynamicTest(file.getFileName() + " :: " + id, () -> {
                    String expectedRule = "none".equals(expect) ? null : suiteRule;
                    String[] actual = runVector(v);
                    assertEquals(expectedRule, actual[0], "Rule mismatch for " + id + ": " + about);
                    assertEquals(expect, actual[1], "Kind mismatch for " + id + ": " + about);
                }));
            }
        }
        assertTrue(tests.size() >= 90, "expected >= 90 conformance vectors, got " + tests.size());
        return tests;
    }
}
