package io.kova.agent;

import com.sun.net.httpserver.HttpServer;
import io.kova.agent.context.ContextHolder;
import io.kova.agent.context.RequestContext;
import io.kova.agent.context.Source;
import io.kova.agent.frameworks.LambdaSupport;
import io.kova.agent.json.Json;
import io.kova.agent.telemetry.PolicyPoller;
import io.kova.agent.telemetry.SnapStartSupport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class PolicyTest {

    @AfterEach
    void tearDown() {
        RuntimeEngine.reset();
        RuntimeEngine.setConfig(Config.builder().output("/dev/null").quiet(true).build());
    }

    @Test
    void shouldBlockDefaultsToAllBlockableRulesAndHonorsUnblockAndAllowlist() {
        Config blockAll = Config.fromEnv(Map.of("IAST_MODE", "block"), null);
        assertTrue(blockAll.shouldBlock("sql-injection", "exploit", true));
        assertTrue(blockAll.shouldBlock("reflected-xss", "exploit", true));
        assertTrue(blockAll.shouldBlock("open-redirect", "exploit", true));
        assertFalse(blockAll.shouldBlock("sql-injection", "vulnerable", true));
        assertFalse(blockAll.shouldBlock("weak-hash", "exploit", false));

        Config report = Config.fromEnv(Map.of("IAST_MODE", "report"), null);
        assertFalse(report.shouldBlock("sql-injection", "exploit", true));

        Config unblocked = Config.fromEnv(Map.of(
                "IAST_MODE", "block",
                "IAST_UNBLOCK_RULES", "reflected-xss, open-redirect"), null);
        assertTrue(unblocked.shouldBlock("sql-injection", "exploit", true));
        assertTrue(unblocked.shouldBlock("command-injection", "exploit", true));
        assertFalse(unblocked.shouldBlock("reflected-xss", "exploit", true));
        assertFalse(unblocked.shouldBlock("open-redirect", "exploit", true));

        // Agent args semicolon syntax works alongside env vars; unblockRules overrides blockRules.
        Config allow = Config.fromEnv(
                Map.of("IAST_MODE", "block"),
                "blockRules=sql-injection;command-injection,unblockRules=command-injection");
        assertTrue(allow.shouldBlock("sql-injection", "exploit", true));
        assertFalse(allow.shouldBlock("command-injection", "exploit", true));
        assertFalse(allow.shouldBlock("ssrf", "exploit", true));
    }

    @Test
    void globMatchAndExcludePathsWorkLinearly() {
        assertTrue(Config.globMatch("/health", "/health"));
        assertFalse(Config.globMatch("/health", "/healthz"));
        assertTrue(Config.globMatch("/health*", "/healthz"));
        assertTrue(Config.globMatch("/static/*", "/static/js/app.js"));
        assertFalse(Config.globMatch("/static/*", "/static"));
        assertTrue(Config.globMatch("/api/*/status", "/api/v1/status"));

        StringBuilder evilPat = new StringBuilder("*");
        for (int i = 0; i < 25; i++) evilPat.append("a*");
        evilPat.append("b");
        StringBuilder evilText = new StringBuilder();
        for (int i = 0; i < 500; i++) evilText.append('a');
        assertFalse(Config.globMatch(evilPat.toString(), evilText.toString()));

        Config cfg = Config.fromEnv(Map.of("IAST_EXCLUDE_PATHS", "/health, /metrics, /static/*"), null);
        assertTrue(cfg.isPathExcluded("/health"));
        assertTrue(cfg.isPathExcluded("/health?probe=1"));
        assertTrue(cfg.isPathExcluded("/static/app.css"));
        assertFalse(cfg.isPathExcluded("/users/42"));
        assertFalse(cfg.shouldInspectPath("/health"));
        assertTrue(cfg.shouldInspectPath("/users/42"));
    }

    @Test
    void parsesEnvReleaseAndServerlessPollDefaults() {
        Config normal = Config.fromEnv(Map.of(
                "IAST_ENV", "Production",
                "IAST_RELEASE", "v2.4.1-sha123",
                "IAST_COLLECTOR", "http://127.0.0.1:8800"), null);
        assertEquals("production", normal.environment);
        assertEquals("v2.4.1-sha123", normal.release);
        assertEquals(30, normal.policyPollSeconds);

        Config faas = Config.fromEnv(Map.of(
                "AWS_LAMBDA_FUNCTION_NAME", "orders-fn",
                "IAST_COLLECTOR", "http://127.0.0.1:8800"), null);
        assertEquals(0, faas.policyPollSeconds);

        Config faasExplicit = Config.fromEnv(Map.of(
                "AWS_LAMBDA_FUNCTION_NAME", "orders-fn",
                "IAST_POLICY_POLL_SECONDS", "15"), null);
        assertEquals(15, faasExplicit.policyPollSeconds);
    }

    @Test
    void livePolicyPollerHandlesEtag304BearerAuthFailOpenUnblockExcludeAndReset() throws Exception {
        AtomicReference<String> etagRef = new AtomicReference<>("\"v1-java\"");
        AtomicInteger statusRef = new AtomicInteger(200);
        AtomicReference<Map<String, Object>> policyRef = new AtomicReference<>();
        List<String> seenAuth = new CopyOnWriteArrayList<>();
        List<String> seenInm = new CopyOnWriteArrayList<>();
        List<Map<String, Object>> receivedFindings = new CopyOnWriteArrayList<>();

        Map<String, Object> v1 = new LinkedHashMap<>();
        v1.put("service", "java-live");
        v1.put("version", 1);
        v1.put("enabled", true);
        v1.put("mode", "block");
        v1.put("block_rules", Collections.emptyList());
        v1.put("unblock_rules", List.of("reflected-xss"));
        v1.put("disabled_rules", null);
        v1.put("exclude_paths", List.of("/health", "/static/*"));
        policyRef.set(v1);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/policy", ex -> {
            seenAuth.add(String.valueOf(ex.getRequestHeaders().getFirst("Authorization")));
            String inm = ex.getRequestHeaders().getFirst("If-None-Match");
            seenInm.add(inm == null ? "" : inm);
            int code = statusRef.get();
            if (code != 200) {
                ex.sendResponseHeaders(code, -1);
                ex.close();
                return;
            }
            String curEtag = etagRef.get();
            if (curEtag.equals(inm)) {
                ex.getResponseHeaders().set("ETag", curEtag);
                ex.sendResponseHeaders(304, -1);
                ex.close();
                return;
            }
            byte[] body = Json.stringify(policyRef.get()).getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.getResponseHeaders().set("ETag", curEtag);
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        server.createContext("/api/findings", ex -> {
            byte[] raw = ex.getRequestBody().readAllBytes();
            Object parsed = Json.parse(new String(raw, StandardCharsets.UTF_8));
            if (parsed instanceof List<?>) {
                for (Object o : (List<?>) parsed) {
                    if (o instanceof Map<?, ?>) {
                        @SuppressWarnings("unchecked")
                        Map<String, Object> m = (Map<String, Object>) o;
                        receivedFindings.add(m);
                    }
                }
            }
            byte[] ok = "{\"new\":1,\"updated\":0,\"rejected\":0}".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, ok.length);
            ex.getResponseBody().write(ok);
            ex.close();
        });
        server.start();
        int port = server.getAddress().getPort();

        try {
            RuntimeEngine.setConfig(Config.builder()
                    .enabled(true)
                    .mode("block")
                    .output("/dev/null")
                    .quiet(true)
                    .service("java-live")
                    .collector("http://127.0.0.1:" + port)
                    .token("java-secret")
                    .environment("production")
                    .release("v3.1.0")
                    .policyPollSeconds(0) // trigger sync explicitly
                    .build());

            // 1. Default in block mode: BOTH sql-injection and reflected-xss are blocked.
            assertTrue(RuntimeEngine.config().shouldBlock("sql-injection", "exploit", true));
            assertTrue(RuntimeEngine.config().shouldBlock("reflected-xss", "exploit", true));

            // 2. Sync live policy v1 -> unblocks reflected-xss and excludes /health.
            assertTrue(RuntimeEngine.syncPolicy());
            assertEquals("Bearer java-secret", seenAuth.get(seenAuth.size() - 1));
            assertTrue(RuntimeEngine.config().shouldBlock("sql-injection", "exploit", true));
            assertFalse(RuntimeEngine.config().shouldBlock("reflected-xss", "exploit", true));
            assertTrue(RuntimeEngine.config().isPathExcluded("/health"));

            // Lambda handleEnter skips excluded paths completely (returns null InvocationState).
            Map<String, Object> healthEv = Map.of(
                    "version", "2.0",
                    "rawPath", "/health",
                    "requestContext", Map.of("http", Map.of("method", "GET", "path", "/health")));
            assertNull(LambdaSupport.handleEnter(this, healthEv));

            // Emit findings and verify granular blocking + environment/release metadata.
            RequestContext ctx = new RequestContext("servlet", "GET", "/search",
                    () -> List.of(new Source("query", "q", "<script>alert(1)</script>")), null);
            try (ContextHolder.Scope ignored = ContextHolder.enter(ctx, false)) {
                Map<String, Object> xss = RuntimeEngine.emit(
                        ctx, "reflected-xss", 79, "exploit", "high",
                        "Reflected XSS", "HTML response", "<script>alert(1)</script>",
                        new Source("query", "q", "<script>alert(1)</script>"));
                assertNotNull(xss);
                assertEquals(Boolean.FALSE, xss.get("blocked"));
                assertEquals("production", xss.get("environment"));
                assertEquals("v3.1.0", xss.get("release"));

                Map<String, Object> sqli = RuntimeEngine.emit(
                        ctx, "sql-injection", 89, "exploit", "high",
                        "SQLi", "java.sql.Statement.executeQuery", "SELECT * FROM u WHERE a='' OR '1'='1'",
                        new Source("query", "q", "' OR '1'='1"));
                assertNotNull(sqli);
                assertEquals(Boolean.TRUE, sqli.get("blocked"));
            }

            // 3. Second sync sends If-None-Match -> 304 Not Modified -> returns false.
            assertFalse(RuntimeEngine.syncPolicy());
            assertEquals("\"v1-java\"", seenInm.get(seenInm.size() - 1));

            // 4. HTTP 500 fails open and preserves active config.
            statusRef.set(500);
            assertFalse(RuntimeEngine.syncPolicy());
            assertFalse(RuntimeEngine.config().shouldBlock("reflected-xss", "exploit", true));

            // 5. Kill-switch enabled=false stops emit & inspection.
            statusRef.set(200);
            etagRef.set("\"v2-off\"");
            Map<String, Object> v2 = new LinkedHashMap<>(v1);
            v2.put("version", 2);
            v2.put("enabled", false);
            policyRef.set(v2);
            assertTrue(RuntimeEngine.syncPolicy());
            assertFalse(RuntimeEngine.config().enabled);
            assertNull(RuntimeEngine.emit(ctx, "sql-injection", 89, "exploit", "high",
                    "SQLi", "stmt", "sql", new Source("query", "q", "' OR '1'='1")));

            // 6. Reset (all null fields) restores startup block-all defaults cleanly.
            etagRef.set("\"v0-reset\"");
            Map<String, Object> resetPol = new LinkedHashMap<>();
            resetPol.put("service", "java-live");
            resetPol.put("version", 0);
            resetPol.put("enabled", null);
            resetPol.put("mode", null);
            resetPol.put("block_rules", null);
            resetPol.put("unblock_rules", null);
            resetPol.put("disabled_rules", null);
            resetPol.put("exclude_paths", null);
            policyRef.set(resetPol);
            assertTrue(RuntimeEngine.syncPolicy());
            assertTrue(RuntimeEngine.config().enabled);
            assertTrue(RuntimeEngine.config().shouldBlock("reflected-xss", "exploit", true));
            assertFalse(RuntimeEngine.config().isPathExcluded("/health"));

            // 7. SnapStart checkpoint/restore stops and safely restores policy poller without throwing.
            SnapStartSupport.beforeCheckpoint();
            SnapStartSupport.afterRestore();

            // 8. Flush and confirm collector received findings with environment & release.
            RuntimeEngine.flush(2000);
            assertTrue(receivedFindings.size() >= 2);
            for (Map<String, Object> f : receivedFindings) {
                assertEquals("production", f.get("environment"));
                assertEquals("v3.1.0", f.get("release"));
            }
        } finally {
            PolicyPoller.reset();
            server.stop(0);
        }
    }
}
