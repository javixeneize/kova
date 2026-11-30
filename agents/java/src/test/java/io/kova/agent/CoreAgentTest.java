package io.kova.agent;

import com.sun.net.httpserver.HttpServer;
import io.kova.agent.context.ContextHolder;
import io.kova.agent.context.RequestContext;
import io.kova.agent.context.Source;
import io.kova.agent.frames.FrameAttribution;
import io.kova.agent.json.Json;
import io.kova.agent.scrub.SecretScrubber;
import io.kova.agent.sources.SourceExtractor;
import io.kova.agent.telemetry.RouteCoverage;
import io.kova.agent.telemetry.SarifWriter;
import io.kova.agent.telemetry.TelemetrySender;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.*;

class CoreAgentTest {

    @AfterEach
    void tearDown() {
        RuntimeEngine.reset();
    }

    @Test
    void configParsesEnvAndAgentArgs() {
        Map<String, String> env = Map.of(
                "IAST_ENABLED", "1",
                "IAST_MODE", "report",
                "IAST_SERVICE", "orders-api",
                "IAST_COLLECTOR", "http://localhost:8800",
                "IAST_TOKEN", "secret-tok",
                "IAST_DISABLE", "regex-injection, weak-hash",
                "IAST_APP_PACKAGES", "com.acme.shop"
        );
        Config cfg = Config.fromEnv(env, "mode=block,quiet=true");
        assertTrue(cfg.enabled);
        assertEquals("block", cfg.mode);
        assertTrue(cfg.quiet);
        assertEquals("orders-api", cfg.service);
        assertEquals("http://localhost:8800", cfg.collector);
        assertEquals("secret-tok", cfg.token);
        assertTrue(cfg.disabled.contains("regex-injection"));
        assertTrue(cfg.disabled.contains("weak-hash"));
        assertTrue(cfg.appPackages.contains("com.acme.shop"));
    }

    @Test
    void contextHolderIsolatesThreadsPropagatesAsyncAndGuardsReentrancy() throws Exception {
        List<String> ended = new CopyOnWriteArrayList<>();
        ContextHolder.onRequestEnd(ctx -> ended.add(ctx.getPath()));

        RequestContext ctx = new RequestContext("spring-boot", "GET", "/orders/42",
                () -> List.of(new Source("query", "id", "42")),
                () -> "/orders/{id}");

        ExecutorService pool = Executors.newSingleThreadExecutor();
        try (ContextHolder.Scope ignored = ContextHolder.enter(ctx)) {
            assertSame(ctx, ContextHolder.current());
            assertEquals("/orders/{id}", ctx.getPath());
            assertFalse(ContextHolder.isBusy());

            try (ContextHolder.Scope g = ContextHolder.guard()) {
                assertTrue(ContextHolder.isBusy());
                assertSame(ctx, ContextHolder.current());
            }
            assertFalse(ContextHolder.isBusy());

            // Propagate across async thread pool via Snapshot.wrap()
            ContextHolder.Snapshot snap = ContextHolder.capture();
            Future<String> asyncVal = pool.submit(snap.wrap(() -> {
                RequestContext asyncCtx = ContextHolder.current();
                return asyncCtx == null ? null : asyncCtx.getSources().get(0).value;
            }));
            assertEquals("42", asyncVal.get());
        } finally {
            pool.shutdownNow();
        }

        assertNull(ContextHolder.current());
        assertTrue(ended.contains("/orders/{id}"));
    }

    @Test
    void sourceExtractorHandlesQueryHeadersCookiesJsonMultipartAndXml() {
        List<Source> q = SourceExtractor.fromQuery("/search?name=alice&role=admin");
        assertEquals(2, q.size());
        assertEquals("alice", q.get(0).value);

        List<Source> h = SourceExtractor.fromHeaders(List.of(
                Map.entry("X-User", "first"),
                Map.entry("x-user", "second"),
                Map.entry("Cookie", "sid=abc%20123; theme=dark"),
                Map.entry("Host", "example.com")
        ));
        assertTrue(h.stream().anyMatch(s -> "header".equals(s.origin) && "x-user".equals(s.name) && "first".equals(s.value)));
        assertFalse(h.stream().anyMatch(s -> "second".equals(s.value)));
        assertTrue(h.stream().anyMatch(s -> "cookie".equals(s.origin) && "sid".equals(s.name) && "abc 123".equals(s.value)));
        assertFalse(h.stream().anyMatch(s -> "host".equals(s.name)));

        List<Source> json = SourceExtractor.fromBody("{\"user\":{\"name\":\"eve\"},\"filter\":{\"$ne\":\"\"}}", "application/json");
        assertTrue(json.stream().anyMatch(s -> "json".equals(s.origin) && "user.name".equals(s.name) && "eve".equals(s.value)));
        assertTrue(json.stream().anyMatch(s -> "json".equals(s.origin) && "$ne".equals(s.value)));

        String boundary = "----KovaJavaBoundary";
        String mp = "--" + boundary + "\r\n"
                + "Content-Disposition: form-data; name=\"title\"\r\n\r\nhello world\r\n"
                + "--" + boundary + "\r\n"
                + "Content-Disposition: form-data; name=\"file\"; filename=\"../evil.jsp\"\r\n"
                + "Content-Type: text/plain\r\n\r\nDATA\r\n"
                + "--" + boundary + "--\r\n";
        List<Source> mpSources = SourceExtractor.fromBody(mp, "multipart/form-data; boundary=" + boundary);
        assertTrue(mpSources.stream().anyMatch(s -> "form".equals(s.origin) && "title".equals(s.name) && "hello world".equals(s.value)));
        assertTrue(mpSources.stream().anyMatch(s -> "filename".equals(s.origin) && "file".equals(s.name) && "../evil.jsp".equals(s.value)));

        List<Source> xml = SourceExtractor.fromBody("<root><user>alice</user></root>", "application/xml");
        assertTrue(xml.stream().anyMatch(s -> "xml".equals(s.origin) && "alice".equals(s.value)));
    }

    @Test
    void secretScrubberRedactsSensitiveSourcesAndInlineTokens() {
        RequestContext ctx = new RequestContext("spring-boot", "POST", "/login", () -> List.of(
                new Source("cookie", "JSESSIONID", "sess-998877"),
                new Source("header", "authorization", "Bearer supersecretjwt12345"),
                new Source("form", "user_password", "myP@ssw0rd!")
        ));
        String raw = "c=sess-998877 p=myP@ssw0rd! h=Bearer supersecretjwt12345 b=Basic dXNlcjpwYXNzMTIz";
        String scrubbed = SecretScrubber.scrubSecrets(ctx, raw);
        assertFalse(scrubbed.contains("sess-998877"));
        assertFalse(scrubbed.contains("myP@ssw0rd!"));
        assertFalse(scrubbed.contains("supersecretjwt12345"));
        assertFalse(scrubbed.contains("dXNlcjpwYXNzMTIz"));
        assertTrue(scrubbed.contains("<redacted>"));
    }

    @Test
    void frameAttributionDistinguishesJdkFrameworksAndAppPackages() {
        assertEquals(FrameAttribution.STDLIB, FrameAttribution.classifyClass("java.sql.Statement", Set.of()));
        assertEquals(FrameAttribution.LIBRARY, FrameAttribution.classifyClass("org.springframework.web.servlet.DispatcherServlet", Set.of()));
        assertEquals(FrameAttribution.AGENT, FrameAttribution.classifyClass("io.kova.agent.KovaAgent", Set.of()));
        assertEquals(FrameAttribution.APP, FrameAttribution.classifyClass("com.acme.shop.UserController", Set.of()));
        assertEquals(FrameAttribution.APP, FrameAttribution.classifyClass("org.springframework.custom.MyApp", Set.of("org.springframework.custom")));
    }

    @Test
    void emitGuardedBlockAndSarifExportWorkEndToEnd(@TempDir Path dir) throws Exception {
        Path outJsonl = dir.resolve("findings.jsonl");
        Path outSarif = dir.resolve("findings.sarif");

        RuntimeEngine.setConfig(Config.builder()
                .output(outJsonl.toString())
                .sarif(outSarif.toString())
                .service("shop-java")
                .mode("block")
                .quiet(true)
                .build());

        RequestContext ctx = new RequestContext("spring-boot", "GET", "/users",
                () -> List.of(new Source("query", "name", "' OR '1'='1")));

        KovaBlockedException blocked = assertThrows(KovaBlockedException.class, () -> {
            try (ContextHolder.Scope ignored = ContextHolder.enter(ctx, false)) {
                RuntimeEngine.guarded(c -> RuntimeEngine.emit(
                        c, "sql-injection", 89, "exploit", "high",
                        "Request input changed the structure of an SQL query",
                        "java.sql.Statement.executeQuery",
                        "SELECT * FROM users WHERE name = '' OR '1'='1'",
                        c.getSources().get(0)));
            }
        });

        assertEquals(403, blocked.getStatusCode());
        assertEquals(Boolean.TRUE, blocked.getFinding().get("blocked"));
        assertEquals("java", blocked.getFinding().get("language"));

        List<Map<String, Object>> loaded = SarifWriter.load(outJsonl.toString());
        assertEquals(1, loaded.size());
        SarifWriter.write(loaded, outSarif.toString());

        Map<String, Object> doc = Json.parseObject(Files.readString(outSarif, StandardCharsets.UTF_8));
        assertEquals("2.1.0", doc.get("version"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> runs = (List<Map<String, Object>>) doc.get("runs");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> results = (List<Map<String, Object>>) runs.get(0).get("results");
        assertEquals(1, results.size());
        assertEquals("sql-injection", results.get(0).get("ruleId"));
    }

    @Test
    void telemetrySenderPostsWithBearerAuthAndRefusesRedirects() throws Exception {
        List<String> authHeaders = new CopyOnWriteArrayList<>();
        List<String> paths = new CopyOnWriteArrayList<>();
        List<String> bodies = new CopyOnWriteArrayList<>();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            String path = exchange.getRequestURI().getPath();
            String auth = exchange.getRequestHeaders().getFirst("Authorization");
            byte[] reqBytes = exchange.getRequestBody().readAllBytes();
            authHeaders.add(auth == null ? "" : auth);
            paths.add(path);
            bodies.add(new String(reqBytes, StandardCharsets.UTF_8));

            if ("/redirect/api/findings".equals(path)) {
                exchange.getResponseHeaders().add("Location", "http://evil.invalid/steal");
                exchange.sendResponseHeaders(302, -1);
                exchange.close();
                return;
            }
            byte[] ok = "{}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, ok.length);
            exchange.getResponseBody().write(ok);
            exchange.close();
        });
        server.start();
        String url = "http://127.0.0.1:" + server.getAddress().getPort();

        try {
            TelemetrySender.configure(url, "tok-java");
            TelemetrySender.sendRoutes("shop-java", "spring-boot", List.of(Map.of("method", "GET", "path", "/users/{id}")));
            TelemetrySender.send(Map.of("rule", "sql-injection", "kind", "vulnerable", "severity", "critical", "language", "java"));
            TelemetrySender.waitForRoutes(5000);
            TelemetrySender.postHits("shop-java", List.of(Map.of("method", "GET", "path", "/users/{id}", "count", 3)));
            TelemetrySender.flush(5000);

            assertTrue(paths.contains("/api/routes"));
            assertTrue(paths.contains("/api/findings"));
            assertTrue(paths.contains("/api/hits"));
            assertTrue(authHeaders.stream().allMatch("Bearer tok-java"::equals));
            assertTrue(bodies.stream().anyMatch(b -> b.contains("\"language\":\"java\"")));

            TelemetrySender.HttpStatusException redirEx = assertThrows(
                    TelemetrySender.HttpStatusException.class,
                    () -> TelemetrySender.postJson(url + "/redirect/api/findings", List.of(), "tok-java")
            );
            assertEquals(302, redirEx.statusCode);
        } finally {
            TelemetrySender.reset();
            server.stop(0);
        }
    }

    @Test
    void routeCoverageCapsUnmatchedPaths() {
        RouteCoverage.reset();
        RouteCoverage.configure(() -> "shop-java", () -> true);
        for (int i = 0; i < 250; i++) {
            RequestContext unmatched = new RequestContext("spring-boot", "GET", "/404-" + i, null, () -> null);
            RouteCoverage.record(unmatched);
        }
        RequestContext matched = new RequestContext("spring-boot", "GET", "/users/1", null, () -> "/users/{id}");
        RouteCoverage.record(matched);
        RouteCoverage.record(matched);

        List<Map<String, Object>> hits = RouteCoverage.take();
        assertEquals(RouteCoverage.MAX_UNMATCHED + 1, hits.size());
        assertTrue(hits.stream().anyMatch(h -> "/users/{id}".equals(h.get("path")) && Integer.valueOf(2).equals(h.get("count"))));
        RouteCoverage.reset();
    }
}
