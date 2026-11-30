package io.kova.agent;

import com.sun.net.httpserver.HttpServer;
import io.kova.agent.context.ContextHolder;
import io.kova.agent.context.RequestContext;
import io.kova.agent.context.Source;
import io.kova.agent.telemetry.TelemetrySender;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class ServerlessFlushTest {

    @AfterEach
    void tearDown() {
        RuntimeEngine.reset();
    }

    @Test
    void detectsServerlessRuntimesAndAppliesAutoDefaults() {
        assertEquals("", Config.detectServerlessPlatform(Map.of()));
        assertFalse(Config.isServerless(Map.of()));

        Map<String, String> awsEnv = Map.of("AWS_LAMBDA_FUNCTION_NAME", "payments-lambda");
        assertEquals("aws-lambda", Config.detectServerlessPlatform(awsEnv));
        assertTrue(Config.isServerless(awsEnv));
        assertEquals("payments-lambda", Config.serverlessServiceName(awsEnv));
        assertTrue(Identity.runtime(awsEnv).contains("(aws-lambda)"));
        assertTrue(Identity.runtime(awsEnv).length() <= 80);

        Config awsCfg = Config.fromEnv(awsEnv, null);
        assertTrue(awsCfg.flushOnRequest);
        assertEquals(Config.DEFAULT_FLUSH_TIMEOUT_MS, awsCfg.flushTimeoutMs);
        assertEquals("payments-lambda", awsCfg.service);
        String tmpPrefix = Paths.get(System.getProperty("java.io.tmpdir", "/tmp")).toAbsolutePath().normalize().toString();
        assertTrue(awsCfg.output.startsWith(tmpPrefix));

        Map<String, String> runEnv = Map.of("K_SERVICE", "orders-run");
        assertEquals("gcp-cloud-run", Config.detectServerlessPlatform(runEnv));
        Config runCfg = Config.fromEnv(runEnv, null);
        assertTrue(runCfg.flushOnRequest);
        assertEquals("orders-run", runCfg.service);

        Map<String, String> gcfEnv = Map.of("K_SERVICE", "hook-fn", "FUNCTION_SIGNATURE_TYPE", "http");
        assertEquals("gcp-functions", Config.detectServerlessPlatform(gcfEnv));

        Map<String, String> azEnv = Map.of("FUNCTIONS_WORKER_RUNTIME", "java", "WEBSITE_SITE_NAME", "az-orders");
        assertEquals("azure-functions", Config.detectServerlessPlatform(azEnv));
        assertEquals("az-orders", Config.serverlessServiceName(azEnv));

        // Explicit overrides and timeout clamping
        Config overridden = Config.fromEnv(
                Map.of(
                        "AWS_LAMBDA_FUNCTION_NAME", "payments-lambda",
                        "IAST_SERVICE", "custom-java-svc",
                        "IAST_FLUSH_ON_REQUEST", "0",
                        "IAST_FLUSH_TIMEOUT_MS", "15",
                        "IAST_OUTPUT", "/dev/null"
                ),
                null
        );
        assertFalse(overridden.flushOnRequest);
        assertEquals(Config.MIN_FLUSH_TIMEOUT_MS, overridden.flushTimeoutMs);
        assertEquals("custom-java-svc", overridden.service);
        assertEquals("/dev/null", overridden.output);

        Config agentArgCfg = Config.fromEnv(Map.of(), "flushOnRequest=true,flushTimeoutMs=999999");
        assertTrue(agentArgCfg.flushOnRequest);
        assertEquals(Config.MAX_FLUSH_TIMEOUT_MS, agentArgCfg.flushTimeoutMs);
    }

    @Test
    void flushesRoutesFindingsAndHitsBeforeRequestScopeEnds() throws Exception {
        List<String> paths = new CopyOnWriteArrayList<>();
        List<String> bodies = new CopyOnWriteArrayList<>();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            paths.add(exchange.getRequestURI().getPath());
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] ok = "{}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, ok.length);
            exchange.getResponseBody().write(ok);
            exchange.close();
        });
        server.start();
        String url = "http://127.0.0.1:" + server.getAddress().getPort();

        try {
            RuntimeEngine.install(Config.builder()
                    .collector(url)
                    .service("lambda-java-test")
                    .output("/dev/null")
                    .quiet(true)
                    .flushOnRequest(true)
                    .flushTimeoutMs(1000)
                    .build());

            TelemetrySender.sendRoutes("lambda-java-test", "lambda",
                    List.of(Map.of("method", "GET", "path", "/users/{id}")));

            RequestContext ctx = new RequestContext(
                    "lambda", "GET", "/users/42",
                    () -> List.of(new Source("query", "name", "' OR '1'='1")),
                    () -> "/users/{id}");

            try (ContextHolder.Scope ignored = ContextHolder.enter(ctx)) {
                RuntimeEngine.emit(
                        ctx, "sql-injection", 89, "exploit", "high",
                        "SQL injection", "java.sql.Statement.executeQuery",
                        "SELECT * FROM users WHERE name = '' OR '1'='1'",
                        ctx.getSources().get(0));
            }

            // Immediately upon scope exit (before any JVM shutdown hook or 10s scheduler tick),
            // routes, findings, and hits must already be delivered.
            assertTrue(paths.contains("/api/routes"), "expected /api/routes in " + paths);
            assertTrue(paths.contains("/api/findings"), "expected /api/findings in " + paths);
            assertTrue(paths.contains("/api/hits"), "expected /api/hits in " + paths);
            assertTrue(bodies.stream().anyMatch(b -> b.contains("\"sql-injection\"")));
            assertTrue(bodies.stream().anyMatch(b -> b.contains("\"/users/{id}\"")));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void flushObeysStrictFailOpenTimeoutWhenCollectorHangs() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            try {
                exchange.getRequestBody().readAllBytes();
                release.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            } finally {
                exchange.close();
            }
        });
        server.start();
        String url = "http://127.0.0.1:" + server.getAddress().getPort();

        try {
            RuntimeEngine.install(Config.builder()
                    .collector(url)
                    .service("hang-java-lambda")
                    .output("/dev/null")
                    .quiet(true)
                    .flushOnRequest(true)
                    .flushTimeoutMs(200)
                    .build());

            RequestContext ctx = new RequestContext(
                    "lambda", "GET", "/slow",
                    () -> List.of(new Source("query", "file", "../../etc/passwd")),
                    () -> "/slow");

            long start = System.currentTimeMillis();
            try (ContextHolder.Scope ignored = ContextHolder.enter(ctx)) {
                RuntimeEngine.emit(
                        ctx, "path-traversal", 22, "exploit", "high",
                        "Path traversal", "java.nio.file.Files.readString",
                        "/var/task/../../etc/passwd",
                        ctx.getSources().get(0));
            }
            long elapsed = System.currentTimeMillis() - start;

            assertTrue(elapsed < 1200, "flush took too long against hanging collector: " + elapsed + "ms");

            long start2 = System.currentTimeMillis();
            RuntimeEngine.flush(120);
            assertTrue(System.currentTimeMillis() - start2 < 1000);
        } finally {
            release.countDown();
            server.stop(0);
        }
    }
}
