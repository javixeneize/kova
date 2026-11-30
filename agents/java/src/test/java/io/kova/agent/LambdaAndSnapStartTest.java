package io.kova.agent;

import com.sun.net.httpserver.HttpServer;
import io.kova.agent.context.ContextHolder;
import io.kova.agent.context.RequestContext;
import io.kova.agent.context.Source;
import io.kova.agent.frameworks.LambdaSupport;
import io.kova.agent.telemetry.SnapStartSupport;
import io.kova.agent.telemetry.TelemetrySender;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.zip.GZIPOutputStream;

import static org.junit.jupiter.api.Assertions.*;

class LambdaAndSnapStartTest {

    @AfterEach
    void tearDown() {
        RuntimeEngine.reset();
        LambdaSupport.resetReportedRoutes();
    }

    // Minimal AWS Lambda SDK-compatible POJO stubs (zero external test deps)
    public static final class FakeV2Http {
        public String getMethod() { return "GET"; }
        public String getPath() { return "/users/42"; }
    }

    public static final class FakeV2RequestContext {
        public String getDomainName() { return "api.example.com"; }
        public FakeV2Http getHttp() { return new FakeV2Http(); }
    }

    public static final class FakeAPIGatewayV2HTTPEvent {
        public String getVersion() { return "2.0"; }
        public String getRouteKey() { return "GET /users/{id}"; }
        public String getRawPath() { return "/users/42"; }
        public String getRawQueryString() { return "name=%27%20OR%20%271%27%3D%271"; }
        public List<String> getCookies() { return List.of("session=tok-v2"); }
        public Map<String, String> getHeaders() { return Map.of("host", "api.example.com", "content-type", "application/json"); }
        public Map<String, String> getQueryStringParameters() { return Map.of("name", "' OR '1'='1"); }
        public Map<String, String> getPathParameters() { return Map.of("id", "42"); }
        public String getBody() { return Base64.getEncoder().encodeToString("{\"user\":{\"role\":\"admin\"}}".getBytes(StandardCharsets.UTF_8)); }
        public boolean getIsBase64Encoded() { return true; }
        public FakeV2RequestContext getRequestContext() { return new FakeV2RequestContext(); }
    }

    public static final class FakeAPIGatewayV2HTTPResponse {
        private int statusCode;
        private Map<String, String> headers;
        private List<String> cookies;
        private String body;
        private boolean isBase64Encoded;

        public int getStatusCode() { return statusCode; }
        public void setStatusCode(int statusCode) { this.statusCode = statusCode; }
        public Map<String, String> getHeaders() { return headers; }
        public void setHeaders(Map<String, String> headers) { this.headers = headers; }
        public List<String> getCookies() { return cookies; }
        public void setCookies(List<String> cookies) { this.cookies = cookies; }
        public String getBody() { return body; }
        public void setBody(String body) { this.body = body; }
        public boolean getIsBase64Encoded() { return isBase64Encoded; }
        public void setIsBase64Encoded(boolean isBase64Encoded) { this.isBase64Encoded = isBase64Encoded; }
    }

    public static final class FakeAlbRequestContext {
        public Object getElb() { return Map.of("targetGroupArn", "arn:aws:elb:tg/1"); }
    }

    public static final class FakeAlbEvent {
        public String getHttpMethod() { return "HEAD"; }
        public String getPath() { return "/files"; }
        public Map<String, String> getHeaders() { return Map.of("host", "alb.example.com", "x-forwarded-proto", "http"); }
        public Map<String, String> getQueryStringParameters() { return Map.of("file", "..%2F..%2Fetc%2Fpasswd"); }
        public FakeAlbRequestContext getRequestContext() { return new FakeAlbRequestContext(); }
    }

    public static final class FakeSqsEvent {
        public List<String> getRecords() { return List.of("msg-1"); }
    }

    @Test
    void parsesPojoAndMapEventsAndIgnoresNonHttpTriggers() {
        // 1. Typed APIGatewayV2HTTPEvent POJO
        FakeAPIGatewayV2HTTPEvent v2 = new FakeAPIGatewayV2HTTPEvent();
        LambdaSupport.ParsedEvent p2 = LambdaSupport.parseEvent(v2);
        assertNotNull(p2);
        assertEquals("apigw-v2", p2.schema);
        assertEquals("GET", p2.method);
        assertEquals("/users/{id}", p2.routeTemplate);
        assertEquals("api.example.com", p2.ownHost);
        assertTrue(p2.secure);

        List<Source> s2 = LambdaSupport.extractSources(v2, p2);
        assertTrue(s2.stream().anyMatch(s -> "query".equals(s.origin) && "name".equals(s.name) && "' OR '1'='1".equals(s.value)));
        assertTrue(s2.stream().anyMatch(s -> "path".equals(s.origin) && "id".equals(s.name) && "42".equals(s.value)));
        assertTrue(s2.stream().anyMatch(s -> "cookie".equals(s.origin) && "session".equals(s.name) && "tok-v2".equals(s.value)));
        assertTrue(s2.stream().anyMatch(s -> "json".equals(s.origin) && "user.role".equals(s.name) && "admin".equals(s.value)));

        // 2. Typed ALB POJO with URL-encoded query params
        FakeAlbEvent alb = new FakeAlbEvent();
        LambdaSupport.ParsedEvent pa = LambdaSupport.parseEvent(alb);
        assertNotNull(pa);
        assertEquals("alb", pa.schema);
        assertEquals("HEAD", pa.method);
        assertFalse(pa.secure);
        List<Source> sa = LambdaSupport.extractSources(alb, pa);
        assertTrue(sa.stream().anyMatch(s -> "query".equals(s.origin) && "file".equals(s.name) && "../../etc/passwd".equals(s.value)));

        // 3. API Gateway REST v1 raw Map
        Map<String, Object> v1Map = new LinkedHashMap<>();
        v1Map.put("httpMethod", "POST");
        v1Map.put("path", "/orders/7");
        v1Map.put("resource", "/orders/{id}");
        v1Map.put("headers", Map.of("Host", "rest.example.com", "Cookie", "sid=abc"));
        v1Map.put("queryStringParameters", Map.of("q", "hello"));
        LambdaSupport.ParsedEvent p1 = LambdaSupport.parseEvent(v1Map);
        assertNotNull(p1);
        assertEquals("apigw-v1", p1.schema);
        assertEquals("/orders/{id}", p1.routeTemplate);
        assertTrue(p1.secure);

        // 4. Function URL ($default routeKey -> null routeTemplate)
        Map<String, Object> fnUrl = Map.of(
                "version", "2.0",
                "routeKey", "$default",
                "rawPath", "/fn/ping",
                "requestContext", Map.of("http", Map.of("method", "GET", "path", "/fn/ping"))
        );
        LambdaSupport.ParsedEvent pf = LambdaSupport.parseEvent(fnUrl);
        assertNotNull(pf);
        assertNull(pf.routeTemplate);
        assertEquals("/fn/ping", pf.rawPath);

        // 5. Non-HTTP triggers return null
        assertNull(LambdaSupport.parseEvent(new FakeSqsEvent()));
        assertNull(LambdaSupport.parseEvent(Map.of("Records", List.of(Map.of("eventSource", "aws:sqs")))));
    }

    @Test
    void inspectsResponsesBuildsTyped403AndFlushesRoutesFindingsAndHits() throws Exception {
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
                    .service("orders-java-lambda")
                    .mode("block")
                    .output("/dev/null")
                    .quiet(true)
                    .flushOnRequest(true)
                    .flushTimeoutMs(1000)
                    .build());

            // 1. Typed APIGatewayV2HTTPResponse with gzipped base64 XSS + insecure v2 cookie
            Map<String, Object> xssEv = Map.of(
                    "version", "2.0",
                    "routeKey", "GET /greet/{id}",
                    "rawPath", "/greet/1",
                    "queryStringParameters", Map.of("q", "<script>alert(1)</script>"),
                    "headers", Map.of("host", "api.example.com"),
                    "requestContext", Map.of("http", Map.of("method", "GET", "path", "/greet/1"))
            );

            LambdaSupport.InvocationState st1 = LambdaSupport.handleEnter(this, xssEv);
            assertNotNull(st1);
            FakeAPIGatewayV2HTTPResponse htmlResp = new FakeAPIGatewayV2HTTPResponse();
            htmlResp.setStatusCode(200);
            htmlResp.setHeaders(Map.of("Content-Type", "text/html; charset=utf-8", "Content-Encoding", "gzip"));
            htmlResp.setCookies(List.of("sid=abc123; Path=/"));
            ByteArrayOutputStream gzOut = new ByteArrayOutputStream();
            try (GZIPOutputStream gz = new GZIPOutputStream(gzOut)) {
                gz.write("<html><body>Hello <script>alert(1)</script></body></html>".getBytes(StandardCharsets.UTF_8));
            }
            htmlResp.setBody(Base64.getEncoder().encodeToString(gzOut.toByteArray()));
            htmlResp.setIsBase64Encoded(true);

            boolean[] clear1 = new boolean[]{false};
            Object out1 = LambdaSupport.handleExit(st1, FakeAPIGatewayV2HTTPResponse.class, htmlResp, null, clear1);
            assertInstanceOf(FakeAPIGatewayV2HTTPResponse.class, out1);
            FakeAPIGatewayV2HTTPResponse blockedPojo = (FakeAPIGatewayV2HTTPResponse) out1;
            assertEquals(403, blockedPojo.getStatusCode());
            assertTrue(blockedPojo.getBody().contains("Kova RASP"));

            // 2. ALB HEAD block with swallowed KovaBlockedException returns Map with statusDescription + empty body
            LambdaSupport.InvocationState st2 = LambdaSupport.handleEnter(this, new FakeAlbEvent());
            assertNotNull(st2);
            try {
                RuntimeEngine.guarded(c -> RuntimeEngine.emit(
                        c, "path-traversal", 22, "exploit", "high",
                        "Path traversal", "java.nio.file.Files.readString",
                        "/srv/public/../../etc/passwd", c.getSources().get(0)));
            } catch (Exception ignored) {
                // Intentionally swallowed by user code
            }
            boolean[] clear2 = new boolean[]{false};
            Object out2 = LambdaSupport.handleExit(st2, Map.class, Map.of("statusCode", 200), null, clear2);
            assertInstanceOf(Map.class, out2);
            @SuppressWarnings("unchecked")
            Map<String, Object> albBlocked = (Map<String, Object>) out2;
            assertEquals(403, albBlocked.get("statusCode"));
            assertEquals("403 Forbidden", albBlocked.get("statusDescription"));
            assertEquals("", albBlocked.get("body"));

            // Immediately after handleExit — routes, findings, and hits are already at the collector
            assertTrue(paths.contains("/api/routes"));
            assertTrue(paths.contains("/api/findings"));
            assertTrue(paths.contains("/api/hits"));
            assertTrue(bodies.stream().anyMatch(b -> b.contains("\"reflected-xss\"")));
            assertTrue(bodies.stream().anyMatch(b -> b.contains("\"insecure-cookie\"")));
            assertTrue(bodies.stream().anyMatch(b -> b.contains("\"path-traversal\"")));
            assertTrue(bodies.stream().anyMatch(b -> b.contains("\"/greet/{id}\"")));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void snapStartCheckpointAndRestoreFlushesStopsAndRestartsTelemetryCleanly() throws Exception {
        List<String> bodies = new CopyOnWriteArrayList<>();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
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
                    .service("snapstart-lambda")
                    .output("/dev/null")
                    .quiet(true)
                    .flushOnRequest(true)
                    .flushTimeoutMs(1000)
                    .build());

            // Pre-checkpoint activity
            TelemetrySender.send(Map.of(
                    "rule", "weak-hash", "kind", "vulnerable", "severity", "medium",
                    "service", "snapstart-lambda", "language", "java"));

            // Simulate AWS Lambda SnapStart checkpoint
            SnapStartSupport.beforeCheckpoint();
            assertTrue(bodies.stream().anyMatch(b -> b.contains("\"weak-hash\"")),
                    "Pre-checkpoint telemetry must flush before Firecracker snapshot");

            bodies.clear();

            // Simulate AWS Lambda SnapStart snapshot restore
            SnapStartSupport.afterRestore();

            // Post-restore invocation must deliver findings and hits cleanly
            RequestContext ctx = new RequestContext(
                    "aws-lambda", "GET", "/orders/99",
                    () -> List.of(new Source("query", "name", "' OR '1'='1")),
                    () -> "/orders/{id}");
            try (ContextHolder.Scope ignored = ContextHolder.enter(ctx)) {
                RuntimeEngine.emit(
                        ctx, "sql-injection", 89, "exploit", "high",
                        "SQL injection", "java.sql.Statement.executeQuery",
                        "SELECT * FROM orders WHERE name = '' OR '1'='1'",
                        ctx.getSources().get(0));
            }

            assertTrue(bodies.stream().anyMatch(b -> b.contains("\"sql-injection\"")),
                    "Post-restore finding must be delivered after SnapStart restore");
            assertTrue(bodies.stream().anyMatch(b -> b.contains("\"/orders/{id}\"")),
                    "Post-restore route hit must be delivered after SnapStart restore");
        } finally {
            server.stop(0);
        }
    }
}
