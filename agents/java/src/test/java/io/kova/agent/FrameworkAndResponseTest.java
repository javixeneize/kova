package io.kova.agent;

import com.sun.net.httpserver.HttpServer;
import io.kova.agent.context.ContextHolder;
import io.kova.agent.context.RequestContext;
import io.kova.agent.context.Source;
import io.kova.agent.detection.UrlDetector;
import io.kova.agent.frameworks.RouteDiscoverer;
import io.kova.agent.frameworks.ServletSupport;
import io.kova.agent.sinks.ResponseInspector;
import io.kova.agent.telemetry.RouteCoverage;
import io.kova.agent.telemetry.SarifWriter;
import io.kova.agent.telemetry.TelemetrySender;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.servlet.ServletContextHandler;
import org.eclipse.jetty.servlet.ServletHolder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.zip.GZIPOutputStream;

import static org.junit.jupiter.api.Assertions.*;

class FrameworkAndResponseTest {

    @AfterEach
    void tearDown() {
        RuntimeEngine.reset();
    }

    @Test
    void urlDetectorCatchesInternalIpsIpv6AndBackslashRedirects() {
        assertTrue(UrlDetector.isInternal("127.0.0.1"));
        assertTrue(UrlDetector.isInternal("127.1"));
        assertTrue(UrlDetector.isInternal("0177.0.0.1"));
        assertTrue(UrlDetector.isInternal("169.254.169.254"));
        assertTrue(UrlDetector.isInternal("100.100.100.200")); // CGNAT Alibaba metadata
        assertTrue(UrlDetector.isInternal("[64:ff9b::169.254.169.254]")); // NAT64
        assertTrue(UrlDetector.isInternal("[2002:7f00:0001::1]"));       // 6to4
        assertTrue(UrlDetector.isInternal("[2001:0000:4136:e378:0000:0000:80ff:fffe]")); // Teredo
        assertFalse(UrlDetector.isInternal("93.184.216.34"));

        assertEquals(UrlDetector.OFFSITE, UrlDetector.classifyRedirect("https://evil.com\\@ownhost.com", "https://evil.com\\@ownhost.com", "ownhost.com"));
        assertEquals(UrlDetector.OFFSITE, UrlDetector.classifyRedirect("javascript:alert(1)", "javascript:alert(1)", "ownhost.com"));
        assertEquals(UrlDetector.OFFSITE, UrlDetector.classifyRedirect("//evil.com/x", "//evil.com/x", "ownhost.com"));
        assertEquals(UrlDetector.TARGET, UrlDetector.classifyRedirect("/dashboard", "/dashboard", "ownhost.com"));
    }

    @Test
    void responseInspectorDetectsGzippedXssOpenRedirectAndInsecureCookies(@TempDir Path dir) throws Exception {
        Path out = dir.resolve("resp.jsonl");
        RuntimeEngine.setConfig(Config.builder()
                .output(out.toString())
                .service("resp-java")
                .mode("block")
                .quiet(true)
                .build());

        // Gzipped HTML response with reflected XSS
        ByteArrayOutputStream gzBuf = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(gzBuf)) {
            gz.write("<html><body>Hello <script>alert(1)</script></body></html>".getBytes(StandardCharsets.UTF_8));
        }

        RequestContext ctx = new RequestContext("spring-boot", "GET", "/search", () -> List.of(
                new Source("query", "q", "<script>alert(1)</script>"),
                new Source("query", "next", "https://evil.example/phish")
        ));

        try (ContextHolder.Scope ignored = ContextHolder.enter(ctx, false)) {
            boolean xssBlocked = ResponseInspector.inspect(
                    200,
                    List.of(Map.entry("Content-Type", "text/html"), Map.entry("Content-Encoding", "gzip")),
                    gzBuf.toByteArray(),
                    null,
                    "shop.local",
                    true,
                    null,
                    true
            );
            assertTrue(xssBlocked);

            boolean redirBlocked = ResponseInspector.inspect(
                    302,
                    List.of(
                            Map.entry("Location", "https://evil.example/phish"),
                            Map.entry("Set-Cookie", "sid=abc123; Path=/"),
                            Map.entry("Set-Cookie", "old=gone; Max-Age=0; Path=/")
                    ),
                    null,
                    null,
                    "shop.local",
                    true,
                    null,
                    true
            );
            assertTrue(redirBlocked);
        }

        List<Map<String, Object>> findings = SarifWriter.load(out.toString());
        assertTrue(findings.stream().anyMatch(f -> "reflected-xss".equals(f.get("rule")) && Boolean.TRUE.equals(f.get("blocked"))));
        assertTrue(findings.stream().anyMatch(f -> "open-redirect".equals(f.get("rule")) && Boolean.TRUE.equals(f.get("blocked"))));
        assertTrue(findings.stream().anyMatch(f -> "insecure-cookie".equals(f.get("rule"))));
        // Max-Age=0 deletion cookie must not be flagged
        assertFalse(findings.stream().anyMatch(f -> {
            @SuppressWarnings("unchecked")
            Map<String, Object> src = (Map<String, Object>) f.get("source");
            return "insecure-cookie".equals(f.get("rule")) && src != null && "old".equals(src.get("name"));
        }));
    }

    @Test
    void embeddedJakartaServletSupportsLifecycleBlockingAndSwallowedExceptionRecovery(@TempDir Path dir) throws Exception {
        Path out = dir.resolve("servlet.jsonl");
        RuntimeEngine.setConfig(Config.builder()
                .output(out.toString())
                .service("jetty-app")
                .mode("block")
                .quiet(true)
                .build());

        Server jetty = new Server(0);
        ServletContextHandler handler = new ServletContextHandler();
        handler.setContextPath("/");
        handler.addServlet(new ServletHolder(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse resp) throws IOException {
                RequestContext ctx = ServletSupport.buildContext(req, "servlet");
                ctx.getNotes().put("_ownHost", ServletSupport.getOwnHost(req));
                ctx.getNotes().put("_secure", ServletSupport.isSecure(req));
                try (ContextHolder.Scope ignored = ContextHolder.enter(ctx, true)) {
                    try {
                        String path = req.getRequestURI();
                        if ("/redir".equals(path)) {
                            String next = req.getParameter("next");
                            ServletSupport.checkSendRedirect(resp, next);
                            resp.sendRedirect(next);
                        } else if ("/cookie".equals(path)) {
                            Cookie c = new Cookie("JSESSIONID", "secret999");
                            ServletSupport.checkAddedCookie(c);
                            resp.addCookie(c);
                            resp.getWriter().write("ok");
                        } else if ("/swallow".equals(path)) {
                            // Controller swallows generic Exception, but ctx.notes["blocked"] still forces 403!
                            try {
                                RuntimeEngine.guarded(c -> RuntimeEngine.emit(
                                        c, "sql-injection", 89, "exploit", "high",
                                        "SQLi", "java.sql.Statement.executeQuery",
                                        "SELECT * FROM u WHERE a='' OR '1'='1'",
                                        c.getSources().get(0)));
                            } catch (Exception ignoredSwallowed) {
                                resp.setStatus(200);
                                resp.getWriter().write("swallowed");
                            }
                        } else if ("/xss".equals(path)) {
                            resp.setContentType("text/html; charset=utf-8");
                            String html = "<h1>" + req.getParameter("q") + "</h1>";
                            ServletSupport.checkResponseBody(resp, html);
                            resp.getWriter().write(html);
                        }
                    } catch (Throwable t) {
                        if (ServletSupport.findBlockedException(t) != null) {
                            ServletSupport.writeBlockedResponse(req, resp);
                            return;
                        }
                        throw new RuntimeException(t);
                    }
                    if (ctx.getNotes().containsKey("blocked")) {
                        ServletSupport.writeBlockedResponse(req, resp);
                    }
                }
            }
        }), "/*");
        jetty.setHandler(handler);
        jetty.start();
        int port = ((ServerConnector) jetty.getConnectors()[0]).getLocalPort();

        HttpClient client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
        try {
            HttpResponse<String> rRedir = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/redir?next=https://evil.example/")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(403, rRedir.statusCode());

            HttpResponse<String> rHead = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/redir?next=https://evil.example/"))
                            .method("HEAD", HttpRequest.BodyPublishers.noBody()).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(403, rHead.statusCode());
            assertTrue(rHead.body().isEmpty());

            HttpResponse<String> rSwallow = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/swallow?u=%27%20OR%20%271%27=%271")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(403, rSwallow.statusCode());
            assertFalse(rSwallow.body().contains("swallowed"));

            HttpResponse<String> rXss = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/xss?q=%3Cscript%3Ealert(1)%3C/script%3E")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(403, rXss.statusCode());

            HttpResponse<String> rCookie = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/cookie")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, rCookie.statusCode());

            List<Map<String, Object>> findings = SarifWriter.load(out.toString());
            assertTrue(findings.stream().anyMatch(f -> "open-redirect".equals(f.get("rule"))));
            assertTrue(findings.stream().anyMatch(f -> "sql-injection".equals(f.get("rule"))));
            assertTrue(findings.stream().anyMatch(f -> "reflected-xss".equals(f.get("rule"))));
            assertTrue(findings.stream().anyMatch(f -> "insecure-cookie".equals(f.get("rule"))));
        } finally {
            jetty.stop();
        }
    }

    // Minimal Spring-shaped duck types to verify RouteDiscoverer reflection against Spring Boot 3 API
    public static final class FakePathPatternsCondition {
        public Set<String> getPatternValues() { return Set.of("/api/users/{id}"); }
    }

    public static final class FakeMethodsCondition {
        public Set<String> getMethods() { return Set.of("GET", "DELETE"); }
    }

    public static final class FakeMappingInfo {
        public FakePathPatternsCondition getPathPatternsCondition() { return new FakePathPatternsCondition(); }
        public FakeMethodsCondition getMethodsCondition() { return new FakeMethodsCondition(); }
    }

    public static final class FakeHandlerMethod {
        public Class<?> getBeanType() { return FakeHandlerMethod.class; }
        public java.lang.reflect.Method getMethod() throws NoSuchMethodException {
            return FakeHandlerMethod.class.getMethod("getBeanType");
        }
    }

    public static final class FakeRequestMappingHandlerMapping {
        public Map<Object, Object> getHandlerMethods() {
            return Map.of(new FakeMappingInfo(), new FakeHandlerMethod());
        }
    }

    @Test
    void routeDiscovererReportsSpringMvcRoutesToCollector() throws Exception {
        List<String> bodies = new CopyOnWriteArrayList<>();
        HttpServer collector = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        collector.createContext("/api/routes", ex -> {
            bodies.add(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] ok = "{}".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, ok.length);
            ex.getResponseBody().write(ok);
            ex.close();
        });
        collector.start();

        try {
            RuntimeEngine.setConfig(Config.builder()
                    .collector("http://127.0.0.1:" + collector.getAddress().getPort())
                    .service("spring-shop")
                    .quiet(true)
                    .build());

            RouteDiscoverer.reportSpringHandlerMapping(new FakeRequestMappingHandlerMapping());
            TelemetrySender.waitForRoutes(5000);

            assertEquals(1, bodies.size());
            assertTrue(bodies.get(0).contains("\"framework\":\"spring-boot\""));
            assertTrue(bodies.get(0).contains("\"language\":\"java\""));
            assertTrue(bodies.get(0).contains("/api/users/{id}"));
        } finally {
            collector.stop(0);
        }
    }
}
