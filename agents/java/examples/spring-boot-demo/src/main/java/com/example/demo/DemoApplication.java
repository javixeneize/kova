package com.example.demo;

import jakarta.annotation.PostConstruct;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.web.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/**
 * Intentionally vulnerable Spring Boot 3 demo application for Kova IAST + RASP.
 * Zero Kova imports or Maven dependencies — attach via -javaagent:kova-agent.jar:
 *
 *   JAVA_TOOL_OPTIONS="-javaagent:../../target/kova-agent.jar" \
 *   IAST_COLLECTOR=http://localhost:8800 IAST_SERVICE=spring-demo \
 *   java -jar target/spring-boot-demo.jar
 *
 * Pass optional CLI request arguments to run a self-contained demo batch and exit cleanly:
 *
 *   java -javaagent:../../target/kova-agent.jar -jar target/spring-boot-demo.jar \
 *     "GET /users/42" "GET /users?name=alice" "GET /users?name=' OR '1'='1"
 */
@SpringBootApplication
@RestController
public class DemoApplication {

    private final JdbcTemplate jdbc;

    public DemoApplication(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @PostConstruct
    void initSchema() {
        jdbc.execute("CREATE TABLE IF NOT EXISTS users (id INT PRIMARY KEY, name VARCHAR(100))");
        jdbc.execute("MERGE INTO users KEY(id) VALUES (1, 'alice'), (2, 'bob')");
    }

    @GetMapping("/users/{id}")
    public Map<String, Object> getUserById(@PathVariable String id) {
        return Map.of("id", id);
    }

    @GetMapping("/users")
    public List<Map<String, Object>> findUsersUnsafe(@RequestParam(defaultValue = "alice") String name) {
        return jdbc.queryForList("SELECT id, name FROM users WHERE name = '" + name + "'");
    }

    @GetMapping("/users/safe")
    public List<Map<String, Object>> findUsersSafe(@RequestParam(defaultValue = "alice") String name) {
        return jdbc.queryForList("SELECT id, name FROM users WHERE name = ?", name);
    }

    @GetMapping("/file")
    public String readFile(@RequestParam(defaultValue = "pom.xml") String name) {
        Path p = Path.of(".", name);
        try {
            String content = Files.readString(p);
            return content.substring(0, Math.min(80, content.length()));
        } catch (IOException e) {
            return "not-found:" + p;
        }
    }

    @GetMapping("/ping")
    public String ping(@RequestParam(defaultValue = "localhost") String host) throws Exception {
        Process proc = new ProcessBuilder("sh", "-c", "echo ping " + host).start();
        byte[] out = proc.getInputStream().readAllBytes();
        proc.waitFor();
        return new String(out, StandardCharsets.UTF_8);
    }

    @GetMapping("/fetch")
    public String fetchUrl(@RequestParam(defaultValue = "https://example.invalid/") String url) {
        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofMillis(300))
                .GET()
                .build();
        return "prepared:" + req.uri();
    }

    @GetMapping("/spel")
    public String evalSpel(@RequestParam(defaultValue = "'hello'") String expr) {
        Object val = new SpelExpressionParser().parseExpression(expr).getValue();
        return String.valueOf(val);
    }

    @GetMapping("/hash")
    public Map<String, String> weakHash(@RequestParam(defaultValue = "demo12345") String secret) throws Exception {
        byte[] digest = MessageDigest.getInstance("MD5").digest(secret.getBytes(StandardCharsets.UTF_8));
        return Map.of("md5", HexFormat.of().formatHex(digest));
    }

    @GetMapping("/redirect")
    public void redirect(@RequestParam(defaultValue = "/users/1") String next, HttpServletResponse res) throws IOException {
        res.sendRedirect(next);
    }

    @GetMapping("/cookie")
    public String setCookie(HttpServletResponse res) {
        res.addCookie(new Cookie("session_id", "demo-token-12345"));
        return "cookie set";
    }

    public static void main(String[] args) throws Exception {
        List<String> specs = List.of(args);
        SpringApplication app = new SpringApplication(DemoApplication.class);
        if (!specs.isEmpty()) {
            app.setDefaultProperties(Map.of("server.port", "0"));
        }
        ConfigurableApplicationContext ctx = app.run();
        if (specs.isEmpty()) {
            return;
        }

        int port = ((ServletWebServerApplicationContext) ctx).getWebServer().getPort();
        HttpClient client = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofSeconds(5))
                .build();
        try {
            for (String spec : specs) {
                String[] parts = spec.trim().split("\\s+", 2);
                String method = parts.length > 1 ? parts[0].toUpperCase() : "GET";
                String target = parts.length > 1 ? parts[1] : parts[0];
                URI uri = URI.create("http://127.0.0.1:" + port + target);
                HttpResponse<String> resp = client.send(
                        HttpRequest.newBuilder(uri).method(method, HttpRequest.BodyPublishers.noBody()).build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                System.out.println(resp.statusCode() + " " + spec);
            }
        } finally {
            ctx.close();
        }
    }
}
