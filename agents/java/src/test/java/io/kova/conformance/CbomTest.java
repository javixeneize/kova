package io.kova.conformance;

import com.sun.net.httpserver.HttpServer;
import io.kova.agent.Config;
import io.kova.agent.RuntimeEngine;
import io.kova.agent.context.ContextHolder;
import io.kova.agent.context.RequestContext;
import io.kova.agent.context.Source;
import io.kova.agent.json.Json;
import io.kova.agent.sinks.ResponseInspector;
import io.kova.agent.sinks.SinkBridge;
import io.kova.agent.telemetry.CbomRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for Java Runtime CBOM registry, JCA/JSSE/JWT bridge hooks, CycloneDX 1.6 writer,
 * and collector POST /api/crypto delivery.
 * Placed in io.kova.conformance so FrameAttribution classifies test calls as APP code.
 */
public class CbomTest {

    @BeforeEach
    void setUp() {
        RuntimeEngine.reset();
        RuntimeEngine.setConfig(Config.builder()
                .service("java-cbom-test")
                .environment("ci")
                .release("v0.4.0")
                .output("/dev/null")
                .quiet(true)
                .cbomEnabled(true)
                .build());
    }

    @AfterEach
    void tearDown() {
        RuntimeEngine.reset();
    }

    @Test
    void jcaBridgeHooksDeduplicateAndClassifyPqcPosture() throws Exception {
        SinkBridge.onMessageDigestGetInstance("MD5");
        for (int i = 0; i < 4; i++) {
            SinkBridge.onMessageDigestGetInstance("SHA-256");
        }
        SinkBridge.onCipherGetInstance("AES/GCM/NoPadding");
        SinkBridge.onCipherGetInstance("AES"); // bare AES defaults to ECB in JCA!
        SinkBridge.onCipherGetInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // JCA RSA placeholder, NOT weak ECB!
        SinkBridge.onCipherGetInstance("DESede/CBC/PKCS5Padding");
        SinkBridge.onMacGetInstance("HmacSHA256");
        SinkBridge.onSecretKeyFactoryGetInstance("PBKDF2WithHmacSHA256");
        SinkBridge.onSignatureGetInstance("SHA256withRSA");

        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        SinkBridge.onKeyPairGeneratorInit(rsa, 2048);
        SinkBridge.onKeyPairGeneratorInit(rsa, 1024);

        CbomRegistry.recordTlsSession("TLSv1.3", "TLS_AES_256_GCM_SHA384", "api.payments.example", 443);

        List<Map<String, Object>> snap = CbomRegistry.snapshot();
        Map<String, Map<String, Object>> byAlg = new HashMap<>();
        for (Map<String, Object> item : snap) {
            byAlg.put(String.valueOf(item.get("algorithm")), item);
        }

        assertTrue(byAlg.containsKey("MD5"));
        assertTrue(byAlg.containsKey("SHA-256"));
        assertEquals(4, ((Number) byAlg.get("SHA-256").get("uses")).intValue());
        assertTrue(String.valueOf(byAlg.get("SHA-256").get("file")).endsWith("CbomTest.java"));
        assertTrue(((Number) byAlg.get("SHA-256").get("line")).intValue() > 0);

        assertEquals("gcm", byAlg.get("AES-GCM").get("mode"));
        assertEquals("ae", byAlg.get("AES-GCM").get("primitive"));
        assertEquals("ecb", byAlg.get("AES-ECB").get("mode"));
        assertNull(byAlg.get("RSA").get("mode"));
        assertEquals("pke", byAlg.get("RSA").get("primitive"));
        assertTrue(byAlg.containsKey("3DES-CBC"));
        assertTrue(byAlg.containsKey("HMAC-SHA256"));
        assertTrue(byAlg.containsKey("PBKDF2-HMAC-SHA256"));
        assertEquals("kdf", byAlg.get("PBKDF2-HMAC-SHA256").get("primitive"));
        assertEquals(2048, ((Number) byAlg.get("RSA-2048").get("key_bits")).intValue());
        assertEquals(1024, ((Number) byAlg.get("RSA-1024").get("key_bits")).intValue());
        assertEquals("protocol", byAlg.get("TLSv1.3").get("asset_type"));
        assertEquals("TLS_AES_256_GCM_SHA384", byAlg.get("TLSv1.3").get("cipher_suite"));
        assertEquals("api.payments.example:443", byAlg.get("TLSv1.3").get("target"));

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> components = (List<Map<String, Object>>) CbomRegistry.toCycloneDx().get("components");
        Map<String, String> riskByName = new HashMap<>();
        for (Map<String, Object> comp : components) {
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> props = (List<Map<String, Object>>) comp.get("properties");
            for (Map<String, Object> p : props) {
                if ("kova:risk".equals(p.get("name"))) {
                    riskByName.put(String.valueOf(comp.get("name")), String.valueOf(p.get("value")));
                }
            }
        }
        assertEquals("weak", riskByName.get("MD5"));
        assertEquals("weak", riskByName.get("AES-ECB"));
        assertEquals("weak", riskByName.get("3DES-CBC"));
        assertEquals("weak", riskByName.get("RSA-1024"));
        assertEquals("quantum-vulnerable", riskByName.get("RSA"));
        assertEquals("quantum-vulnerable", riskByName.get("RSA-2048"));
        assertEquals("quantum-vulnerable", riskByName.get("TLSv1.3"));
        assertEquals("quantum-safe", riskByName.get("SHA-256"));
        assertEquals("quantum-safe", riskByName.get("AES-GCM"));
        assertEquals("quantum-safe", riskByName.get("HMAC-SHA256"));
        assertEquals("quantum-safe", riskByName.get("PBKDF2-HMAC-SHA256"));
    }

    @Test
    void guardExcludesInternalCryptoWhileJwtHeaderIsRecorded() {
        try (ContextHolder.Scope ignored = ContextHolder.guard()) {
            SinkBridge.onMessageDigestGetInstance("SHA-256");
            SinkBridge.onMacGetInstance("HmacSHA256");
        }
        assertTrue(CbomRegistry.snapshot().isEmpty());

        String h = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"RS256\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        String p = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"sub\":\"u1\"}".getBytes(StandardCharsets.UTF_8));
        String jwt = h + "." + p + ".fakesig";

        RequestContext ctx = new RequestContext("servlet", "GET", "/me",
                () -> Collections.singletonList(new Source("header", "Authorization", "Bearer " + jwt)));
        try (ContextHolder.Scope ignored = ContextHolder.enter(ctx)) {
            Map<String, Object> loc = Map.of("file", "AuthController.java", "relative", "AuthController.java", "line", 30, "function", "me");
            ResponseInspector.inspect(200, Collections.emptyList(), null, "", "example.com", true, loc, false);
        }

        List<Map<String, Object>> snap = CbomRegistry.snapshot();
        assertEquals(1, snap.size());
        assertEquals("RS256", snap.get(0).get("algorithm"));
        assertEquals("jwt", snap.get(0).get("library"));
    }

    @Test
    void configParsesCbomEnvAndAgentArgsAndWritesCycloneDxFile(@TempDir Path tmp) throws Exception {
        Map<String, String> env = Map.of("IAST_CBOM", "0", "IAST_CBOM_OUTPUT", tmp.resolve("env.cdx.json").toString());
        Config cfgOff = Config.fromEnv(env, null);
        assertFalse(cfgOff.cbomEnabled);
        assertTrue(cfgOff.cbomOutput.endsWith("env.cdx.json"));

        Path outCbom = tmp.resolve("java.cdx.json");
        Config cfgArg = Config.fromEnv(Collections.emptyMap(), "cbom=" + outCbom);
        assertTrue(cfgArg.cbomEnabled);
        assertEquals(outCbom.toAbsolutePath().normalize().toString(), cfgArg.cbomOutput);

        SinkBridge.onMessageDigestGetInstance("MD5");
        SinkBridge.onCipherGetInstance("AES/GCM/NoPadding");
        CbomRegistry.writeCbom(outCbom.toString());

        assertTrue(Files.isRegularFile(outCbom));
        String json = Files.readString(outCbom, StandardCharsets.UTF_8);
        Map<String, Object> parsed = Json.parseObject(json);
        assertEquals("CycloneDX", parsed.get("bomFormat"));
        assertEquals("1.6", parsed.get("specVersion"));
        @SuppressWarnings("unchecked")
        List<Object> comps = (List<Object>) parsed.get("components");
        assertEquals(2, comps.size());
    }

    @Test
    void flushDeliversCryptoBatchToCollector() throws Exception {
        List<String> receivedBodies = Collections.synchronizedList(new ArrayList<>());
        List<String> receivedAuth = Collections.synchronizedList(new ArrayList<>());
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/crypto", exchange -> {
            byte[] body = exchange.getRequestBody().readAllBytes();
            receivedBodies.add(new String(body, StandardCharsets.UTF_8));
            receivedAuth.add(exchange.getRequestHeaders().getFirst("Authorization"));
            byte[] resp = "{\"stored\":2,\"new\":2}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, resp.length);
            exchange.getResponseBody().write(resp);
            exchange.close();
        });
        server.createContext("/api/policy", exchange -> {
            byte[] resp = "{}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, resp.length);
            exchange.getResponseBody().write(resp);
            exchange.close();
        });
        server.start();
        try {
            String url = "http://127.0.0.1:" + server.getAddress().getPort();
            RuntimeEngine.setConfig(Config.builder()
                    .service("orders-java")
                    .environment("staging")
                    .release("v3.0.0")
                    .collector(url)
                    .token("java-cbom-tok")
                    .policyPollSeconds(0)
                    .flushOnRequest(true)
                    .output("/dev/null")
                    .quiet(true)
                    .cbomEnabled(true)
                    .build());

            SinkBridge.onMessageDigestGetInstance("MD5");
            SinkBridge.onCipherGetInstance("AES/GCM/NoPadding");
            RuntimeEngine.flush(3000);
        } finally {
            server.stop(0);
        }

        assertEquals(1, receivedBodies.size());
        assertEquals("Bearer java-cbom-tok", receivedAuth.get(0));
        Map<String, Object> payload = Json.parseObject(receivedBodies.get(0));
        assertEquals("orders-java", payload.get("service"));
        assertEquals("java", payload.get("language"));
        assertEquals("staging", payload.get("environment"));
        assertEquals("v3.0.0", payload.get("release"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> assets = (List<Map<String, Object>>) payload.get("assets");
        assertEquals(2, assets.size());
    }
}
