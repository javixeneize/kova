package io.kova.agent.sinks;

import io.kova.agent.RuntimeEngine;
import io.kova.agent.context.RequestContext;
import io.kova.agent.detection.SqlDetector;
import io.kova.agent.telemetry.CbomRegistry;

import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import java.io.File;
import java.io.ObjectStreamClass;
import java.net.URI;
import java.net.URL;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Static bridge invoked by ByteBuddy inlined Advice methods.
 * Keeping all logic and lambdas outside @Advice methods ensures inlined bytecode into JDK
 * and framework classes contains only a single invokestatic call (no invokedynamic/private access
 * or ClassCircularityError).
 */
public final class SinkBridge {
    private static final String SEEN_CALLS_KEY = "_seenSinkCalls";

    private SinkBridge() {}

    @SuppressWarnings("unchecked")
    private static boolean firstInRequest(RequestContext ctx, String category, String value) {
        Object raw = ctx.getNotes().computeIfAbsent(SEEN_CALLS_KEY, k -> new HashSet<String>());
        if (raw instanceof Set<?>) {
            return ((Set<String>) raw).add(category + "\0" + value);
        }
        return true;
    }

    public static void onSql(String origin, String sql) {
        if (sql != null && !sql.isEmpty()) {
            RuntimeEngine.guarded(ctx -> firstInRequest(ctx, "sql", sql)
                    ? SinkAnalyzer.analyzeSql(ctx, sql, origin, SqlDetector.SQLITE) : null);
        }
    }

    public static void onSpel(String expr) {
        if (expr != null && !expr.isEmpty()) {
            RuntimeEngine.guarded(ctx -> firstInRequest(ctx, "spel", expr)
                    ? SinkAnalyzer.analyzeSpel(ctx, expr, "SpelExpressionParser.parseExpression") : null);
        }
    }

    public static void onYaml(String yaml) {
        if (yaml != null && !yaml.isEmpty()) {
            RuntimeEngine.guarded(ctx -> firstInRequest(ctx, "yaml", yaml)
                    ? SinkAnalyzer.analyzeYaml(ctx, yaml, "org.yaml.snakeyaml.Yaml.load") : null);
        }
    }

    public static void onProcessBuilderStart(Object pbObj) {
        if (!(pbObj instanceof ProcessBuilder)) return;
        List<String> cmd = ((ProcessBuilder) pbObj).command();
        if (cmd != null && !cmd.isEmpty()) {
            RuntimeEngine.guarded(ctx -> SinkAnalyzer.checkArgvOrSubshell(ctx, cmd, "java.lang.ProcessBuilder.start"));
        }
    }

    public static void onFile(String origin, Object fileObj) {
        if (fileObj instanceof File) {
            String path = ((File) fileObj).getPath();
            RuntimeEngine.guarded(ctx -> firstInRequest(ctx, "path", path)
                    ? SinkAnalyzer.analyzePath(ctx, path, origin) : null);
        }
    }

    public static void onPath(String origin, Object pathObj) {
        if (pathObj instanceof Path) {
            String path = pathObj.toString();
            RuntimeEngine.guarded(ctx -> firstInRequest(ctx, "path", path)
                    ? SinkAnalyzer.analyzePath(ctx, path, origin) : null);
        }
    }

    public static void onUrlOpen(Object urlObj) {
        if (urlObj instanceof URL) {
            String target = ((URL) urlObj).toExternalForm();
            RuntimeEngine.guarded(ctx -> firstInRequest(ctx, "fetch", target)
                    ? SinkAnalyzer.analyzeFetch(ctx, target, "java.net.URL.openConnection") : null);
        }
    }

    public static void onHttpRequestUri(Object uriObj) {
        if (uriObj instanceof URI) {
            String target = uriObj.toString();
            RuntimeEngine.guarded(ctx -> firstInRequest(ctx, "fetch", target)
                    ? SinkAnalyzer.analyzeFetch(ctx, target, "java.net.http.HttpClient") : null);
        }
    }

    public static void onResolveClass(Object descObj) {
        if (descObj instanceof ObjectStreamClass) {
            String className = ((ObjectStreamClass) descObj).getName();
            RuntimeEngine.guarded(ctx -> SinkAnalyzer.analyzeJavaDeserClass(ctx, className, "java.io.ObjectInputStream.resolveClass"));
        }
    }

    public static void onJndiLookup(String name) {
        if (name != null && !name.isEmpty()) {
            RuntimeEngine.guarded(ctx -> firstInRequest(ctx, "jndi", name)
                    ? SinkAnalyzer.analyzeJndiLookup(ctx, name, "javax.naming.InitialContext.lookup") : null);
        }
    }

    public static void onMessageDigest(Object mdObj, byte[] input) {
        if (mdObj instanceof MessageDigest && input != null && input.length > 0) {
            String alg = ((MessageDigest) mdObj).getAlgorithm();
            CbomRegistry.recordMessageDigest(alg);
            RuntimeEngine.guarded(ctx -> SinkAnalyzer.analyzeHash(ctx, input, alg, "java.security.MessageDigest(" + alg + ")"));
        }
    }

    public static void onMessageDigestGetInstance(String alg) {
        CbomRegistry.recordMessageDigest(alg);
    }

    public static void onCipherGetInstance(String transformation) {
        CbomRegistry.recordCipher(transformation);
    }

    public static void onMacGetInstance(String alg) {
        CbomRegistry.recordMac(alg);
    }

    public static void onSignatureGetInstance(String alg) {
        CbomRegistry.recordSignature(alg);
    }

    public static void onSecretKeyFactoryGetInstance(String alg) {
        CbomRegistry.recordSecretKeyFactory(alg);
    }

    public static void onKeyPairGeneratorInit(Object kpgObj, int keySize) {
        if (kpgObj instanceof KeyPairGenerator) {
            CbomRegistry.recordKeyPairGenerator(((KeyPairGenerator) kpgObj).getAlgorithm(), keySize);
        }
    }

    public static void onTlsHandshake(Object sockObj) {
        if (sockObj instanceof SSLSocket) {
            try {
                SSLSession session = ((SSLSocket) sockObj).getSession();
                if (session != null && session.isValid()) {
                    CbomRegistry.recordTlsSession(
                            session.getProtocol(),
                            session.getCipherSuite(),
                            session.getPeerHost(),
                            session.getPeerPort());
                }
            } catch (Throwable ignored) {
                // Fail open
            }
        }
    }
}
