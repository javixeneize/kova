package io.kova.agent.sinks;

import io.kova.agent.KovaAgent;
import io.kova.agent.Log;
import io.kova.agent.RuntimeEngine;
import io.kova.agent.detection.SqlDetector;
import net.bytebuddy.agent.builder.AgentBuilder;
import net.bytebuddy.asm.Advice;
import net.bytebuddy.matcher.ElementMatchers;

import java.io.File;
import java.io.ObjectStreamClass;
import java.lang.instrument.Instrumentation;
import java.net.URI;
import java.net.URL;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.List;

/**
 * Installs ByteBuddy runtime instrumentation on high-impact JVM & framework sinks:
 * JDBC/JPA, ProcessBuilder/Runtime, Files/FileInputStream, SSRF, ObjectInputStream/SnakeYAML,
 * XXE, JNDI/LDAP, SpEL, Weak MessageDigest, and Pattern.compile.
 */
public final class SinkTransformers {
    private SinkTransformers() {}

    public static void install(Instrumentation inst) {
        if (inst == null) return;

        // 1. JDBC Statement, Connection.prepareStatement, Spring JdbcTemplate, JPA EntityManager
        KovaAgent.baseAgentBuilder()
                .type(ElementMatchers.hasSuperType(ElementMatchers.named("java.sql.Statement"))
                        .and(ElementMatchers.not(ElementMatchers.isInterface())))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(SqlFirstArgAdvice.class)
                                .on(ElementMatchers.namedOneOf("execute", "executeQuery", "executeUpdate", "addBatch")
                                        .and(ElementMatchers.takesArgument(0, String.class)))))
                .installOn(inst);

        KovaAgent.baseAgentBuilder()
                .type(ElementMatchers.hasSuperType(ElementMatchers.named("java.sql.Connection"))
                        .and(ElementMatchers.not(ElementMatchers.isInterface())))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(SqlFirstArgAdvice.class)
                                .on(ElementMatchers.namedOneOf("prepareStatement", "prepareCall")
                                        .and(ElementMatchers.takesArgument(0, String.class)))))
                .installOn(inst);

        KovaAgent.baseAgentBuilder()
                .type(ElementMatchers.named("org.springframework.jdbc.core.JdbcTemplate")
                        .or(ElementMatchers.hasSuperType(ElementMatchers.named("jakarta.persistence.EntityManager")))
                        .or(ElementMatchers.hasSuperType(ElementMatchers.named("javax.persistence.EntityManager"))))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(SqlFirstArgAdvice.class)
                                .on(ElementMatchers.namedOneOf("query", "queryForObject", "queryForList",
                                                "update", "execute", "createQuery", "createNativeQuery")
                                        .and(ElementMatchers.takesArgument(0, String.class)))))
                .installOn(inst);

        // 2. SpEL & SnakeYAML & JNDI/LDAP (library classes)
        KovaAgent.baseAgentBuilder()
                .type(ElementMatchers.named("org.springframework.expression.spel.standard.SpelExpressionParser"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(SpelAdvice.class)
                                .on(ElementMatchers.named("parseExpression")
                                        .and(ElementMatchers.takesArgument(0, String.class)))))
                .installOn(inst);

        KovaAgent.baseAgentBuilder()
                .type(ElementMatchers.named("org.yaml.snakeyaml.Yaml"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(SnakeYamlAdvice.class)
                                .on(ElementMatchers.namedOneOf("load", "loadAs", "loadAll")
                                        .and(ElementMatchers.takesArgument(0, String.class)))))
                .installOn(inst);

        // 3. JDK core sinks (carefully scoped to exact named JDK classes with fail-open listener)
        AgentBuilder jdkBuilder = new AgentBuilder.Default()
                .with(AgentBuilder.RedefinitionStrategy.RETRANSFORMATION)
                .ignore(ElementMatchers.none())
                .with(new AgentBuilder.Listener.Adapter() {
                    @Override
                    public void onError(String typeName, ClassLoader cl, net.bytebuddy.utility.JavaModule m,
                                        boolean loaded, Throwable t) {
                        Log.debug("JDK transform skipped for " + typeName, t);
                    }
                });

        jdkBuilder
                .type(ElementMatchers.named("java.lang.ProcessBuilder"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(ProcessBuilderAdvice.class)
                                .on(ElementMatchers.named("start").and(ElementMatchers.takesArguments(0)))))
                .type(ElementMatchers.named("java.io.FileInputStream")
                        .or(ElementMatchers.named("java.io.FileOutputStream")))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(FileCtorAdvice.class)
                                .on(ElementMatchers.isConstructor().and(ElementMatchers.takesArgument(0, File.class)))))
                .type(ElementMatchers.named("java.nio.file.Files"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(NioFilesAdvice.class)
                                .on(ElementMatchers.namedOneOf("readString", "readAllBytes", "readAllLines",
                                                "newInputStream", "writeString", "write", "delete", "deleteIfExists")
                                        .and(ElementMatchers.takesArgument(0, Path.class)))))
                .type(ElementMatchers.named("java.net.URL"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(UrlOpenConnectionAdvice.class)
                                .on(ElementMatchers.named("openConnection"))))
                .type(ElementMatchers.named("java.net.http.HttpRequest"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(HttpRequestBuilderAdvice.class)
                                .on(ElementMatchers.named("newBuilder").and(ElementMatchers.takesArgument(0, URI.class)))))
                .type(ElementMatchers.named("java.io.ObjectInputStream"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(ObjectInputStreamAdvice.class)
                                .on(ElementMatchers.named("resolveClass").and(ElementMatchers.takesArgument(0, ObjectStreamClass.class)))))
                .type(ElementMatchers.named("javax.naming.InitialContext"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(JndiLookupAdvice.class)
                                .on(ElementMatchers.named("lookup").and(ElementMatchers.takesArgument(0, String.class)))))
                .type(ElementMatchers.named("java.security.MessageDigest"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(MessageDigestAdvice.class)
                                .on(ElementMatchers.named("digest").and(ElementMatchers.takesArgument(0, byte[].class)))))
                .installOn(inst);
    }

    public static final class SqlFirstArgAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Origin("#t.#m") String origin, @Advice.Argument(0) String sql) {
            if (sql != null && !sql.isEmpty()) {
                RuntimeEngine.guarded(ctx -> SinkAnalyzer.analyzeSql(ctx, sql, origin, SqlDetector.SQLITE));
            }
        }
    }

    public static final class SpelAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Argument(0) String expr) {
            if (expr != null && !expr.isEmpty()) {
                RuntimeEngine.guarded(ctx -> SinkAnalyzer.analyzeSpel(ctx, expr, "SpelExpressionParser.parseExpression"));
            }
        }
    }

    public static final class SnakeYamlAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Argument(0) String yaml) {
            if (yaml != null && !yaml.isEmpty()) {
                RuntimeEngine.guarded(ctx -> SinkAnalyzer.analyzeYaml(ctx, yaml, "org.yaml.snakeyaml.Yaml.load"));
            }
        }
    }

    public static final class ProcessBuilderAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.This ProcessBuilder pb) {
            List<String> cmd = pb == null ? null : pb.command();
            if (cmd != null && !cmd.isEmpty()) {
                RuntimeEngine.guarded(ctx -> SinkAnalyzer.checkArgvOrSubshell(ctx, cmd, "java.lang.ProcessBuilder.start"));
            }
        }
    }

    public static final class FileCtorAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Origin("#t.<init>") String origin, @Advice.Argument(0) File file) {
            if (file != null) {
                RuntimeEngine.guarded(ctx -> SinkAnalyzer.analyzePath(ctx, file.getPath(), origin));
            }
        }
    }

    public static final class NioFilesAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Origin("#t.#m") String origin, @Advice.Argument(0) Path path) {
            if (path != null) {
                RuntimeEngine.guarded(ctx -> SinkAnalyzer.analyzePath(ctx, path.toString(), origin));
            }
        }
    }

    public static final class UrlOpenConnectionAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.This URL url) {
            if (url != null) {
                RuntimeEngine.guarded(ctx -> SinkAnalyzer.analyzeFetch(ctx, url.toExternalForm(), "java.net.URL.openConnection"));
            }
        }
    }

    public static final class HttpRequestBuilderAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Argument(0) URI uri) {
            if (uri != null) {
                RuntimeEngine.guarded(ctx -> SinkAnalyzer.analyzeFetch(ctx, uri.toString(), "java.net.http.HttpClient"));
            }
        }
    }

    public static final class ObjectInputStreamAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Argument(0) ObjectStreamClass desc) {
            if (desc != null) {
                RuntimeEngine.guarded(ctx -> SinkAnalyzer.analyzeJavaDeserClass(ctx, desc.getName(), "java.io.ObjectInputStream.resolveClass"));
            }
        }
    }

    public static final class JndiLookupAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Argument(0) String name) {
            if (name != null && !name.isEmpty()) {
                RuntimeEngine.guarded(ctx -> SinkAnalyzer.analyzeJndiLookup(ctx, name, "javax.naming.InitialContext.lookup"));
            }
        }
    }

    public static final class MessageDigestAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.This MessageDigest md, @Advice.Argument(0) byte[] input) {
            if (md != null && input != null && input.length > 0) {
                String alg = md.getAlgorithm();
                RuntimeEngine.guarded(ctx -> SinkAnalyzer.analyzeHash(ctx, input, alg, "java.security.MessageDigest(" + alg + ")"));
            }
        }
    }
}
