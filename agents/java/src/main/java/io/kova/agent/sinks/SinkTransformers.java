package io.kova.agent.sinks;

import io.kova.agent.BootstrapInstaller;
import io.kova.agent.Log;
import io.kova.agent.telemetry.CbomRegistry;
import net.bytebuddy.agent.builder.AgentBuilder;
import net.bytebuddy.asm.Advice;
import net.bytebuddy.description.type.TypeDescription;
import net.bytebuddy.dynamic.ClassFileLocator;
import net.bytebuddy.dynamic.DynamicType;
import net.bytebuddy.matcher.ElementMatchers;
import net.bytebuddy.utility.JavaModule;

import java.io.File;
import java.io.ObjectStreamClass;
import java.lang.instrument.Instrumentation;
import java.net.URI;
import java.nio.file.Path;

/**
 * Installs ByteBuddy runtime instrumentation on high-impact JVM & framework sinks:
 * JDBC/JPA, ProcessBuilder/Runtime, Files/FileInputStream, SSRF, ObjectInputStream/SnakeYAML,
 * XXE, JNDI/LDAP, SpEL, Weak MessageDigest, and Pattern.compile.
 */
public final class SinkTransformers {
    private SinkTransformers() {}

    public static void install(Instrumentation inst) {
        if (inst == null) return;
        ClassFileLocator locator = BootstrapInstaller.adviceLocator();

        // Pre-initialize SinkBridge, CbomRegistry & ProcessBuilder to avoid ClassCircularityError during JDK classload
        try {
            Class.forName(CbomRegistry.class.getName());
            Class.forName(SinkBridge.class.getName());
            Class.forName("java.lang.ProcessBuilder");
        } catch (Throwable ignored) {}

        // 1. JDBC Statement, Connection.prepareStatement, Spring JdbcTemplate, JPA EntityManager
        BootstrapInstaller.baseAgentBuilder()
                .type(ElementMatchers.hasSuperType(ElementMatchers.named("java.sql.Statement"))
                        .and(ElementMatchers.not(ElementMatchers.isInterface())))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(SqlFirstArgAdvice.class, locator)
                                .on(ElementMatchers.namedOneOf("execute", "executeQuery", "executeUpdate", "addBatch")
                                        .and(ElementMatchers.takesArgument(0, String.class)))))
                .installOn(inst);

        BootstrapInstaller.baseAgentBuilder()
                .type(ElementMatchers.hasSuperType(ElementMatchers.named("java.sql.Connection"))
                        .and(ElementMatchers.not(ElementMatchers.isInterface())))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(SqlFirstArgAdvice.class, locator)
                                .on(ElementMatchers.namedOneOf("prepareStatement", "prepareCall")
                                        .and(ElementMatchers.takesArgument(0, String.class)))))
                .installOn(inst);

        BootstrapInstaller.baseAgentBuilder()
                .type(ElementMatchers.named("org.springframework.jdbc.core.JdbcTemplate")
                        .or(ElementMatchers.hasSuperType(ElementMatchers.named("jakarta.persistence.EntityManager")))
                        .or(ElementMatchers.hasSuperType(ElementMatchers.named("javax.persistence.EntityManager"))))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(SqlFirstArgAdvice.class, locator)
                                .on(ElementMatchers.namedOneOf("query", "queryForObject", "queryForList",
                                                "update", "execute", "createQuery", "createNativeQuery")
                                        .and(ElementMatchers.takesArgument(0, String.class)))))
                .installOn(inst);

        // 2. SpEL & SnakeYAML (library classes)
        BootstrapInstaller.baseAgentBuilder()
                .type(ElementMatchers.named("org.springframework.expression.spel.standard.SpelExpressionParser")
                        .or(ElementMatchers.named("org.springframework.expression.common.TemplateAwareExpressionParser")))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(SpelAdvice.class, locator)
                                .on(ElementMatchers.namedOneOf("parseExpression", "doParseExpression")
                                        .and(ElementMatchers.takesArgument(0, String.class)))))
                .installOn(inst);

        BootstrapInstaller.baseAgentBuilder()
                .type(ElementMatchers.named("org.yaml.snakeyaml.Yaml"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(SnakeYamlAdvice.class, locator)
                                .on(ElementMatchers.namedOneOf("load", "loadAs", "loadAll")
                                        .and(ElementMatchers.takesArgument(0, String.class)))))
                .installOn(inst);

        // 3. JDK core sinks (strictly scoped to exact JDK classes, disableClassFormatChanges for retransformation)
        AgentBuilder jdkBuilder = new AgentBuilder.Default()
                .disableClassFormatChanges()
                .with(AgentBuilder.RedefinitionStrategy.RETRANSFORMATION)
                .with(AgentBuilder.TypeStrategy.Default.DECORATE)
                .ignore(ElementMatchers.none())
                .with(new AgentBuilder.Listener.Adapter() {
                    @Override
                    public void onError(String typeName, ClassLoader cl, JavaModule m,
                                        boolean loaded, Throwable t) {
                        Log.debug("JDK transform skipped for " + typeName, t);
                    }

                    @Override
                    public void onTransformation(TypeDescription td, ClassLoader cl,
                                                 JavaModule m, boolean loaded, DynamicType dt) {
                        Log.debug("Instrumented JDK " + td.getName(), null);
                    }
                });

        jdkBuilder
                .type(ElementMatchers.named("java.lang.ProcessBuilder"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(ProcessBuilderAdvice.class, locator)
                                .on(ElementMatchers.named("start").and(ElementMatchers.takesArguments(0)))))
                .type(ElementMatchers.named("java.io.FileInputStream")
                        .or(ElementMatchers.named("java.io.FileOutputStream")))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(FileCtorAdvice.class, locator)
                                .on(ElementMatchers.isConstructor().and(ElementMatchers.takesArgument(0, File.class)))))
                .type(ElementMatchers.named("java.nio.file.Files"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(NioFilesAdvice.class, locator)
                                .on(ElementMatchers.namedOneOf("readString", "readAllBytes", "readAllLines",
                                                "newInputStream", "writeString", "write", "delete", "deleteIfExists")
                                        .and(ElementMatchers.takesArgument(0, Path.class)))))
                .type(ElementMatchers.named("java.net.URL"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(UrlOpenConnectionAdvice.class, locator)
                                .on(ElementMatchers.named("openConnection"))))
                .type(ElementMatchers.named("java.net.http.HttpRequest"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(HttpRequestBuilderAdvice.class, locator)
                                .on(ElementMatchers.named("newBuilder").and(ElementMatchers.takesArgument(0, URI.class)))))
                .type(ElementMatchers.named("java.io.ObjectInputStream"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(ObjectInputStreamAdvice.class, locator)
                                .on(ElementMatchers.named("resolveClass").and(ElementMatchers.takesArgument(0, ObjectStreamClass.class)))))
                .type(ElementMatchers.named("javax.naming.InitialContext"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(JndiLookupAdvice.class, locator)
                                .on(ElementMatchers.named("lookup").and(ElementMatchers.takesArgument(0, String.class)))))
                .type(ElementMatchers.named("java.security.MessageDigest"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(MessageDigestAdvice.class, locator)
                                .on(ElementMatchers.named("digest").and(ElementMatchers.takesArgument(0, byte[].class))))
                        .visit(Advice.to(MessageDigestGetInstanceAdvice.class, locator)
                                .on(ElementMatchers.named("getInstance").and(ElementMatchers.takesArgument(0, String.class)))))
                .type(ElementMatchers.named("javax.crypto.Cipher"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(CipherGetInstanceAdvice.class, locator)
                                .on(ElementMatchers.named("getInstance").and(ElementMatchers.takesArgument(0, String.class)))))
                .type(ElementMatchers.named("javax.crypto.Mac"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(MacGetInstanceAdvice.class, locator)
                                .on(ElementMatchers.named("getInstance").and(ElementMatchers.takesArgument(0, String.class)))))
                .type(ElementMatchers.named("java.security.Signature"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(SignatureGetInstanceAdvice.class, locator)
                                .on(ElementMatchers.named("getInstance").and(ElementMatchers.takesArgument(0, String.class)))))
                .type(ElementMatchers.named("javax.crypto.SecretKeyFactory"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(SecretKeyFactoryAdvice.class, locator)
                                .on(ElementMatchers.named("getInstance").and(ElementMatchers.takesArgument(0, String.class)))))
                .type(ElementMatchers.named("java.security.KeyPairGenerator"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(KeyPairGeneratorInitAdvice.class, locator)
                                .on(ElementMatchers.named("initialize").and(ElementMatchers.takesArgument(0, int.class)))))
                .type(ElementMatchers.named("sun.security.ssl.SSLSocketImpl"))
                .transform((b, td, cl, mod, pd) -> b
                        .visit(Advice.to(TlsHandshakeAdvice.class, locator)
                                .on(ElementMatchers.named("startHandshake").and(ElementMatchers.takesArguments(0)))))
                .installOn(inst);
    }

    public static final class SqlFirstArgAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Origin("#t.#m") String origin, @Advice.Argument(0) String sql) {
            SinkBridge.onSql(origin, sql);
        }
    }

    public static final class SpelAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Argument(0) String expr) {
            SinkBridge.onSpel(expr);
        }
    }

    public static final class SnakeYamlAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Argument(0) String yaml) {
            SinkBridge.onYaml(yaml);
        }
    }

    public static final class ProcessBuilderAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.This Object pb) {
            SinkBridge.onProcessBuilderStart(pb);
        }
    }

    public static final class FileCtorAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Origin("#t.<init>") String origin, @Advice.Argument(0) Object file) {
            SinkBridge.onFile(origin, file);
        }
    }

    public static final class NioFilesAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Origin("#t.#m") String origin, @Advice.Argument(0) Object path) {
            SinkBridge.onPath(origin, path);
        }
    }

    public static final class UrlOpenConnectionAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.This Object url) {
            SinkBridge.onUrlOpen(url);
        }
    }

    public static final class HttpRequestBuilderAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Argument(0) Object uri) {
            SinkBridge.onHttpRequestUri(uri);
        }
    }

    public static final class ObjectInputStreamAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Argument(0) Object desc) {
            SinkBridge.onResolveClass(desc);
        }
    }

    public static final class JndiLookupAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Argument(0) String name) {
            SinkBridge.onJndiLookup(name);
        }
    }

    public static final class MessageDigestAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.This Object md, @Advice.Argument(0) byte[] input) {
            SinkBridge.onMessageDigest(md, input);
        }
    }

    public static final class MessageDigestGetInstanceAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Argument(0) String alg) {
            SinkBridge.onMessageDigestGetInstance(alg);
        }
    }

    public static final class CipherGetInstanceAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Argument(0) String transformation) {
            SinkBridge.onCipherGetInstance(transformation);
        }
    }

    public static final class MacGetInstanceAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Argument(0) String alg) {
            SinkBridge.onMacGetInstance(alg);
        }
    }

    public static final class SignatureGetInstanceAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Argument(0) String alg) {
            SinkBridge.onSignatureGetInstance(alg);
        }
    }

    public static final class SecretKeyFactoryAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.Argument(0) String alg) {
            SinkBridge.onSecretKeyFactoryGetInstance(alg);
        }
    }

    public static final class KeyPairGeneratorInitAdvice {
        @Advice.OnMethodEnter
        public static void onEnter(@Advice.This Object kpg, @Advice.Argument(0) int keySize) {
            SinkBridge.onKeyPairGeneratorInit(kpg, keySize);
        }
    }

    public static final class TlsHandshakeAdvice {
        @Advice.OnMethodExit(suppress = Throwable.class)
        public static void onExit(@Advice.This Object sock) {
            SinkBridge.onTlsHandshake(sock);
        }
    }
}
