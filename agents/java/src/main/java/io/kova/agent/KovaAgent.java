package io.kova.agent;

import net.bytebuddy.agent.builder.AgentBuilder;
import net.bytebuddy.description.type.TypeDescription;
import net.bytebuddy.dynamic.DynamicType;
import net.bytebuddy.matcher.ElementMatchers;
import net.bytebuddy.utility.JavaModule;

import java.io.File;
import java.lang.instrument.Instrumentation;
import java.net.URI;
import java.security.CodeSource;
import java.util.jar.JarFile;

/**
 * JVM -javaagent entrypoint (`Premain-Class` & `Agent-Class`).
 * Attaches ByteBuddy transformers in fail-open mode so agent errors never prevent class loading or
 * crash the target application.
 */
public final class KovaAgent {
    private static volatile Instrumentation instrumentation;

    private KovaAgent() {}

    public static void premain(String agentArgs, Instrumentation inst) {
        installAgent(agentArgs, inst);
    }

    public static void agentmain(String agentArgs, Instrumentation inst) {
        installAgent(agentArgs, inst);
    }

    public static Instrumentation getInstrumentation() {
        return instrumentation;
    }

    private static void installAgent(String agentArgs, Instrumentation inst) {
        try {
            instrumentation = inst;
            Config cfg = Config.fromEnv(System.getenv(), agentArgs);
            if (!RuntimeEngine.install(cfg)) {
                return;
            }
            exposeAgentToBootstrap(inst);
            installTransformers(inst);
            if (!cfg.quiet) {
                Log.info("Kova Java agent v" + Identity.AGENT_VERSION
                        + " active (mode=" + cfg.mode + ", service=" + RuntimeEngine.serviceName() + ")");
            }
        } catch (Throwable err) {
            Log.debug("KovaAgent failed during startup (failing open)", err);
        }
    }

    /**
     * Makes the agent JAR visible to bootstrap-loaded JDK classes (java.sql.*, java.io.*, java.net.*).
     */
    private static void exposeAgentToBootstrap(Instrumentation inst) {
        if (inst == null) return;
        try {
            CodeSource cs = KovaAgent.class.getProtectionDomain().getCodeSource();
            if (cs == null || cs.getLocation() == null) return;
            URI uri = cs.getLocation().toURI();
            File f = new File(uri);
            if (f.isFile() && f.getName().endsWith(".jar")) {
                inst.appendToBootstrapClassLoaderSearch(new JarFile(f));
            }
        } catch (Throwable err) {
            Log.debug("could not append agent JAR to bootstrap classloader", err);
        }
    }

    /**
     * Builds the base fail-open ByteBuddy AgentBuilder. Framework and sink transformers plug in here.
     */
    public static AgentBuilder baseAgentBuilder() {
        return new AgentBuilder.Default()
                .with(AgentBuilder.RedefinitionStrategy.RETRANSFORMATION)
                .with(AgentBuilder.TypeStrategy.Default.DECORATE)
                .ignore(ElementMatchers.nameStartsWith("io.kova.agent.")
                        .or(ElementMatchers.nameStartsWith("io.kova.shaded."))
                        .or(ElementMatchers.nameStartsWith("net.bytebuddy."))
                        .or(ElementMatchers.nameStartsWith("sun.reflect."))
                        .or(ElementMatchers.nameStartsWith("jdk.internal.reflect.")))
                .with(new FailOpenListener());
    }

    private static void installTransformers(Instrumentation inst) {
        if (inst == null) return;
        io.kova.agent.frameworks.FrameworkTransformers.install(inst);
        io.kova.agent.sinks.SinkTransformers.install(inst);
        Log.debug("ByteBuddy framework & sink instrumentation pipeline initialized", null);
    }

    private static final class FailOpenListener extends AgentBuilder.Listener.Adapter {
        @Override
        public void onError(String typeName, ClassLoader classLoader, JavaModule module,
                            boolean loaded, Throwable throwable) {
            Log.debug("ByteBuddy transform error on " + typeName + " (failing open)", throwable);
        }

        @Override
        public void onTransformation(TypeDescription typeDescription, ClassLoader classLoader,
                                     JavaModule module, boolean loaded, DynamicType dynamicType) {
            Log.debug("Instrumented " + typeDescription.getName(), null);
        }
    }
}
