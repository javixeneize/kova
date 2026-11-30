package io.kova.agent;

import io.kova.agent.frameworks.FrameworkTransformers;
import io.kova.agent.sinks.SinkTransformers;
import io.kova.agent.telemetry.SnapStartSupport;
import net.bytebuddy.agent.builder.AgentBuilder;
import net.bytebuddy.description.type.TypeDescription;
import net.bytebuddy.dynamic.ClassFileLocator;
import net.bytebuddy.dynamic.DynamicType;
import net.bytebuddy.matcher.ElementMatchers;
import net.bytebuddy.utility.JavaModule;

import java.io.File;
import java.lang.instrument.Instrumentation;

/**
 * Loaded AFTER KovaAgent appends kova-agent.jar to the bootstrap classloader search path,
 * ensuring RuntimeEngine, ContextHolder, and all Advice targets share a single bootstrap singleton
 * across JDK classes (ProcessBuilder, Files, MessageDigest) and framework classloaders (Spring Boot).
 */
public final class BootstrapInstaller {
    private static volatile ClassFileLocator adviceLocator = ClassFileLocator.ForClassLoader.ofSystemLoader();

    private BootstrapInstaller() {}

    public static void start(String agentArgs, Instrumentation inst, String agentJarPath) {
        try {
            adviceLocator = buildAdviceLocator(agentJarPath);
            Config cfg = Config.fromEnv(System.getenv(), agentArgs);
            if (!RuntimeEngine.install(cfg)) {
                return;
            }
            FrameworkTransformers.install(inst);
            SinkTransformers.install(inst);
            SnapStartSupport.install();
            if (!cfg.quiet) {
                Log.info("Kova Java agent v" + Identity.AGENT_VERSION
                        + " active (mode=" + cfg.mode + ", service=" + RuntimeEngine.serviceName() + ")");
            }
        } catch (Throwable err) {
            Log.debug("BootstrapInstaller failed during startup (failing open)", err);
        }
    }

    public static ClassFileLocator adviceLocator() {
        return adviceLocator;
    }

    private static ClassFileLocator buildAdviceLocator(String agentJarPath) {
        if (agentJarPath != null && !agentJarPath.isEmpty()) {
            try {
                File f = new File(agentJarPath);
                if (f.isFile()) {
                    return new ClassFileLocator.Compound(
                            ClassFileLocator.ForJarFile.of(f),
                            ClassFileLocator.ForClassLoader.ofSystemLoader()
                    );
                }
            } catch (Throwable err) {
                Log.debug("Failed to open agent JAR for ClassFileLocator: " + agentJarPath, err);
            }
        }
        return ClassFileLocator.ForClassLoader.ofSystemLoader();
    }

    public static AgentBuilder baseAgentBuilder() {
        return new AgentBuilder.Default()
                .disableClassFormatChanges()
                .with(AgentBuilder.RedefinitionStrategy.RETRANSFORMATION)
                .with(AgentBuilder.TypeStrategy.Default.DECORATE)
                .ignore(ElementMatchers.nameStartsWith("io.kova.agent.")
                        .or(ElementMatchers.nameStartsWith("io.kova.shaded."))
                        .or(ElementMatchers.nameStartsWith("net.bytebuddy."))
                        .or(ElementMatchers.nameStartsWith("sun.reflect."))
                        .or(ElementMatchers.nameStartsWith("jdk.internal.reflect.")))
                .with(new FailOpenListener());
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
