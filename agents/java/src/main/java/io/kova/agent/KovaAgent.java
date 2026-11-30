package io.kova.agent;

import java.io.File;
import java.lang.instrument.Instrumentation;
import java.net.URI;
import java.security.CodeSource;
import java.util.jar.JarFile;

/**
 * JVM -javaagent entrypoint (`Premain-Class` & `Agent-Class`).
 * Appends the agent JAR to the bootstrap classloader search path FIRST before loading any
 * runtime/context classes, so JDK sinks and application frameworks share one ContextHolder singleton.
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
            String jarPath = exposeAgentToBootstrap(inst);
            // Resolve BootstrapInstaller parent-first from bootstrap classloader
            Class<?> installer = Class.forName("io.kova.agent.BootstrapInstaller", true, null);
            installer.getMethod("start", String.class, Instrumentation.class, String.class)
                    .invoke(null, agentArgs, inst, jarPath);
        } catch (Throwable ignored) {
            try {
                // Fallback when running from exploded classes directory (e.g. unit tests)
                BootstrapInstaller.start(agentArgs, inst, null);
            } catch (Throwable err) {
                Log.debug("KovaAgent failed during startup (failing open)", err);
            }
        }
    }

    private static String exposeAgentToBootstrap(Instrumentation inst) {
        if (inst == null) return null;
        try {
            CodeSource cs = KovaAgent.class.getProtectionDomain().getCodeSource();
            if (cs == null || cs.getLocation() == null) return null;
            URI uri = cs.getLocation().toURI();
            File f = new File(uri);
            if (f.isFile() && f.getName().endsWith(".jar")) {
                inst.appendToBootstrapClassLoaderSearch(new JarFile(f));
                return f.getAbsolutePath();
            }
        } catch (Throwable ignored) {
            // Fail open
        }
        return null;
    }
}
