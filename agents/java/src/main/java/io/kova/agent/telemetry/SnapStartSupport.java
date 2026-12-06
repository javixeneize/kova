package io.kova.agent.telemetry;

import io.kova.agent.Config;
import io.kova.agent.Log;
import io.kova.agent.RuntimeEngine;

import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * AWS Lambda SnapStart / CRaC (Coordinated Restore at Checkpoint) lifecycle hooks.
 *
 * Uses reflection against {@code org.crac.Core} and {@code jdk.crac.Core} so kova-agent.jar
 * requires zero third-party CRaC dependencies. Before a Firecracker snapshot is taken, Kova flushes
 * pending telemetry and stops background executors cleanly; after snapshot restore, executors and
 * collector configuration are re-initialized with fresh sockets.
 */
public final class SnapStartSupport {
    private static final AtomicBoolean INSTALLED = new AtomicBoolean(false);
    private static volatile Object registeredResource = null;

    private SnapStartSupport() {}

    public static void install() {
        if (!INSTALLED.compareAndSet(false, true)) {
            return;
        }
        // Try AWS Lambda SnapStart's org.crac first, then OpenJDK's jdk.crac
        if (!tryRegister("org.crac.Core", "org.crac.Resource")) {
            tryRegister("jdk.crac.Core", "jdk.crac.Resource");
        }
    }

    private static boolean tryRegister(String coreClassName, String resourceClassName) {
        try {
            ClassLoader cl = Thread.currentThread().getContextClassLoader();
            Class<?> coreClass = loadClass(coreClassName, cl);
            Class<?> resourceIface = loadClass(resourceClassName, cl);
            if (coreClass == null || resourceIface == null) {
                return false;
            }
            Method getGlobalContext = coreClass.getMethod("getGlobalContext");
            Object globalCtx = getGlobalContext.invoke(null);
            if (globalCtx == null) {
                return false;
            }
            Object proxy = Proxy.newProxyInstance(
                    resourceIface.getClassLoader(),
                    new Class<?>[]{resourceIface},
                    (p, method, args) -> {
                        String name = method.getName();
                        if ("beforeCheckpoint".equals(name)) {
                            beforeCheckpoint();
                            return null;
                        }
                        if ("afterRestore".equals(name)) {
                            afterRestore();
                            return null;
                        }
                        if ("toString".equals(name)) {
                            return "KovaSnapStartResource";
                        }
                        if ("hashCode".equals(name)) {
                            return System.identityHashCode(p);
                        }
                        if ("equals".equals(name)) {
                            return p == (args != null && args.length > 0 ? args[0] : null);
                        }
                        return null;
                    });
            Method register = globalCtx.getClass().getMethod("register", resourceIface);
            register.invoke(globalCtx, proxy);
            registeredResource = proxy;
            Log.debug("Registered Kova CRaC/SnapStart hook via " + coreClassName, null);
            return true;
        } catch (Throwable err) {
            Log.debug("CRaC/SnapStart class " + coreClassName + " not available (failing open)", err);
            return false;
        }
    }

    private static Class<?> loadClass(String name, ClassLoader cl) {
        try {
            return Class.forName(name, false, cl != null ? cl : SnapStartSupport.class.getClassLoader());
        } catch (Throwable ignored) {
            try {
                return Class.forName(name, false, ClassLoader.getSystemClassLoader());
            } catch (Throwable ignored2) {
                return null;
            }
        }
    }

    /**
     * Flush pending telemetry and shut down agent background threads/executors prior to snapshot.
     */
    public static void beforeCheckpoint() {
        try {
            RuntimeEngine.flush(Config.DEFAULT_FLUSH_TIMEOUT_MS);
            PolicyPoller.prepareForCheckpoint();
            TelemetrySender.prepareForCheckpoint();
            RouteCoverage.prepareForCheckpoint();
            CbomRegistry.prepareForCheckpoint();
        } catch (Throwable err) {
            Log.debug("SnapStart beforeCheckpoint failed (failing open)", err);
        }
    }

    /**
     * Re-initialize agent configuration, executors, and worker threads after snapshot restore.
     */
    public static void afterRestore() {
        try {
            TelemetrySender.afterRestore();
            RouteCoverage.afterRestore();
            CbomRegistry.afterRestore();
            PolicyPoller.afterRestore();
            Config current = RuntimeEngine.config();
            if (current != null) {
                RuntimeEngine.setConfig(current);
            }
        } catch (Throwable err) {
            Log.debug("SnapStart afterRestore failed (failing open)", err);
        }
    }

    public static boolean isRegistered() {
        return registeredResource != null;
    }
}
