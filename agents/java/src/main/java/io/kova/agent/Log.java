package io.kova.agent;

/**
 * Fail-open stderr logging for the Kova Java agent.
 */
public final class Log {
    private static volatile boolean debugEnabled = "1".equals(System.getenv("IAST_DEBUG"))
            || "true".equalsIgnoreCase(System.getenv("IAST_DEBUG"));

    private Log() {}

    public static void setDebug(boolean enabled) {
        debugEnabled = enabled;
    }

    public static void info(String message) {
        try {
            System.err.println("[kova] " + message);
        } catch (Throwable ignored) {
            // Fail open
        }
    }

    public static void debug(String message, Throwable err) {
        if (!debugEnabled) return;
        try {
            System.err.println("[kova:debug] " + message + (err != null ? ": " + err : ""));
            if (err != null) {
                err.printStackTrace(System.err);
            }
        } catch (Throwable ignored) {
            // Fail open
        }
    }
}
