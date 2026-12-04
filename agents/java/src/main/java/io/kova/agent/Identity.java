package io.kova.agent;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Agent identity metadata attached to findings and routes per docs/protocol.md.
 */
public final class Identity {
    public static final String LANGUAGE = "java";
    public static final String AGENT_VERSION = "0.3.0";

    private Identity() {}

    public static String runtime() {
        return runtime(System.getenv());
    }

    public static String runtime(Map<String, String> env) {
        String ver = System.getProperty("java.version", "unknown");
        String vm = System.getProperty("java.vm.name", "JVM");
        String plat = Config.detectServerlessPlatform(env);
        String full = plat.isEmpty()
                ? "Java " + ver + " (" + vm + ")"
                : "Java " + ver + " (" + plat + ")";
        return full.length() <= 80 ? full : full.substring(0, 80);
    }

    public static Map<String, Object> fields() {
        return fields(System.getenv());
    }

    public static Map<String, Object> fields(Map<String, String> env) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("language", LANGUAGE);
        out.put("agent_version", AGENT_VERSION);
        out.put("runtime", runtime(env));
        return out;
    }
}
