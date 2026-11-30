package io.kova.agent.frames;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Classifies JVM stack frames into agent, JDK, library, or application code.
 */
public final class FrameAttribution {
    public static final String AGENT = "agent";
    public static final String STDLIB = "stdlib";
    public static final String LIBRARY = "library";
    public static final String APP = "app";

    private static final String[] STDLIB_PREFIXES = {
            "java.", "javax.", "jdk.", "sun.", "com.sun.", "org.xml.", "org.w3c.", "org.ietf."
    };

    private static final String[] LIBRARY_PREFIXES = {
            "org.springframework.", "jakarta.", "org.apache.", "io.netty.", "reactor.",
            "com.fasterxml.", "org.hibernate.", "org.eclipse.jetty.", "io.undertow.",
            "org.glassfish.", "io.micronaut.", "io.quarkus.", "org.jboss.",
            "com.zaxxer.", "org.postgresql.", "com.mysql.", "org.mariadb.", "org.sqlite.", "org.h2.",
            "com.mongodb.", "okhttp3.", "org.yaml.", "freemarker.", "org.thymeleaf.",
            "net.bytebuddy.", "org.junit.", "org.opentest4j.", "org.gradle.", "org.codehaus."
    };

    private FrameAttribution() {}

    public static String classifyClass(String className, Set<String> appPackages) {
        if (className == null || className.isEmpty()) return STDLIB;
        if (className.startsWith("io.kova.agent.") || className.startsWith("io.kova.shaded.")) {
            return AGENT;
        }
        if (appPackages != null && !appPackages.isEmpty()) {
            for (String pkg : appPackages) {
                if (!pkg.isEmpty() && (className.equals(pkg) || className.startsWith(pkg + "."))) {
                    return APP;
                }
            }
        }
        for (String prefix : STDLIB_PREFIXES) {
            if (className.startsWith(prefix)) return STDLIB;
        }
        for (String prefix : LIBRARY_PREFIXES) {
            if (className.startsWith(prefix)) return LIBRARY;
        }
        return APP;
    }

    public static String sourcePath(StackTraceElement el) {
        String className = el.getClassName();
        String file = el.getFileName();
        int lastDot = className.lastIndexOf('.');
        String pkgPath = lastDot > 0 ? className.substring(0, lastDot).replace('.', '/') : "";
        if (file == null || file.isEmpty()) {
            return className.replace('.', '/') + ".java";
        }
        return pkgPath.isEmpty() ? file : pkgPath + "/" + file;
    }

    public static boolean callerIsApp(Set<String> appPackages) {
        StackTraceElement[] trace = Thread.currentThread().getStackTrace();
        for (int i = 2; i < trace.length; i++) {
            String kind = classifyClass(trace[i].getClassName(), appPackages);
            if (AGENT.equals(kind) || STDLIB.equals(kind)) continue;
            return APP.equals(kind);
        }
        return false;
    }

    public static LocationInfo appLocation(Set<String> appPackages, int limit) {
        StackTraceElement[] trace = Thread.currentThread().getStackTrace();
        List<StackTraceElement> appFrames = new ArrayList<>();
        List<StackTraceElement> outsideAgent = new ArrayList<>();

        for (int i = 2; i < trace.length; i++) {
            StackTraceElement el = trace[i];
            String kind = classifyClass(el.getClassName(), appPackages);
            if (!AGENT.equals(kind)) {
                outsideAgent.add(el);
                if (APP.equals(kind)) {
                    appFrames.add(el);
                }
            }
        }

        List<StackTraceElement> chosenList = !appFrames.isEmpty() ? appFrames : outsideAgent;
        StackTraceElement top = !chosenList.isEmpty()
                ? chosenList.get(0)
                : (trace.length > 0 ? trace[trace.length - 1] : null);

        Map<String, Object> loc = new LinkedHashMap<>();
        if (top != null) {
            String rel = sourcePath(top);
            loc.put("file", rel);
            loc.put("relative", rel);
            loc.put("line", Math.max(0, top.getLineNumber()));
            loc.put("function", top.getClassName() + "." + top.getMethodName());
        } else {
            loc.put("file", "?");
            loc.put("relative", "?");
            loc.put("line", 0);
            loc.put("function", "?");
        }

        List<String> stack = new ArrayList<>();
        int max = Math.min(limit, chosenList.size());
        for (int i = 0; i < max; i++) {
            StackTraceElement el = chosenList.get(i);
            stack.add(sourcePath(el) + ":" + Math.max(0, el.getLineNumber())
                    + " in " + el.getClassName() + "." + el.getMethodName());
        }
        return new LocationInfo(loc, stack);
    }

    public static final class LocationInfo {
        public final Map<String, Object> location;
        public final List<String> stack;

        public LocationInfo(Map<String, Object> location, List<String> stack) {
            this.location = location;
            this.stack = stack;
        }
    }
}
