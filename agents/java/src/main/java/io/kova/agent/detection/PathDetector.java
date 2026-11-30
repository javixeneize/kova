package io.kova.agent.detection;

import java.util.Map;
import java.util.regex.Pattern;

/**
 * File path traversal classifier matching iast_agent/detection/path.py plus normalized Path.resolve support.
 */
public final class PathDetector {
    public static final String TRAVERSAL = "traversal";
    public static final String ABSOLUTE = "absolute";
    public static final String COMPONENT = "component";

    private static final Map<String, Integer> RANK = Map.of(
            COMPONENT, 1,
            ABSOLUTE, 2,
            TRAVERSAL, 3
    );

    private static final Pattern DOTDOT_RE = Pattern.compile("(?:^|[\\\\/])\\.\\.(?:[\\\\/]|$)");
    private static final Pattern DRIVE_RE = Pattern.compile("^[A-Za-z]:[\\\\/]");
    private static final Pattern SENSITIVE_RE = Pattern.compile(
            "^(?:/(?:private/)?(?:etc|proc|sys|dev|root|boot)(?:/|$)|/var/(?:log|run)(?:/|$)"
                    + "|[A-Za-z]:[\\\\/](?:windows|winnt|inetpub|boot\\.ini)(?:[\\\\/]|$)|[\\\\/]{2})"
                    + "|[\\\\/]\\.(?:ssh|aws|gnupg|git|kube|docker)(?:[\\\\/]|$)"
                    + "|[\\\\/](?:\\.env|\\.htpasswd|\\.netrc|\\.pgpass|\\.bash_history|id_rsa|id_ed25519|shadow|passwd)$",
            Pattern.CASE_INSENSITIVE
    );

    private PathDetector() {}

    public static int rank(String verdict) {
        return verdict == null ? 0 : RANK.getOrDefault(verdict, 0);
    }

    private static boolean isSep(char c) {
        return c == '/' || c == '\\';
    }

    public static boolean hasMeta(String value) {
        if (value == null || value.isEmpty()) return false;
        return value.contains("..") || value.indexOf('\0') >= 0 || (value.length() > 1 && isSep(value.charAt(0)));
    }

    public static boolean hasDotdot(String value) {
        return value != null && DOTDOT_RE.matcher(value).find();
    }

    private static boolean hasDotdotSegment(String filePath, String value) {
        int start = filePath.indexOf(value);
        while (start != -1) {
            int end = start + value.length();
            int idx = filePath.indexOf("..", start);
            while (idx != -1 && idx + 2 <= end) {
                char before = idx > 0 ? filePath.charAt(idx - 1) : '/';
                char after = idx + 2 < filePath.length() ? filePath.charAt(idx + 2) : '/';
                if (isSep(before) && isSep(after)) return true;
                idx = filePath.indexOf("..", idx + 1);
            }
            start = filePath.indexOf(value, start + 1);
        }
        return false;
    }

    private static boolean normalizedTraversalMatches(String filePath, String value) {
        if (!DOTDOT_RE.matcher(value).find()) return false;
        String normVal = value.replace('\\', '/');
        String normPath = filePath.replace('\\', '/');
        String[] parts = normVal.split("/");
        int lastDotDot = -1;
        for (int i = 0; i < parts.length; i++) {
            if ("..".equals(parts[i])) lastDotDot = i;
        }
        if (lastDotDot == -1) return false;
        StringBuilder tail = new StringBuilder();
        for (int i = lastDotDot + 1; i < parts.length; i++) {
            if (parts[i].isEmpty()) continue;
            if (tail.length() > 0) tail.append('/');
            tail.append(parts[i]);
        }
        if (tail.length() < 3) return false;
        String t = tail.toString();
        return normPath.equals(t) || normPath.equals("/" + t) || normPath.endsWith("/" + t);
    }

    public static String classify(String filePath, String value) {
        if (value == null || value.isEmpty() || filePath == null || filePath.isEmpty()) return null;
        if (!filePath.contains(value)) {
            return normalizedTraversalMatches(filePath, value) ? TRAVERSAL : null;
        }
        if (value.indexOf('\0') >= 0 || (DOTDOT_RE.matcher(value).find() && hasDotdotSegment(filePath, value))) {
            return TRAVERSAL;
        }
        if (value.length() > 1 && (isSep(value.charAt(0)) || DRIVE_RE.matcher(value).find()) && filePath.startsWith(value)) {
            return SENSITIVE_RE.matcher(value).find() ? TRAVERSAL : ABSOLUTE;
        }
        int start = filePath.indexOf(value);
        while (start != -1) {
            int end = start + value.length();
            char before = start > 0 ? filePath.charAt(start - 1) : '/';
            char after = end < filePath.length() ? filePath.charAt(end) : '/';
            if (isSep(before) && (isSep(after) || after == '.')) {
                return COMPONENT;
            }
            start = filePath.indexOf(value, start + 1);
        }
        return null;
    }
}
