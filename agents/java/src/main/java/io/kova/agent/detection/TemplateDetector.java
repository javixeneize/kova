package io.kova.agent.detection;

import java.util.Map;
import java.util.regex.Pattern;

/**
 * Template & Expression Language injection classifier covering Jinja/Twig ({{ }}, {% %}),
 * FreeMarker (${...}, <#...>), Thymeleaf / SpEL (#{...}, T(...)), OGNL, and Velocity.
 */
public final class TemplateDetector {
    public static final String SYNTAX = "syntax";
    public static final String TEXT = "text";

    private static final Map<String, Integer> RANK = Map.of(
            TEXT, 1,
            SYNTAX, 2
    );

    private static final Pattern SYNTAX_RE = Pattern.compile(
            "\\{\\{[-+]?\\s*[^\\s{}]+"
                    + "|\\{%[-+]?\\s*[A-Za-z_]"
                    + "|(?:\\{\\{|\\{%|\\{#).{1,256}?(?:\\}\\}|%\\}|#\\})"
                    + "|[$#*]\\{[^}]{1,256}\\}"
                    + "|<#[a-zA-Z]+\\b[^>]*>"
                    + "|\\bT\\([A-Za-z0-9_.$]+\\)",
            Pattern.DOTALL
    );

    private static final Pattern SPEL_EXEC_RE = Pattern.compile(
            "\\bT\\([A-Za-z0-9_.$]+\\)|\\bnew\\s+[A-Za-z0-9_.$]+\\(|\\.getRuntime\\(|\\.getClass\\(|#\\{[^{}]+\\}|\\$\\{[^{}]+\\}"
    );

    private TemplateDetector() {}

    public static int rank(String verdict) {
        return verdict == null ? 0 : RANK.getOrDefault(verdict, 0);
    }

    public static boolean hasMeta(String value) {
        return value != null && SYNTAX_RE.matcher(value).find();
    }

    public static boolean hasSpelSyntax(String value) {
        return value != null && (SPEL_EXEC_RE.matcher(value).find() || hasMeta(value));
    }

    private static boolean hasAlnum(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (Character.isLetterOrDigit(s.charAt(i))) return true;
        }
        return false;
    }

    public static String classify(String source, String value) {
        if (value == null || value.isEmpty() || source == null || !source.contains(value)) return null;
        if (hasMeta(value)) return SYNTAX;
        if (!hasAlnum(value)) return null;
        int start = source.indexOf(value);
        while (start != -1) {
            int end = start + value.length();
            boolean beforeAlnum = start > 0 && Character.isLetterOrDigit(source.charAt(start - 1));
            boolean afterAlnum = end < source.length() && Character.isLetterOrDigit(source.charAt(end));
            if (!beforeAlnum && !afterAlnum) return TEXT;
            start = source.indexOf(value, start + 1);
        }
        return null;
    }

    public static String classifySpel(String expression, String value) {
        if (value == null || value.isEmpty() || expression == null || !expression.contains(value)) return null;
        if (hasSpelSyntax(value)) return SYNTAX;
        if (!hasAlnum(value)) return null;
        return TEXT;
    }
}
