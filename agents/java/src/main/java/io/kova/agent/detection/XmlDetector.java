package io.kova.agent.detection;

import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

/**
 * XML external entity (XXE) & external DTD detector matching iast_agent/detection/xmldoc.py.
 */
public final class XmlDetector {
    private static final Pattern EXTERNAL_RE = Pattern.compile(
            "<!ENTITY\\s+(?:%\\s*)?[^\\s>]+\\s+(?:SYSTEM|PUBLIC)\\b"
                    + "|<!DOCTYPE\\s+[^\\s>\\[]+\\s+(?:SYSTEM|PUBLIC)\\b",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern DECL_RE = Pattern.compile("^\\s*<\\?xml\\b[^?]*\\?>\\s*", Pattern.CASE_INSENSITIVE);

    private XmlDetector() {}

    public static boolean externalEntities(String text) {
        return text != null && EXTERNAL_RE.matcher(text).find();
    }

    public static String stripProlog(String text) {
        if (text == null) return "";
        int i = 0;
        while (i < text.length()) {
            char c = text.charAt(i);
            if (c == '\ufeff' || c == ' ' || c == '\t' || c == '\r' || c == '\n') i++;
            else break;
        }
        String stripped = DECL_RE.matcher(text.substring(i)).replaceFirst("");
        return stripped.stripLeading();
    }

    public static String decodeBytes(byte[] raw) {
        if (raw == null || raw.length == 0) return "";
        if (raw.length >= 3 && (raw[0] & 0xff) == 0xef && (raw[1] & 0xff) == 0xbb && (raw[2] & 0xff) == 0xbf) {
            return new String(raw, 3, raw.length - 3, StandardCharsets.UTF_8);
        }
        if (raw.length >= 2 && (raw[0] & 0xff) == 0xff && (raw[1] & 0xff) == 0xfe) {
            return new String(raw, 2, raw.length - 2, StandardCharsets.UTF_16LE);
        }
        if (raw.length >= 2 && (raw[0] & 0xff) == 0xfe && (raw[1] & 0xff) == 0xff) {
            return new String(raw, 2, raw.length - 2, StandardCharsets.UTF_16BE);
        }
        return new String(raw, StandardCharsets.UTF_8);
    }
}
