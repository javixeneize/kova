package io.kova.agent.sources;

import io.kova.agent.context.Source;
import io.kova.agent.json.Json;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Extracts request inputs (query, path params, first-wins headers, cookies, forms, multipart +
 * uploaded filenames, bounded BFS JSON, XML) without disturbing framework streams.
 */
public final class SourceExtractor {
    private static final Set<String> SKIP_HEADERS = Set.of(
            "host", "content-length", "content-type", "connection",
            "accept-encoding", "transfer-encoding", "cookie"
    );
    private static final int MAX_JSON_DEPTH = 16;
    private static final int MAX_JSON_NODES = 500;
    private static final int MAX_BODY_CHARS = 256 * 1024;

    private static final Pattern BOUNDARY_RE = Pattern.compile("boundary=(?:\"([^\"]+)\"|([^\\s;]+))", Pattern.CASE_INSENSITIVE);
    private static final Pattern FIELD_NAME_RE = Pattern.compile("name=\"([^\"]+)\"", Pattern.CASE_INSENSITIVE);
    private static final Pattern FILENAME_RE = Pattern.compile("filename=\"([^\"]*)\"", Pattern.CASE_INSENSITIVE);
    private static final Pattern XML_TEXT_RE = Pattern.compile(">([^<]+)<");

    private SourceExtractor() {}

    private static String safeDecode(String raw) {
        if (raw == null) return "";
        try {
            return URLDecoder.decode(raw, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ignored) {
            return raw;
        }
    }

    public static List<Source> fromQuery(String rawQueryOrUrl) {
        List<Source> out = new ArrayList<>();
        if (rawQueryOrUrl == null || rawQueryOrUrl.isEmpty()) return out;
        int q = rawQueryOrUrl.indexOf('?');
        String qs = q >= 0 ? rawQueryOrUrl.substring(q + 1) : rawQueryOrUrl;
        if (qs.isEmpty()) return out;
        for (String pair : qs.split("&")) {
            if (pair.isEmpty()) continue;
            int eq = pair.indexOf('=');
            String key = safeDecode(eq >= 0 ? pair.substring(0, eq) : pair);
            String val = safeDecode(eq >= 0 ? pair.substring(eq + 1) : "");
            if (!val.isEmpty()) {
                out.add(new Source("query", key, val));
            }
        }
        return out;
    }

    public static List<Source> fromParams(Map<String, ?> params) {
        List<Source> out = new ArrayList<>();
        if (params == null || params.isEmpty()) return out;
        for (Map.Entry<String, ?> e : params.entrySet()) {
            if (e.getKey() == null || e.getValue() == null) continue;
            String val = e.getValue().toString();
            if (!val.isEmpty()) {
                out.add(new Source("path", e.getKey(), val));
            }
        }
        return out;
    }

    /**
     * Extract headers using first-wins semantics (case-insensitive) plus cookies.
     */
    public static List<Source> fromHeaders(List<Map.Entry<String, String>> orderedHeaders) {
        List<Source> out = new ArrayList<>();
        if (orderedHeaders == null || orderedHeaders.isEmpty()) return out;
        Set<String> seen = new HashSet<>();
        for (Map.Entry<String, String> entry : orderedHeaders) {
            if (entry == null || entry.getKey() == null || entry.getValue() == null) continue;
            String name = entry.getKey().toLowerCase(Locale.ROOT).trim();
            String val = entry.getValue();
            if (name.isEmpty() || val.isEmpty()) continue;
            if ("cookie".equals(name)) {
                out.addAll(fromCookieHeader(val));
                continue;
            }
            if (SKIP_HEADERS.contains(name) || !seen.add(name)) continue;
            out.add(new Source("header", name, val));
        }
        return out;
    }

    public static List<Source> fromCookieHeader(String cookieHeader) {
        List<Source> out = new ArrayList<>();
        if (cookieHeader == null || cookieHeader.isEmpty()) return out;
        for (String part : cookieHeader.split(";")) {
            int eq = part.indexOf('=');
            if (eq <= 0) continue;
            String name = part.substring(0, eq).trim();
            String val = safeDecode(part.substring(eq + 1).trim());
            if (!name.isEmpty() && !val.isEmpty()) {
                out.add(new Source("cookie", name, val));
            }
        }
        return out;
    }

    public static List<Source> fromFormUrlEncoded(String raw) {
        List<Source> out = new ArrayList<>();
        if (raw == null || raw.isEmpty()) return out;
        for (String pair : raw.split("&")) {
            if (pair.isEmpty()) continue;
            int eq = pair.indexOf('=');
            String key = safeDecode(eq >= 0 ? pair.substring(0, eq) : pair);
            String val = safeDecode(eq >= 0 ? pair.substring(eq + 1) : "");
            if (!val.isEmpty()) {
                out.add(new Source("form", key, val));
            }
        }
        return out;
    }

    private static final class JsonNode {
        final Object value;
        final String path;
        final int depth;
        JsonNode(Object value, String path, int depth) {
            this.value = value;
            this.path = path;
            this.depth = depth;
        }
    }

    public static List<Source> fromJsonObject(Object root, String origin) {
        List<Source> out = new ArrayList<>();
        if (root == null) return out;
        String orig = (origin == null || origin.isEmpty()) ? "json" : origin;
        Set<Object> visited = Collections.newSetFromMap(new IdentityHashMap<>());
        Deque<JsonNode> queue = new ArrayDeque<>();
        queue.add(new JsonNode(root, "", 0));
        int nodes = 0;

        while (!queue.isEmpty() && nodes < MAX_JSON_NODES) {
            JsonNode cur = queue.poll();
            nodes++;
            Object v = cur.value;
            if (v == null) continue;
            if (v instanceof CharSequence) {
                String str = v.toString();
                if (!str.isEmpty()) {
                    out.add(new Source(orig, cur.path.isEmpty() ? "body" : cur.path, str));
                }
            } else if (v instanceof Number || v instanceof Boolean) {
                out.add(new Source(orig, cur.path.isEmpty() ? "body" : cur.path, v.toString()));
            } else if (cur.depth < MAX_JSON_DEPTH) {
                if (!visited.add(v)) continue;
                if (v instanceof Map<?, ?>) {
                    for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                        String k = e.getKey() == null ? "" : e.getKey().toString();
                        String next = cur.path.isEmpty() ? k : cur.path + "." + k;
                        if (k.startsWith("$")) {
                            out.add(new Source(orig, next, k));
                        }
                        queue.add(new JsonNode(e.getValue(), next, cur.depth + 1));
                    }
                } else if (v instanceof List<?>) {
                    List<?> list = (List<?>) v;
                    for (int i = 0; i < list.size() && nodes + queue.size() < MAX_JSON_NODES * 2; i++) {
                        String next = cur.path.isEmpty() ? "[" + i + "]" : cur.path + "[" + i + "]";
                        queue.add(new JsonNode(list.get(i), next, cur.depth + 1));
                    }
                }
            }
        }
        return out;
    }

    public static List<Source> fromMultipart(String raw, String contentType) {
        List<Source> out = new ArrayList<>();
        if (raw == null || raw.isEmpty() || contentType == null) return out;
        Matcher bm = BOUNDARY_RE.matcher(contentType);
        if (!bm.find()) return out;
        String boundary = bm.group(1) != null ? bm.group(1) : bm.group(2);
        if (boundary == null || boundary.isEmpty()) return out;

        String[] parts = raw.split(Pattern.quote("--" + boundary));
        for (int i = 1; i < parts.length; i++) {
            String part = parts[i];
            if (part.isEmpty() || part.startsWith("--")) continue;
            int sep = part.indexOf("\r\n\r\n");
            int sepLen = 4;
            if (sep < 0) {
                sep = part.indexOf("\n\n");
                sepLen = 2;
            }
            if (sep < 0) continue;
            String headerBlock = part.substring(0, sep);
            String bodyRaw = part.substring(sep + sepLen).replaceAll("\\r?\\n$", "");

            Matcher nm = FIELD_NAME_RE.matcher(headerBlock);
            String fieldName = nm.find() ? nm.group(1) : ("part" + i);
            Matcher fm = FILENAME_RE.matcher(headerBlock);
            if (fm.find() && !fm.group(1).isEmpty()) {
                out.add(new Source("filename", fieldName, fm.group(1)));
            } else if (!bodyRaw.isEmpty()) {
                out.add(new Source("form", fieldName, bodyRaw));
            }
        }
        return out;
    }

    public static List<Source> fromXml(String raw) {
        List<Source> out = new ArrayList<>();
        if (raw == null || raw.isEmpty()) return out;
        out.add(new Source("xml", "body", raw));
        Matcher m = XML_TEXT_RE.matcher(raw);
        int idx = 0;
        while (m.find() && idx < 200) {
            String txt = m.group(1).trim();
            if (!txt.isEmpty()) {
                out.add(new Source("xml", "text[" + idx + "]", txt));
                idx++;
            }
        }
        return out;
    }

    public static List<Source> fromBody(String body, String contentType) {
        if (body == null || body.isEmpty()) return Collections.emptyList();
        String clipped = body.length() > MAX_BODY_CHARS ? body.substring(0, MAX_BODY_CHARS) : body;
        String ct = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);

        if (ct.contains("application/json") || ct.contains("+json")) {
            try {
                Object parsed = Json.parse(clipped);
                List<Source> list = fromJsonObject(parsed, "json");
                list.add(new Source("body", "raw", clipped));
                return list;
            } catch (Exception ignored) {
                return List.of(new Source("body", "raw", clipped));
            }
        }
        if (ct.contains("application/x-www-form-urlencoded")) {
            return fromFormUrlEncoded(clipped);
        }
        if (ct.contains("multipart/form-data")) {
            return fromMultipart(clipped, contentType);
        }
        if (ct.contains("xml")) {
            return fromXml(clipped);
        }
        return List.of(new Source("body", "raw", clipped));
    }
}
