package io.kova.agent.detection;

import io.kova.agent.json.Json;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * MongoDB filter/update/pipeline inspection matching iast_agent/detection/nosql.py.
 */
public final class NoSqlDetector {
    private static final int MAX_NODES = 2000;

    private NoSqlDetector() {}

    public static String canonical(Object value) {
        return canonical(value, Collections.newSetFromMap(new IdentityHashMap<>()));
    }

    private static String canonical(Object value, Set<Object> seen) {
        if (value == null) return "null";
        if (value instanceof Boolean || value instanceof Number || value instanceof CharSequence) {
            return Json.stringify(value);
        }
        if (!seen.add(value)) return "\"[Circular]\"";
        if (value instanceof Map<?, ?>) {
            TreeMap<String, Object> sorted = new TreeMap<>();
            for (Map.Entry<?, ?> e : ((Map<?, ?>) value).entrySet()) {
                sorted.put(e.getKey() == null ? "null" : e.getKey().toString(), e.getValue());
            }
            StringBuilder sb = new StringBuilder("{");
            boolean first = true;
            for (Map.Entry<String, Object> e : sorted.entrySet()) {
                if (!first) sb.append(',');
                first = false;
                Json.writeString(e.getKey(), sb);
                sb.append(':').append(canonical(e.getValue(), seen));
            }
            return sb.append('}').toString();
        }
        if (value instanceof List<?>) {
            StringBuilder sb = new StringBuilder("[");
            List<?> list = (List<?>) value;
            for (int i = 0; i < list.size(); i++) {
                if (i > 0) sb.append(',');
                sb.append(canonical(list.get(i), seen));
            }
            return sb.append(']').toString();
        }
        return Json.stringify(value.toString());
    }

    public static List<Object> nodes(Object value) {
        List<Object> out = new ArrayList<>();
        if (value == null) return out;
        Deque<Object> stack = new ArrayDeque<>();
        Set<Object> visited = Collections.newSetFromMap(new IdentityHashMap<>());
        stack.push(value);
        int count = 0;
        while (!stack.isEmpty() && count < MAX_NODES) {
            Object node = stack.pop();
            if (node == null || !visited.add(node)) continue;
            if (node instanceof Map<?, ?>) {
                count++;
                out.add(node);
                for (Object v : ((Map<?, ?>) node).values()) {
                    if (v != null) stack.push(v);
                }
            } else if (node instanceof List<?>) {
                count++;
                out.add(node);
                for (Object v : (List<?>) node) {
                    if (v != null) stack.push(v);
                }
            }
        }
        return out;
    }

    public static List<String> operatorKeys(Object value) {
        List<String> keys = new ArrayList<>();
        for (Object node : nodes(value)) {
            if (node instanceof Map<?, ?>) {
                for (Object k : ((Map<?, ?>) node).keySet()) {
                    if (k instanceof String && ((String) k).startsWith("$")) {
                        keys.add((String) k);
                    }
                }
            }
        }
        return keys;
    }

    public static boolean hasOperator(Object value) {
        return !operatorKeys(value).isEmpty();
    }

    public static List<String> javascript(Object value) {
        List<String> out = new ArrayList<>();
        for (Object node : nodes(value)) {
            if (node instanceof Map<?, ?>) {
                Map<?, ?> m = (Map<?, ?>) node;
                Object where = m.get("$where");
                if (where instanceof String) out.add((String) where);
                Object fn = m.get("$function");
                if (fn instanceof Map<?, ?>) {
                    Object body = ((Map<?, ?>) fn).get("body");
                    if (body instanceof String) out.add((String) body);
                }
            }
        }
        return out;
    }

    public static Object parseOperators(String text) {
        if (text == null) return null;
        String stripped = text.trim();
        if ((!stripped.startsWith("{") && !stripped.startsWith("[")) || !stripped.contains("$")) {
            return null;
        }
        try {
            Object doc = Json.parse(stripped);
            return hasOperator(doc) ? doc : null;
        } catch (Exception ignored) {
            return null;
        }
    }
}
