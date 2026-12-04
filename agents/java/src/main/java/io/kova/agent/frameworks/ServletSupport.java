package io.kova.agent.frameworks;

import io.kova.agent.KovaBlockedException;
import io.kova.agent.Log;
import io.kova.agent.RuntimeEngine;
import io.kova.agent.context.ContextHolder;
import io.kova.agent.context.RequestContext;
import io.kova.agent.context.Source;
import io.kova.agent.sinks.ResponseInspector;
import io.kova.agent.sources.SourceExtractor;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Reflective Jakarta Servlet (`jakarta.servlet`) & Javax Servlet (`javax.servlet`) bridge.
 * Avoids compile-time coupling to servlet APIs so kova-agent.jar works across Tomcat, Jetty,
 * Undertow, Spring Boot 2 (javax), and Spring Boot 3 (jakarta) identically.
 */
public final class ServletSupport {
    private static final String SPRING_PATTERN_ATTR =
            "org.springframework.web.servlet.HandlerMapping.bestMatchingPattern";
    private static final String SPRING_URI_VARS_ATTR =
            "org.springframework.web.servlet.HandlerMapping.uriTemplateVariables";

    private ServletSupport() {}

    public static boolean shouldInspectRequest(Object httpReq) {
        String uri = invokeString(httpReq, "getRequestURI", "/");
        return RuntimeEngine.config().shouldInspectPath(uri);
    }

    public static RequestContext buildContext(Object httpReq, String framework) {
        String method = invokeString(httpReq, "getMethod", "GET");
        String uri = invokeString(httpReq, "getRequestURI", "/");
        String fw = (framework == null || framework.isEmpty()) ? "servlet" : framework;

        return new RequestContext(
                fw,
                method,
                uri,
                () -> extractSources(httpReq),
                () -> resolveRoute(httpReq)
        );
    }

    public static void enrichFromSpringAttributes(RequestContext ctx, Object httpReq) {
        if (ctx == null || httpReq == null) return;
        String pattern = resolveRoute(httpReq);
        if (pattern != null && !pattern.isEmpty()) {
            ctx.setRouteResolver(() -> pattern);
        }
        Object uriVars = invoke(httpReq, "getAttribute", new Class<?>[]{String.class}, new Object[]{SPRING_URI_VARS_ATTR});
        if (uriVars instanceof Map<?, ?>) {
            Map<String, Object> strMap = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : ((Map<?, ?>) uriVars).entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    strMap.put(e.getKey().toString(), e.getValue().toString());
                }
            }
            ctx.addSources(SourceExtractor.fromParams(strMap));
        }
    }

    private static String resolveRoute(Object httpReq) {
        Object attr = invoke(httpReq, "getAttribute", new Class<?>[]{String.class}, new Object[]{SPRING_PATTERN_ATTR});
        if (attr instanceof String && !((String) attr).isEmpty()) {
            return (String) attr;
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    public static List<Source> extractSources(Object httpReq) {
        List<Source> out = new ArrayList<>();
        if (httpReq == null) return out;

        String qs = invokeString(httpReq, "getQueryString", null);
        if (qs != null && !qs.isEmpty()) {
            out.addAll(SourceExtractor.fromQuery(qs));
        }

        // Parameter map captures form-urlencoded + query params without breaking InputStream for JSON
        Object paramMap = invoke(httpReq, "getParameterMap", null, null);
        if (paramMap instanceof Map<?, ?>) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) paramMap).entrySet()) {
                if (e.getKey() == null || !(e.getValue() instanceof String[])) continue;
                String name = e.getKey().toString();
                for (String val : (String[]) e.getValue()) {
                    if (val != null && !val.isEmpty()) {
                        out.add(new Source("query", name, val));
                    }
                }
            }
        }

        // Ordered headers (first-wins) + cookies
        List<Map.Entry<String, String>> orderedHeaders = new ArrayList<>();
        Object headerNames = invoke(httpReq, "getHeaderNames", null, null);
        if (headerNames instanceof Enumeration<?>) {
            Enumeration<?> en = (Enumeration<?>) headerNames;
            while (en.hasMoreElements()) {
                Object nameObj = en.nextElement();
                if (nameObj == null) continue;
                String hName = nameObj.toString();
                Object vals = invoke(httpReq, "getHeaders", new Class<?>[]{String.class}, new Object[]{hName});
                if (vals instanceof Enumeration<?>) {
                    Enumeration<?> ven = (Enumeration<?>) vals;
                    while (ven.hasMoreElements()) {
                        Object v = ven.nextElement();
                        if (v != null) orderedHeaders.add(Map.entry(hName, v.toString()));
                    }
                } else {
                    String single = invokeString(httpReq, "getHeader", hName, null);
                    if (single != null) orderedHeaders.add(Map.entry(hName, single));
                }
            }
        }
        out.addAll(SourceExtractor.fromHeaders(orderedHeaders));

        // Spring URI template variables if already populated
        Object uriVars = invoke(httpReq, "getAttribute", new Class<?>[]{String.class}, new Object[]{SPRING_URI_VARS_ATTR});
        if (uriVars instanceof Map<?, ?>) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) uriVars).entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    out.add(new Source("path", e.getKey().toString(), e.getValue().toString()));
                }
            }
        }
        return out;
    }

    public static String getOwnHost(Object httpReq) {
        String forwarded = invokeString(httpReq, "getHeader", "X-Forwarded-Host", null);
        if (forwarded != null && !forwarded.isEmpty()) {
            return forwarded.split(",")[0].trim();
        }
        String host = invokeString(httpReq, "getHeader", "Host", null);
        if (host != null && !host.isEmpty()) {
            return host.trim();
        }
        return invokeString(httpReq, "getServerName", "");
    }

    public static boolean isSecure(Object httpReq) {
        Object sec = invoke(httpReq, "isSecure", null, null);
        if (Boolean.TRUE.equals(sec)) return true;
        String proto = invokeString(httpReq, "getHeader", "X-Forwarded-Proto", null);
        return proto != null && "https".equalsIgnoreCase(proto.split(",")[0].trim());
    }

    /**
     * Checks HttpServletResponse.sendRedirect(location). Throws KovaBlockedException if blocked.
     */
    public static void checkSendRedirect(Object httpRes, String location) {
        RequestContext ctx = ContextHolder.current();
        if (ctx == null || location == null || location.isEmpty()) return;
        String ownHost = String.valueOf(ctx.getNotes().getOrDefault("_ownHost", ""));
        RuntimeEngine.guarded(c -> ResponseInspector.analyzeRedirect(c, location, ownHost, null, true));
    }

    /**
     * Checks HttpServletResponse.addHeader/setHeader for Set-Cookie and Location headers.
     */
    public static void checkResponseHeader(String name, String value) {
        if (name == null || value == null) return;
        RequestContext ctx = ContextHolder.current();
        if (ctx == null) return;
        if ("set-cookie".equalsIgnoreCase(name)) {
            boolean secure = Boolean.TRUE.equals(ctx.getNotes().get("_secure"));
            List<ResponseInspector.CookieEntry> parsed = ResponseInspector.parseSetCookies(List.of(Map.entry(name, value)));
            for (ResponseInspector.CookieEntry ce : parsed) {
                RuntimeEngine.guarded(c -> ResponseInspector.analyzeCookie(c, ce.name, ce.attributes, secure, null));
            }
        } else if ("location".equalsIgnoreCase(name)) {
            String ownHost = String.valueOf(ctx.getNotes().getOrDefault("_ownHost", ""));
            RuntimeEngine.guarded(c -> ResponseInspector.analyzeRedirect(c, value, ownHost, null, true));
        }
    }

    /**
     * Checks HttpServletResponse.addCookie(jakarta/javax.servlet.http.Cookie).
     */
    public static void checkAddedCookie(Object cookieObj) {
        if (cookieObj == null) return;
        RequestContext ctx = ContextHolder.current();
        if (ctx == null) return;
        String name = invokeString(cookieObj, "getName", "");
        Map<String, Object> attrs = new LinkedHashMap<>();
        Object httpOnly = invoke(cookieObj, "isHttpOnly", null, null);
        if (Boolean.TRUE.equals(httpOnly)) attrs.put("httponly", Boolean.TRUE);
        Object secFlag = invoke(cookieObj, "getSecure", null, null);
        if (Boolean.TRUE.equals(secFlag)) attrs.put("secure", Boolean.TRUE);
        Object maxAge = invoke(cookieObj, "getMaxAge", null, null);
        if (maxAge instanceof Number && ((Number) maxAge).intValue() >= 0) {
            attrs.put("max-age", maxAge.toString());
        }
        Object sameSite = invoke(cookieObj, "getAttribute", new Class<?>[]{String.class}, new Object[]{"SameSite"});
        if (sameSite instanceof String && !((String) sameSite).isEmpty()) {
            attrs.put("samesite", sameSite);
        }
        boolean secure = Boolean.TRUE.equals(ctx.getNotes().get("_secure"));
        RuntimeEngine.guarded(c -> ResponseInspector.analyzeCookie(c, name, attrs, secure, null));
    }

    /**
     * Checks HTML body output written by a Servlet/Spring MVC controller for reflected XSS.
     */
    public static void checkResponseBody(Object httpRes, String body) {
        if (body == null || body.isEmpty()) return;
        RequestContext ctx = ContextHolder.current();
        if (ctx == null) return;
        String ct = invokeString(httpRes, "getContentType", "");
        boolean isHtml = ct.isEmpty() || ct.toLowerCase(Locale.ROOT).contains("text/html")
                || ct.toLowerCase(Locale.ROOT).contains("application/xhtml+xml");
        if (isHtml) {
            RuntimeEngine.guarded(c -> ResponseInspector.analyzeReflection(c, body, null, true));
        }
    }

    /**
     * Unwraps ServletException / InvocationTargetException chains looking for KovaBlockedException.
     */
    public static KovaBlockedException findBlockedException(Throwable t) {
        int depth = 0;
        Throwable cur = t;
        while (cur != null && depth++ < 16) {
            if (cur instanceof KovaBlockedException) return (KovaBlockedException) cur;
            cur = cur.getCause();
        }
        return null;
    }

    /**
     * Sends HTTP 403 Forbidden (empty body on HEAD) cleanly on a Jakarta or Javax HttpServletResponse.
     */
    public static void writeBlockedResponse(Object httpReq, Object httpRes) {
        if (httpRes == null) return;
        RequestContext ctx = ContextHolder.current();
        if (ctx != null && Boolean.TRUE.equals(ctx.getNotes().get("_blockedWritten"))) {
            return;
        }
        try {
            Object committed = invoke(httpRes, "isCommitted", null, null);
            if (!Boolean.TRUE.equals(committed)) {
                if (ctx != null) {
                    ctx.getNotes().put("_blockedWritten", Boolean.TRUE);
                }
                invoke(httpRes, "resetBuffer", null, null);
                invoke(httpRes, "setStatus", new Class<?>[]{int.class}, new Object[]{403});
                invoke(httpRes, "setContentType", new Class<?>[]{String.class}, new Object[]{"text/plain; charset=utf-8"});
                String method = invokeString(httpReq, "getMethod", "GET");
                if (!"HEAD".equalsIgnoreCase(method)) {
                    Object writer = invoke(httpRes, "getWriter", null, null);
                    if (writer != null) {
                        invoke(writer, "write", new Class<?>[]{String.class}, new Object[]{"Forbidden by Kova RASP\n"});
                        invoke(writer, "flush", null, null);
                    }
                }
            }
        } catch (Throwable err) {
            Log.debug("failed to write 403 servlet response", err);
        }
    }

    @SuppressWarnings("unchecked")
    public static List<Map.Entry<String, String>> collectResponseHeaders(Object httpRes) {
        List<Map.Entry<String, String>> out = new ArrayList<>();
        if (httpRes == null) return out;
        Object namesObj = invoke(httpRes, "getHeaderNames", null, null);
        if (namesObj instanceof Collection<?>) {
            for (Object n : (Collection<?>) namesObj) {
                if (n == null) continue;
                String name = n.toString();
                Object valsObj = invoke(httpRes, "getHeaders", new Class<?>[]{String.class}, new Object[]{name});
                if (valsObj instanceof Collection<?>) {
                    for (Object v : (Collection<?>) valsObj) {
                        if (v != null) out.add(Map.entry(name, v.toString()));
                    }
                }
            }
        }
        return out;
    }

    static Object invoke(Object target, String methodName, Class<?>[] paramTypes, Object[] args) {
        if (target == null) return null;
        try {
            Method m = target.getClass().getMethod(methodName, paramTypes == null ? new Class<?>[0] : paramTypes);
            m.setAccessible(true);
            return m.invoke(target, args == null ? new Object[0] : args);
        } catch (Throwable ignored) {
            return null;
        }
    }

    static String invokeString(Object target, String methodName, String fallback) {
        Object res = invoke(target, methodName, null, null);
        return res instanceof String ? (String) res : fallback;
    }

    static String invokeString(Object target, String methodName, String arg, String fallback) {
        Object res = invoke(target, methodName, new Class<?>[]{String.class}, new Object[]{arg});
        return res instanceof String ? (String) res : fallback;
    }
}
