package io.kova.agent.frameworks;

import io.kova.agent.Log;
import io.kova.agent.RuntimeEngine;
import io.kova.agent.telemetry.TelemetrySender;

import java.lang.annotation.Annotation;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Discovers HTTP routes for Spring MVC/Boot (RequestMappingHandlerMapping), JAX-RS (@Path),
 * and Micronaut (@Controller) via reflection and reports them to POST /api/routes.
 */
public final class RouteDiscoverer {
    private static final Set<String> JAXRS_METHOD_ANNOTATIONS = Set.of(
            "jakarta.ws.rs.GET", "jakarta.ws.rs.POST", "jakarta.ws.rs.PUT",
            "jakarta.ws.rs.DELETE", "jakarta.ws.rs.PATCH", "jakarta.ws.rs.HEAD",
            "javax.ws.rs.GET", "javax.ws.rs.POST", "javax.ws.rs.PUT",
            "javax.ws.rs.DELETE", "javax.ws.rs.PATCH", "javax.ws.rs.HEAD"
    );

    private static final Map<String, String> MICRONAUT_METHOD_ANNOTATIONS = Map.of(
            "io.micronaut.http.annotation.Get", "GET",
            "io.micronaut.http.annotation.Post", "POST",
            "io.micronaut.http.annotation.Put", "PUT",
            "io.micronaut.http.annotation.Delete", "DELETE",
            "io.micronaut.http.annotation.Patch", "PATCH",
            "io.micronaut.http.annotation.Head", "HEAD"
    );

    private RouteDiscoverer() {}

    /**
     * Extracts routes from a Spring MVC RequestMappingHandlerMapping instance (Spring Boot 2 & 3).
     */
    @SuppressWarnings("unchecked")
    public static List<Map<String, Object>> discoverFromSpringHandlerMapping(Object mapping) {
        List<Map<String, Object>> routes = new ArrayList<>();
        if (mapping == null) return routes;
        try {
            Method getHandlerMethods = mapping.getClass().getMethod("getHandlerMethods");
            Object mapObj = getHandlerMethods.invoke(mapping);
            if (!(mapObj instanceof Map<?, ?>)) return routes;

            Map<String, Map<String, Object>> dedup = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : ((Map<?, ?>) mapObj).entrySet()) {
                Object info = entry.getKey();
                Object handlerMethod = entry.getValue();
                if (info == null) continue;

                List<String> patterns = extractSpringPatterns(info);
                List<String> methods = extractSpringMethods(info);
                String handlerName = extractSpringHandlerName(handlerMethod);

                for (String p : patterns) {
                    if (p == null || p.isEmpty()) continue;
                    for (String m : methods) {
                        Map<String, Object> r = new LinkedHashMap<>();
                        r.put("method", m);
                        r.put("path", p.startsWith("/") ? p : "/" + p);
                        if (!handlerName.isEmpty()) r.put("handler", handlerName);
                        dedup.put(m + "\0" + r.get("path"), r);
                    }
                }
            }
            routes.addAll(dedup.values());
        } catch (Throwable err) {
            Log.debug("Spring MVC route discovery failed", err);
        }
        return routes;
    }

    public static void reportSpringHandlerMapping(Object mapping) {
        List<Map<String, Object>> routes = discoverFromSpringHandlerMapping(mapping);
        if (!routes.isEmpty()) {
            TelemetrySender.sendRoutes(RuntimeEngine.serviceName(), "spring-boot", routes);
        }
    }

    private static List<String> extractSpringPatterns(Object info) {
        List<String> out = new ArrayList<>();
        // Spring 6 / Boot 3: getPathPatternsCondition().getPatternValues()
        try {
            Object ppc = info.getClass().getMethod("getPathPatternsCondition").invoke(info);
            if (ppc != null) {
                Object vals = ppc.getClass().getMethod("getPatternValues").invoke(ppc);
                if (vals instanceof Collection<?>) {
                    for (Object v : (Collection<?>) vals) if (v != null) out.add(v.toString());
                }
            }
        } catch (Throwable ignored) {}
        // Spring 5 / Boot 2 or fallback: getPatternsCondition().getPatterns()
        if (out.isEmpty()) {
            try {
                Object pc = info.getClass().getMethod("getPatternsCondition").invoke(info);
                if (pc != null) {
                    Object vals = pc.getClass().getMethod("getPatterns").invoke(pc);
                    if (vals instanceof Collection<?>) {
                        for (Object v : (Collection<?>) vals) if (v != null) out.add(v.toString());
                    }
                }
            } catch (Throwable ignored) {}
        }
        // Spring 5.3+ convenience method: getPatternValues()
        if (out.isEmpty()) {
            try {
                Object vals = info.getClass().getMethod("getPatternValues").invoke(info);
                if (vals instanceof Collection<?>) {
                    for (Object v : (Collection<?>) vals) if (v != null) out.add(v.toString());
                }
            } catch (Throwable ignored) {}
        }
        return out;
    }

    private static List<String> extractSpringMethods(Object info) {
        List<String> out = new ArrayList<>();
        try {
            Object mc = info.getClass().getMethod("getMethodsCondition").invoke(info);
            if (mc != null) {
                Object methods = mc.getClass().getMethod("getMethods").invoke(mc);
                if (methods instanceof Collection<?>) {
                    for (Object m : (Collection<?>) methods) {
                        if (m != null) out.add(m.toString().toUpperCase(Locale.ROOT));
                    }
                }
            }
        } catch (Throwable ignored) {}
        if (out.isEmpty()) out.add("ANY");
        return out;
    }

    private static String extractSpringHandlerName(Object handlerMethod) {
        if (handlerMethod == null) return "";
        try {
            Object beanType = handlerMethod.getClass().getMethod("getBeanType").invoke(handlerMethod);
            Object method = handlerMethod.getClass().getMethod("getMethod").invoke(handlerMethod);
            if (beanType instanceof Class<?> && method instanceof Method) {
                return ((Class<?>) beanType).getSimpleName() + "." + ((Method) method).getName();
            }
        } catch (Throwable ignored) {}
        return "";
    }

    /**
     * Extracts routes from JAX-RS (@Path + @GET/@POST/...) or Micronaut (@Controller + @Get/@Post/...) classes.
     */
    public static List<Map<String, Object>> discoverFromAnnotatedClass(Class<?> resourceClass) {
        List<Map<String, Object>> routes = new ArrayList<>();
        if (resourceClass == null) return routes;

        String classPrefix = "";
        for (Annotation ann : resourceClass.getAnnotations()) {
            String annName = ann.annotationType().getName();
            if ("jakarta.ws.rs.Path".equals(annName) || "javax.ws.rs.Path".equals(annName)
                    || "io.micronaut.http.annotation.Controller".equals(annName)) {
                String val = readAnnotationValue(ann);
                if (val != null) classPrefix = val;
            }
        }

        for (Method m : resourceClass.getDeclaredMethods()) {
            String methodPath = null;
            List<String> httpMethods = new ArrayList<>();
            for (Annotation ann : m.getAnnotations()) {
                String annName = ann.annotationType().getName();
                if ("jakarta.ws.rs.Path".equals(annName) || "javax.ws.rs.Path".equals(annName)) {
                    methodPath = readAnnotationValue(ann);
                } else if (JAXRS_METHOD_ANNOTATIONS.contains(annName)) {
                    httpMethods.add(annName.substring(annName.lastIndexOf('.') + 1));
                } else if (MICRONAUT_METHOD_ANNOTATIONS.containsKey(annName)) {
                    httpMethods.add(MICRONAUT_METHOD_ANNOTATIONS.get(annName));
                    String val = readAnnotationValue(ann);
                    if (val != null && !val.isEmpty()) methodPath = val;
                }
            }
            if (httpMethods.isEmpty()) continue;
            String fullPath = joinPaths(classPrefix, methodPath == null ? "" : methodPath);
            String handler = resourceClass.getSimpleName() + "." + m.getName();
            for (String httpMethod : httpMethods) {
                Map<String, Object> r = new LinkedHashMap<>();
                r.put("method", httpMethod);
                r.put("path", fullPath);
                r.put("handler", handler);
                routes.add(r);
            }
        }
        return routes;
    }

    private static String readAnnotationValue(Annotation ann) {
        try {
            Method valMethod = ann.annotationType().getMethod("value");
            Object v = valMethod.invoke(ann);
            return v instanceof String ? (String) v : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static String joinPaths(String prefix, String suffix) {
        String a = prefix == null ? "" : prefix.replaceAll("/+$", "");
        String b = suffix == null ? "" : suffix.trim();
        if (b.isEmpty() || "/".equals(b)) return a.isEmpty() ? "/" : (a.startsWith("/") ? a : "/" + a);
        String joined = a + (b.startsWith("/") ? b : "/" + b);
        return joined.startsWith("/") ? joined : "/" + joined;
    }
}
