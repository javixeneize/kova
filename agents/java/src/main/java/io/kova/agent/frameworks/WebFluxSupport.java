package io.kova.agent.frameworks;

import io.kova.agent.Log;
import io.kova.agent.RuntimeEngine;
import io.kova.agent.context.RequestContext;
import io.kova.agent.context.Source;
import io.kova.agent.sources.SourceExtractor;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Reflective Spring WebFlux (`ServerWebExchange`) context extraction and 403 RASP blocking helper.
 */
public final class WebFluxSupport {
    private static final String PATTERN_ATTR =
            "org.springframework.web.reactive.HandlerMapping.bestMatchingPattern";

    private WebFluxSupport() {}

    public static boolean shouldInspectExchange(Object exchange) {
        Object request = ServletSupport.invoke(exchange, "getRequest", null, null);
        String path = "/";
        Object uriObj = ServletSupport.invoke(request, "getURI", null, null);
        if (uriObj instanceof URI) {
            URI u = (URI) uriObj;
            if (u.getPath() != null && !u.getPath().isEmpty()) path = u.getPath();
        }
        return RuntimeEngine.config().shouldInspectPath(path);
    }

    public static RequestContext buildContext(Object exchange) {
        Object request = ServletSupport.invoke(exchange, "getRequest", null, null);
        String method = "GET";
        Object mObj = ServletSupport.invoke(request, "getMethod", null, null);
        if (mObj != null) method = mObj.toString();

        String path = "/";
        Object uriObj = ServletSupport.invoke(request, "getURI", null, null);
        if (uriObj instanceof URI) {
            URI u = (URI) uriObj;
            if (u.getPath() != null && !u.getPath().isEmpty()) path = u.getPath();
        }

        return new RequestContext(
                "spring-webflux",
                method,
                path,
                () -> extractSources(request),
                () -> resolveRoute(exchange)
        );
    }

    private static String resolveRoute(Object exchange) {
        Object attr = ServletSupport.invoke(exchange, "getAttribute", new Class<?>[]{String.class}, new Object[]{PATTERN_ATTR});
        return attr == null ? null : attr.toString();
    }

    @SuppressWarnings("unchecked")
    private static List<Source> extractSources(Object request) {
        List<Source> out = new ArrayList<>();
        if (request == null) return out;
        Object uriObj = ServletSupport.invoke(request, "getURI", null, null);
        if (uriObj instanceof URI && ((URI) uriObj).getRawQuery() != null) {
            out.addAll(SourceExtractor.fromQuery(((URI) uriObj).getRawQuery()));
        }
        Object headersObj = ServletSupport.invoke(request, "getHeaders", null, null);
        if (headersObj instanceof Map<?, ?>) {
            List<Map.Entry<String, String>> ordered = new ArrayList<>();
            for (Map.Entry<?, ?> e : ((Map<?, ?>) headersObj).entrySet()) {
                if (e.getKey() == null || e.getValue() == null) continue;
                String name = e.getKey().toString();
                if (e.getValue() instanceof List<?>) {
                    for (Object v : (List<?>) e.getValue()) {
                        if (v != null) ordered.add(Map.entry(name, v.toString()));
                    }
                } else {
                    ordered.add(Map.entry(name, e.getValue().toString()));
                }
            }
            out.addAll(SourceExtractor.fromHeaders(ordered));
        }
        return out;
    }

    public static void writeBlockedResponse(Object exchange) {
        try {
            Object response = ServletSupport.invoke(exchange, "getResponse", null, null);
            if (response == null) return;
            // Spring 6 uses setRawStatusCode(int) or setStatusCode(HttpStatusCode.valueOf(403))
            Object rawRes = ServletSupport.invoke(response, "setRawStatusCode", new Class<?>[]{Integer.class}, new Object[]{403});
            if (rawRes == null) {
                Class<?> statusCls = Class.forName("org.springframework.http.HttpStatusCode", false, response.getClass().getClassLoader());
                Object code403 = statusCls.getMethod("valueOf", int.class).invoke(null, 403);
                ServletSupport.invoke(response, "setStatusCode", new Class<?>[]{statusCls}, new Object[]{code403});
            }
        } catch (Throwable err) {
            Log.debug("failed to set 403 on WebFlux exchange", err);
        }
    }
}
