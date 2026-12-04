package io.kova.agent.frameworks;

import io.kova.agent.KovaBlockedException;
import io.kova.agent.Log;
import io.kova.agent.RuntimeEngine;
import io.kova.agent.context.ContextHolder;
import io.kova.agent.context.RequestContext;
import io.kova.agent.context.Source;
import io.kova.agent.sinks.ResponseInspector;
import io.kova.agent.sources.SourceExtractor;
import io.kova.agent.telemetry.TelemetrySender;

import java.lang.reflect.Method;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * AWS Lambda HTTP event adapter for Java (zero AWS SDK runtime dependency via reflection):
 * supports APIGatewayV2HTTPEvent (HTTP API v2 & Function URLs), APIGatewayProxyRequestEvent (REST v1),
 * ApplicationLoadBalancerRequestEvent (ALB), and plain Map<String, Object> events.
 */
public final class LambdaSupport {
    public static final String FRAMEWORK = "aws-lambda";
    private static final int MAX_BODY_BYTES = 256 * 1024;
    private static final Set<String> REPORTED_ROUTES = ConcurrentHashMap.newKeySet();

    private LambdaSupport() {}

    public static final class ParsedEvent {
        public final String schema;        // "apigw-v2" | "apigw-v1" | "alb"
        public final String method;
        public final String rawPath;
        public final String routeTemplate; // null if none / $default
        public final String ownHost;
        public final boolean secure;

        public ParsedEvent(String schema, String method, String rawPath, String routeTemplate,
                           String ownHost, boolean secure) {
            this.schema = schema;
            this.method = method;
            this.rawPath = rawPath;
            this.routeTemplate = routeTemplate;
            this.ownHost = ownHost;
            this.secure = secure;
        }
    }

    public static final class InvocationState {
        public final ContextHolder.Scope scope;
        public final ParsedEvent parsed;
        public final Map<String, Object> location;

        public InvocationState(ContextHolder.Scope scope, ParsedEvent parsed, Map<String, Object> location) {
            this.scope = scope;
            this.parsed = parsed;
            this.location = location;
        }
    }

    public static ParsedEvent parseEvent(Object event) {
        if (event == null) return null;
        if (event instanceof Map<?, ?>) {
            return parseMapEvent((Map<?, ?>) event);
        }
        return parsePojoEvent(event);
    }

    private static ParsedEvent parseMapEvent(Map<?, ?> event) {
        Object rcObj = event.get("requestContext");
        Map<?, ?> reqCtx = rcObj instanceof Map<?, ?> ? (Map<?, ?>) rcObj : Collections.emptyMap();

        Map<String, List<String>> headers = lowerHeadersFromMap(event.get("headers"), event.get("multiValueHeaders"));
        String hostRaw = firstHeader(headers, "x-forwarded-host", "host");
        if (hostRaw.isEmpty()) {
            hostRaw = asString(reqCtx.get("domainName"));
        }
        String ownHost = safeHostname(hostRaw);
        String protoRaw = firstHeader(headers, "x-forwarded-proto").split(",")[0].trim().toLowerCase(Locale.ROOT);

        // 1. API Gateway HTTP API v2 & Function URLs
        Object httpObj = reqCtx.get("http");
        if ("2.0".equals(asString(event.get("version"))) || httpObj instanceof Map<?, ?>) {
            Map<?, ?> httpMap = httpObj instanceof Map<?, ?> ? (Map<?, ?>) httpObj : Collections.emptyMap();
            String method = upperOrDefault(asString(httpMap.get("method")), "GET");
            String rawPath = asString(event.get("rawPath"));
            if (rawPath.isEmpty()) rawPath = asString(httpMap.get("path"));
            rawPath = normalizePath(rawPath);
            String routeTpl = extractRouteFromRouteKey(asString(event.get("routeKey")));
            boolean secure = !"http".equals(protoRaw);
            return new ParsedEvent("apigw-v2", method, rawPath, routeTpl, ownHost, secure);
        }

        // 2. ALB
        String httpMethod = asString(event.get("httpMethod"));
        if (!httpMethod.isEmpty() && reqCtx.get("elb") instanceof Map<?, ?>) {
            String method = upperOrDefault(httpMethod, "GET");
            String rawPath = normalizePath(asString(event.get("path")));
            boolean secure = "https".equals(protoRaw);
            return new ParsedEvent("alb", method, rawPath, null, ownHost, secure);
        }

        // 3. API Gateway REST API v1
        if (!httpMethod.isEmpty() && (event.containsKey("path") || event.containsKey("resource")
                || event.containsKey("requestContext"))) {
            String method = upperOrDefault(httpMethod, "GET");
            String rawPath = normalizePath(asString(event.get("path")));
            String resource = asString(event.get("resource")).trim();
            String routeTpl = resource.startsWith("/") ? resource : null;
            boolean secure = !"http".equals(protoRaw);
            return new ParsedEvent("apigw-v1", method, rawPath, routeTpl, ownHost, secure);
        }

        return null;
    }

    private static ParsedEvent parsePojoEvent(Object event) {
        String className = event.getClass().getName();
        Object reqCtx = invokeNoArg(event, "getRequestContext");
        Object headersObj = invokeNoArg(event, "getHeaders");
        Object mvHeadersObj = invokeNoArg(event, "getMultiValueHeaders");
        Map<String, List<String>> headers = lowerHeadersFromMap(headersObj, mvHeadersObj);

        String hostRaw = firstHeader(headers, "x-forwarded-host", "host");
        if (hostRaw.isEmpty() && reqCtx != null) {
            hostRaw = asString(invokeNoArg(reqCtx, "getDomainName"));
        }
        String ownHost = safeHostname(hostRaw);
        String protoRaw = firstHeader(headers, "x-forwarded-proto").split(",")[0].trim().toLowerCase(Locale.ROOT);

        // 1. APIGatewayV2HTTPEvent (or Function URL POJO with getRequestContext().getHttp())
        Object httpObj = reqCtx != null ? invokeNoArg(reqCtx, "getHttp") : null;
        String version = asString(invokeNoArg(event, "getVersion"));
        if ("2.0".equals(version) || httpObj != null || className.endsWith("APIGatewayV2HTTPEvent")) {
            String method = upperOrDefault(httpObj != null ? asString(invokeNoArg(httpObj, "getMethod")) : "", "GET");
            String rawPath = asString(invokeNoArg(event, "getRawPath"));
            if (rawPath.isEmpty() && httpObj != null) {
                rawPath = asString(invokeNoArg(httpObj, "getPath"));
            }
            rawPath = normalizePath(rawPath);
            String routeTpl = extractRouteFromRouteKey(asString(invokeNoArg(event, "getRouteKey")));
            boolean secure = !"http".equals(protoRaw);
            return new ParsedEvent("apigw-v2", method, rawPath, routeTpl, ownHost, secure);
        }

        // 2. ApplicationLoadBalancerRequestEvent
        String httpMethod = asString(invokeNoArg(event, "getHttpMethod"));
        Object elbObj = reqCtx != null ? invokeNoArg(reqCtx, "getElb") : null;
        if (!httpMethod.isEmpty() && (elbObj != null || className.endsWith("ApplicationLoadBalancerRequestEvent"))) {
            String method = upperOrDefault(httpMethod, "GET");
            String rawPath = normalizePath(asString(invokeNoArg(event, "getPath")));
            boolean secure = "https".equals(protoRaw);
            return new ParsedEvent("alb", method, rawPath, null, ownHost, secure);
        }

        // 3. APIGatewayProxyRequestEvent (REST v1)
        if (!httpMethod.isEmpty() || className.endsWith("APIGatewayProxyRequestEvent")) {
            String method = upperOrDefault(httpMethod, "GET");
            String rawPath = normalizePath(asString(invokeNoArg(event, "getPath")));
            String resource = asString(invokeNoArg(event, "getResource")).trim();
            String routeTpl = resource.startsWith("/") ? resource : null;
            boolean secure = !"http".equals(protoRaw);
            return new ParsedEvent("apigw-v1", method, rawPath, routeTpl, ownHost, secure);
        }

        return null;
    }

    public static List<Source> extractSources(Object event, ParsedEvent parsed) {
        List<Source> out = new ArrayList<>();
        if (event == null || parsed == null) return out;
        Set<String> seen = new HashSet<>();
        boolean isAlb = "alb".equals(parsed.schema);

        Object rawQueryObj = readField(event, "rawQueryString", "getRawQueryString");
        Object mvQueryObj = readField(event, "multiValueQueryStringParameters", "getMultiValueQueryStringParameters");
        Object queryObj = readField(event, "queryStringParameters", "getQueryStringParameters");
        Object pathParamsObj = readField(event, "pathParameters", "getPathParameters");
        Object headersObj = readField(event, "headers", "getHeaders");
        Object mvHeadersObj = readField(event, "multiValueHeaders", "getMultiValueHeaders");
        Object cookiesObj = readField(event, "cookies", "getCookies");
        Object bodyObj = readField(event, "body", "getBody");
        Object b64Obj = readField(event, "isBase64Encoded", "getIsBase64Encoded");
        if (b64Obj == null && !(event instanceof Map<?, ?>)) {
            b64Obj = invokeNoArg(event, "isBase64Encoded");
        }

        // Query parameters
        String rawQs = asString(rawQueryObj);
        if (!rawQs.isEmpty()) {
            for (Source s : SourceExtractor.fromQuery(rawQs)) {
                addUnique(out, seen, s);
            }
        }
        if (mvQueryObj instanceof Map<?, ?>) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) mvQueryObj).entrySet()) {
                String k = e.getKey() == null ? "" : e.getKey().toString();
                if (k.isEmpty()) continue;
                String keyName = isAlb ? safeDecodePlus(k) : k;
                if (e.getValue() instanceof Collection<?>) {
                    for (Object v : (Collection<?>) e.getValue()) {
                        if (v != null) {
                            String val = isAlb ? safeDecodePlus(v.toString()) : v.toString();
                            addUnique(out, seen, new Source("query", keyName, val));
                        }
                    }
                } else if (e.getValue() != null) {
                    String val = isAlb ? safeDecodePlus(e.getValue().toString()) : e.getValue().toString();
                    addUnique(out, seen, new Source("query", keyName, val));
                }
            }
        }
        if (queryObj instanceof Map<?, ?>) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) queryObj).entrySet()) {
                if (e.getKey() == null || e.getValue() == null) continue;
                String k = isAlb ? safeDecodePlus(e.getKey().toString()) : e.getKey().toString();
                String v = isAlb ? safeDecodePlus(e.getValue().toString()) : e.getValue().toString();
                addUnique(out, seen, new Source("query", k, v));
            }
        }

        // Path parameters
        if (pathParamsObj instanceof Map<?, ?>) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) pathParamsObj).entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    addUnique(out, seen, new Source("path", e.getKey().toString(), e.getValue().toString()));
                }
            }
        }

        // Headers + Cookie header
        Map<String, List<String>> lowerHdrs = lowerHeadersFromMap(headersObj, mvHeadersObj);
        List<Map.Entry<String, String>> orderedHeaders = new ArrayList<>();
        for (Map.Entry<String, List<String>> e : lowerHdrs.entrySet()) {
            for (String v : e.getValue()) {
                orderedHeaders.add(new AbstractMap.SimpleImmutableEntry<>(e.getKey(), v));
            }
        }
        for (Source s : SourceExtractor.fromHeaders(orderedHeaders)) {
            addUnique(out, seen, s);
        }

        // API Gateway v2 / Function URL top-level cookies array
        if (cookiesObj instanceof Collection<?>) {
            for (Object item : (Collection<?>) cookiesObj) {
                if (item != null) {
                    for (Source s : SourceExtractor.fromCookieHeader(item.toString())) {
                        addUnique(out, seen, s);
                    }
                }
            }
        }

        // Body (with base64 support)
        String bodyText = decodeEventBody(bodyObj, Boolean.TRUE.equals(b64Obj));
        if (!bodyText.isEmpty()) {
            String ct = firstHeader(lowerHdrs, "content-type");
            for (Source s : SourceExtractor.fromBody(bodyText, ct)) {
                addUnique(out, seen, s);
            }
        }

        return out;
    }

    public static InvocationState handleEnter(Object handler, Object event) {
        if (!RuntimeEngine.config().enabled || ContextHolder.current() != null) {
            return null;
        }
        ParsedEvent parsed = parseEvent(event);
        if (parsed == null || !RuntimeEngine.config().shouldInspectPath(parsed.rawPath)) {
            return null;
        }
        Map<String, Object> loc = handlerLocation(handler);
        reportRouteOnce(parsed, loc);

        RequestContext ctx = new RequestContext(
                FRAMEWORK,
                parsed.method,
                parsed.rawPath,
                () -> extractSources(event, parsed),
                parsed.routeTemplate != null ? () -> parsed.routeTemplate : null
        );
        ctx.getNotes().put("_ownHost", parsed.ownHost);
        ctx.getNotes().put("_secure", parsed.secure);
        ContextHolder.Scope scope = ContextHolder.enter(ctx, true);
        return new InvocationState(scope, parsed, loc);
    }

    /**
     * Completes a Lambda invocation: checks for KovaBlockedException, swallowed blocks, or response
     * findings (XSS/redirect/cookie), replaces blocked results with a schema-accurate HTTP 403,
     * and closes the context scope (triggering coverage recording + freeze-safe flush).
     */
    public static Object handleExit(InvocationState state, Class<?> returnType, Object result,
                                    Throwable thrown, boolean[] clearThrown) {
        if (state == null) {
            return result;
        }
        RequestContext ctx = ContextHolder.current();
        Object finalResult = result;
        try {
            KovaBlockedException blocked = ServletSupport.findBlockedException(thrown);
            boolean wasBlocked = blocked != null || (ctx != null && ctx.getNotes().containsKey("blocked"));
            if (wasBlocked) {
                finalResult = buildBlockedResponse(returnType, result, state.parsed);
                if (clearThrown != null && clearThrown.length > 0) {
                    clearThrown[0] = true;
                }
            } else if (thrown == null && inspectResponse(result, state.parsed, state.location)) {
                finalResult = buildBlockedResponse(returnType, result, state.parsed);
            }
        } catch (Throwable err) {
            Log.debug("Lambda exit inspection failed (failing open)", err);
        } finally {
            state.scope.close();
        }
        return finalResult;
    }

    public static boolean inspectResponse(Object response, ParsedEvent parsed, Map<String, Object> location) {
        if (response == null || parsed == null) return false;
        Object statusObj = readField(response, "statusCode", "getStatusCode");
        if (statusObj == null) return false;
        int status;
        try {
            status = statusObj instanceof Number ? ((Number) statusObj).intValue() : Integer.parseInt(statusObj.toString().trim());
        } catch (NumberFormatException ignored) {
            return false;
        }

        List<Map.Entry<String, String>> headers = collectResponseHeaders(response);
        Object bodyObj = readField(response, "body", "getBody");
        Object b64Obj = readField(response, "isBase64Encoded", "getIsBase64Encoded");
        if (b64Obj == null && !(response instanceof Map<?, ?>)) {
            b64Obj = invokeNoArg(response, "isBase64Encoded");
        }
        boolean isB64 = Boolean.TRUE.equals(b64Obj);

        byte[] rawBody = null;
        String textBody = null;
        if (bodyObj != null) {
            if (isB64) {
                try {
                    rawBody = Base64.getDecoder().decode(bodyObj.toString());
                } catch (IllegalArgumentException ignored) {
                    rawBody = null;
                }
            } else if (bodyObj instanceof byte[]) {
                rawBody = (byte[]) bodyObj;
            } else {
                textBody = bodyObj.toString();
            }
        }

        return ResponseInspector.inspect(
                status, headers, rawBody, textBody, parsed.ownHost, parsed.secure, location, true);
    }

    public static Object buildBlockedResponse(Class<?> returnType, Object existingResult, ParsedEvent parsed) {
        String schema = parsed != null ? parsed.schema : "apigw-v2";
        String method = parsed != null ? parsed.method : "GET";
        String body = "HEAD".equalsIgnoreCase(method) ? "" : "Request blocked by Kova RASP.\n";

        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Content-Type", "text/plain; charset=utf-8");

        Class<?> targetType = returnType;
        if ((targetType == null || targetType == Object.class) && existingResult != null) {
            targetType = existingResult.getClass();
        }

        // If the handler returns a typed AWS response POJO (APIGatewayV2HTTPResponse,
        // APIGatewayProxyResponseEvent, ApplicationLoadBalancerResponseEvent), build that exact type.
        if (targetType != null && !Map.class.isAssignableFrom(targetType) && targetType != Object.class
                && !targetType.isInterface() && !targetType.isPrimitive()) {
            Object pojo = instantiateTypedBlockedResponse(targetType, schema, headers, body);
            if (pojo != null) {
                return pojo;
            }
        }

        Map<String, Object> map = new LinkedHashMap<>();
        map.put("statusCode", 403);
        if ("alb".equals(schema)) {
            map.put("statusDescription", "403 Forbidden");
        }
        map.put("headers", headers);
        map.put("body", body);
        map.put("isBase64Encoded", Boolean.FALSE);
        return map;
    }

    private static Object instantiateTypedBlockedResponse(Class<?> type, String schema,
                                                          Map<String, String> headers, String body) {
        try {
            Object instance = type.getDeclaredConstructor().newInstance();
            invokeSetter(instance, "setStatusCode", Integer.valueOf(403));
            if ("alb".equals(schema)) {
                invokeSetter(instance, "setStatusDescription", "403 Forbidden");
            }
            invokeSetter(instance, "setHeaders", headers);
            invokeSetter(instance, "setBody", body);
            invokeSetter(instance, "setIsBase64Encoded", Boolean.FALSE);
            return instance;
        } catch (Throwable err) {
            Log.debug("Could not instantiate typed Lambda 403 response " + type.getName(), err);
            return null;
        }
    }

    private static void invokeSetter(Object target, String name, Object value) {
        for (Method m : target.getClass().getMethods()) {
            if (!m.getName().equals(name) || m.getParameterCount() != 1) continue;
            Class<?> param = m.getParameterTypes()[0];
            try {
                if (value == null || param.isAssignableFrom(value.getClass())
                        || (param == int.class && value instanceof Integer)
                        || (param == boolean.class && value instanceof Boolean)) {
                    m.invoke(target, value);
                    return;
                }
            } catch (Throwable ignored) {
                // Try next overload
            }
        }
    }

    private static List<Map.Entry<String, String>> collectResponseHeaders(Object response) {
        List<Map.Entry<String, String>> out = new ArrayList<>();
        Object single = readField(response, "headers", "getHeaders");
        if (single instanceof Map<?, ?>) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) single).entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    out.add(new AbstractMap.SimpleImmutableEntry<>(e.getKey().toString(), e.getValue().toString()));
                }
            }
        }
        Object multi = readField(response, "multiValueHeaders", "getMultiValueHeaders");
        if (multi instanceof Map<?, ?>) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) multi).entrySet()) {
                if (e.getKey() == null) continue;
                String k = e.getKey().toString();
                if (e.getValue() instanceof Collection<?>) {
                    for (Object v : (Collection<?>) e.getValue()) {
                        if (v != null) out.add(new AbstractMap.SimpleImmutableEntry<>(k, v.toString()));
                    }
                } else if (e.getValue() != null) {
                    out.add(new AbstractMap.SimpleImmutableEntry<>(k, e.getValue().toString()));
                }
            }
        }
        Object cookies = readField(response, "cookies", "getCookies");
        if (cookies instanceof Collection<?>) {
            for (Object item : (Collection<?>) cookies) {
                if (item != null && !item.toString().trim().isEmpty()) {
                    out.add(new AbstractMap.SimpleImmutableEntry<>("Set-Cookie", item.toString()));
                }
            }
        }
        return out;
    }

    private static Map<String, Object> handlerLocation(Object handler) {
        if (handler == null) return null;
        Class<?> cls = handler.getClass();
        String simple = cls.getSimpleName();
        String file = (simple.isEmpty() ? cls.getName() : simple) + ".java";
        Map<String, Object> loc = new LinkedHashMap<>();
        loc.put("file", file);
        loc.put("relative", file);
        loc.put("line", 0);
        loc.put("function", cls.getName() + ".handleRequest");
        return loc;
    }

    private static void reportRouteOnce(ParsedEvent parsed, Map<String, Object> loc) {
        if (parsed.routeTemplate == null || RuntimeEngine.config().collector.isEmpty()) return;
        String service = RuntimeEngine.serviceName();
        String key = service + "\0" + parsed.method + "\0" + parsed.routeTemplate;
        if (!REPORTED_ROUTES.add(key)) return;
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("method", parsed.method);
        entry.put("path", parsed.routeTemplate);
        if (loc != null) {
            entry.put("handler", loc.get("function"));
            entry.put("file", loc.get("relative"));
        }
        TelemetrySender.sendRoutes(service, FRAMEWORK, Collections.singletonList(entry));
    }

    public static void resetReportedRoutes() {
        REPORTED_ROUTES.clear();
    }

    private static Object readField(Object obj, String mapKey, String getterName) {
        if (obj instanceof Map<?, ?>) {
            return ((Map<?, ?>) obj).get(mapKey);
        }
        return invokeNoArg(obj, getterName);
    }

    private static Object invokeNoArg(Object target, String methodName) {
        if (target == null) return null;
        try {
            Method m = target.getClass().getMethod(methodName);
            return m.invoke(target);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static Map<String, List<String>> lowerHeadersFromMap(Object singleObj, Object multiObj) {
        Map<String, List<String>> out = new LinkedHashMap<>();
        if (multiObj instanceof Map<?, ?>) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) multiObj).entrySet()) {
                if (e.getKey() == null) continue;
                String lk = e.getKey().toString().toLowerCase(Locale.ROOT);
                if (e.getValue() instanceof Collection<?>) {
                    for (Object v : (Collection<?>) e.getValue()) {
                        if (v != null) out.computeIfAbsent(lk, k -> new ArrayList<>()).add(v.toString());
                    }
                } else if (e.getValue() != null) {
                    out.computeIfAbsent(lk, k -> new ArrayList<>()).add(e.getValue().toString());
                }
            }
        }
        if (singleObj instanceof Map<?, ?>) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) singleObj).entrySet()) {
                if (e.getKey() == null || e.getValue() == null) continue;
                String lk = e.getKey().toString().toLowerCase(Locale.ROOT);
                out.computeIfAbsent(lk, k -> new ArrayList<>()).add(e.getValue().toString());
            }
        }
        return out;
    }

    private static String firstHeader(Map<String, List<String>> headers, String... names) {
        for (String name : names) {
            List<String> vals = headers.get(name);
            if (vals != null && !vals.isEmpty() && vals.get(0) != null && !vals.get(0).isEmpty()) {
                return vals.get(0);
            }
        }
        return "";
    }

    private static String decodeEventBody(Object bodyObj, boolean isBase64) {
        if (bodyObj == null) return "";
        if (isBase64) {
            try {
                String raw = bodyObj.toString();
                int limit = (MAX_BODY_BYTES * 4 / 3) + 16;
                byte[] decoded = Base64.getDecoder().decode(raw.length() > limit ? raw.substring(0, limit) : raw);
                int len = Math.min(decoded.length, MAX_BODY_BYTES);
                return new String(decoded, 0, len, StandardCharsets.UTF_8);
            } catch (IllegalArgumentException ignored) {
                return "";
            }
        }
        String text = bodyObj instanceof byte[]
                ? new String((byte[]) bodyObj, StandardCharsets.UTF_8)
                : bodyObj.toString();
        return text.length() <= MAX_BODY_BYTES ? text : text.substring(0, MAX_BODY_BYTES);
    }

    private static String extractRouteFromRouteKey(String routeKey) {
        if (routeKey == null) return null;
        String cleaned = routeKey.trim();
        if (cleaned.isEmpty() || "$default".equals(cleaned)) return null;
        int space = cleaned.indexOf(' ');
        if (space > 0) {
            String p = cleaned.substring(space + 1).trim();
            return p.startsWith("/") ? p : null;
        }
        return cleaned.startsWith("/") ? cleaned : null;
    }

    private static String normalizePath(String raw) {
        if (raw == null || raw.isEmpty()) return "/";
        return raw.startsWith("/") ? raw : "/" + raw;
    }

    private static String upperOrDefault(String raw, String def) {
        if (raw == null || raw.trim().isEmpty()) return def;
        return raw.trim().toUpperCase(Locale.ROOT);
    }

    private static String asString(Object obj) {
        return obj == null ? "" : obj.toString();
    }

    private static String safeDecodePlus(String val) {
        try {
            return URLDecoder.decode(val, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ignored) {
            return val;
        }
    }

    private static String safeHostname(String rawHost) {
        if (rawHost == null || rawHost.trim().isEmpty()) return "";
        String first = rawHost.split(",")[0].trim();
        try {
            URI uri = URI.create(first.contains("://") ? first : "http://" + first);
            return uri.getHost() == null ? "" : uri.getHost();
        } catch (Exception ignored) {
            return "";
        }
    }

    private static void addUnique(List<Source> out, Set<String> seen, Source s) {
        if (s == null || s.value == null || s.value.isEmpty()) return;
        String key = s.origin + "\0" + s.name + "\0" + s.value;
        if (seen.add(key)) {
            out.add(s);
        }
    }
}
