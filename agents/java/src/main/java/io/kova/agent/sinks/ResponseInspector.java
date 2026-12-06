package io.kova.agent.sinks;

import io.kova.agent.Log;
import io.kova.agent.RuntimeEngine;
import io.kova.agent.context.ContextHolder;
import io.kova.agent.context.RequestContext;
import io.kova.agent.context.Source;
import io.kova.agent.detection.ApiSecurityDetector;
import io.kova.agent.detection.UrlDetector;
import io.kova.agent.telemetry.CbomRegistry;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;
import java.util.zip.InflaterInputStream;

/**
 * Inspects HTTP responses for reflected XSS (including gzip/deflate HTML), open redirects,
 * and insecure Set-Cookie headers.
 */
public final class ResponseInspector {
    private static final String TAG = "<\\s*[a-z][a-z0-9-]*(?![a-z0-9-])";
    private static final Pattern MARKUP_RE = Pattern.compile(
            "<\\s*script\\b[^>]*?(?:\\bsrc\\s*=|>\\s*[^<\\s])"
                    + "|<\\s*(?:svg|iframe|object|embed|math|applet|marquee)\\b[^<>]*(?:[=/]|>\\s*[^<\\s])"
                    + "|" + TAG + "[^<>]*?[\\s/]on[a-z]+\\s*="
                    + "|" + TAG + "[^<>]*?\\b(?:href|src|action|formaction|xlink:href|data)\\s*=\\s*(?:['\"]\\s*)?"
                    + "(?:javascript|vbscript|data)\\s*:"
                    + "|[\"'`][^\"'`<>]*?\\bon[a-z]+\\s*="
                    + "|[\"'`]\\s*>\\s*<\\s*[a-z!/]"
                    + "|</\\s*(?:script|style|title|textarea|noscript|xmp)\\s*>\\s*<",
            Pattern.CASE_INSENSITIVE | Pattern.DOTALL
    );

    private static final int MAX_MARKUP_SCAN = 32 * 1024;
    private static final int MAX_DECOMPRESS_BYTES = 1024 * 1024;

    private ResponseInspector() {}

    public static final class CookieEntry {
        public final String name;
        public final Map<String, Object> attributes;

        public CookieEntry(String name, Map<String, Object> attributes) {
            this.name = name;
            this.attributes = attributes;
        }
    }

    public static List<CookieEntry> parseSetCookies(List<Map.Entry<String, String>> headers) {
        List<CookieEntry> cookies = new ArrayList<>();
        if (headers == null) return cookies;
        for (Map.Entry<String, String> h : headers) {
            if (h.getKey() == null || !"set-cookie".equalsIgnoreCase(h.getKey()) || h.getValue() == null) continue;
            String[] parts = h.getValue().split(";");
            if (parts.length == 0 || parts[0].trim().isEmpty()) continue;
            String first = parts[0].trim();
            int eq = first.indexOf('=');
            String name = (eq >= 0 ? first.substring(0, eq) : first).trim();
            Map<String, Object> attrs = new LinkedHashMap<>();
            for (int i = 1; i < parts.length; i++) {
                String p = parts[i].trim();
                if (p.isEmpty()) continue;
                int aEq = p.indexOf('=');
                if (aEq >= 0) {
                    String k = p.substring(0, aEq).trim().toLowerCase(Locale.ROOT);
                    String v = p.substring(aEq + 1).trim();
                    attrs.put(k, v.isEmpty() ? Boolean.TRUE : v);
                } else {
                    attrs.put(p.toLowerCase(Locale.ROOT), Boolean.TRUE);
                }
            }
            cookies.add(new CookieEntry(name, attrs));
        }
        return cookies;
    }

    public static String decompressBody(byte[] raw, String contentEncoding) {
        if (raw == null || raw.length == 0) return "";
        String enc = contentEncoding == null ? "" : contentEncoding.split(",")[0].trim().toLowerCase(Locale.ROOT);
        try {
            if ("gzip".equals(enc) || "x-gzip".equals(enc)) {
                return readBounded(new GZIPInputStream(new ByteArrayInputStream(raw)));
            }
            if ("deflate".equals(enc)) {
                return readBounded(new InflaterInputStream(new ByteArrayInputStream(raw)));
            }
        } catch (Exception ignored) {
            return "";
        }
        return new String(raw, 0, Math.min(raw.length, MAX_DECOMPRESS_BYTES), StandardCharsets.UTF_8);
    }

    private static String readBounded(InputStream in) throws Exception {
        try (InputStream stream = in) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int total = 0;
            int read;
            while (total < MAX_DECOMPRESS_BYTES && (read = stream.read(buf, 0, Math.min(buf.length, MAX_DECOMPRESS_BYTES - total))) != -1) {
                out.write(buf, 0, read);
                total += read;
            }
            return out.toString(StandardCharsets.UTF_8);
        }
    }

    public static Map<String, Object> analyzeRedirect(RequestContext ctx, String target, String ownHost,
                                                      Map<String, Object> location, boolean blockable) {
        if (ctx == null || target == null || target.isEmpty()) return null;
        String worstVerdict = null;
        Source worstSource = null;
        for (Source s : ctx.getSources()) {
            String val = s.value;
            if (val.length() < 3 && !UrlDetector.hasMeta(val)) continue;
            String verdict = UrlDetector.classifyRedirect(target, val, ownHost);
            if (verdict != null && (worstVerdict == null || UrlDetector.rank(verdict) > UrlDetector.rank(worstVerdict))) {
                worstVerdict = verdict;
                worstSource = s;
            }
        }
        if (worstVerdict == null) return null;
        boolean offsite = UrlDetector.OFFSITE.equals(worstVerdict);
        String kind = offsite ? "exploit" : "vulnerable";
        String confidence = offsite ? "high" : "medium";
        String msg = offsite
                ? "Request input redirected the browser to another site"
                : "Request input chose where the browser is redirected";
        return RuntimeEngine.emit(ctx, "open-redirect", 601, kind, confidence, msg,
                "redirect (Location header)", target, worstSource, location, blockable, false, true);
    }

    public static Map<String, Object> analyzeCookie(RequestContext ctx, String name, Map<String, Object> attributes,
                                                    boolean secure, Map<String, Object> location) {
        if (ctx == null || attributes == null) return null;
        Object maxAgeObj = attributes.get("max-age");
        if (maxAgeObj != null && !(maxAgeObj instanceof Boolean)) {
            try {
                if (Integer.parseInt(maxAgeObj.toString().trim()) <= 0) return null;
            } catch (NumberFormatException ignored) {
                // fall through
            }
        }
        Object expiresObj = attributes.get("expires");
        if (expiresObj != null && expiresObj.toString().contains("1970")) {
            return null;
        }
        List<String> missing = new ArrayList<>();
        if (!attributes.containsKey("httponly")) missing.add("HttpOnly");
        if (!attributes.containsKey("samesite")) missing.add("SameSite");
        if (secure && !attributes.containsKey("secure")) missing.add("Secure");
        if (missing.isEmpty()) return null;

        String flags = missing.size() == 1
                ? missing.get(0)
                : String.join(", ", missing.subList(0, missing.size() - 1)) + " and " + missing.get(missing.size() - 1);
        StringBuilder shown = new StringBuilder(name == null ? "" : name).append("=<redacted>");
        for (Map.Entry<String, Object> e : attributes.entrySet()) {
            shown.append("; ").append(e.getKey());
            if (!(e.getValue() instanceof Boolean)) {
                shown.append('=').append(e.getValue());
            }
        }
        return RuntimeEngine.emit(ctx, "insecure-cookie", 1004, "vulnerable", "high",
                "A cookie is set without " + flags, "Set-Cookie header", shown.toString(),
                new Source("response", name == null ? "" : name, ""), location, false, false, false);
    }

    public static Map<String, Object> analyzeReflection(RequestContext ctx, String body,
                                                        Map<String, Object> location, boolean blockable) {
        if (ctx == null || body == null || body.isEmpty()) return null;
        Source best = null;
        for (Source s : ctx.getSources()) {
            String val = s.value;
            if (val.length() >= 3 && body.contains(val)) {
                String prefix = val.length() > MAX_MARKUP_SCAN ? val.substring(0, MAX_MARKUP_SCAN) : val;
                if (MARKUP_RE.matcher(prefix).find()) {
                    if (best == null || val.length() > best.value.length()) {
                        best = s;
                    }
                }
            }
        }
        if (best == null) return null;
        int idx = body.indexOf(best.value);
        int start = Math.max(0, idx - 80);
        int end = Math.min(body.length(), idx + best.value.length() + 80);
        return RuntimeEngine.emit(ctx, "reflected-xss", 79, "exploit", "high",
                "Request input with markup came back unescaped in an HTML page",
                "HTML response", body.substring(start, end), best, location, blockable, false, true);
    }

    public static Map<String, Object> analyzeCors(RequestContext ctx, String allowOrigin, boolean allowCredentials,
                                                  String ownHost, Map<String, Object> location, boolean blockable,
                                                  String explicitOrigin) {
        if (ctx == null || allowOrigin == null || allowOrigin.isEmpty()) return null;
        Source originSrc = null;
        String originVal = explicitOrigin;
        if (originVal == null) {
            for (Source s : ctx.getSources()) {
                if ("header".equals(s.origin) && "origin".equalsIgnoreCase(s.name)) {
                    originSrc = s;
                    originVal = s.value;
                    break;
                }
            }
        } else {
            originSrc = new Source("header", "Origin", originVal);
        }
        ApiSecurityDetector.Verdict verdict = ApiSecurityDetector.classifyCors(
                originVal == null ? "" : originVal, ownHost == null ? "" : ownHost, allowOrigin, allowCredentials);
        if (verdict == null) return null;
        boolean exploit = "exploit".equals(verdict.kind);
        String shown = "Access-Control-Allow-Origin: " + allowOrigin + "; Access-Control-Allow-Credentials: true";
        Source src = originSrc != null ? originSrc : new Source("header", "Origin", originVal == null ? "" : originVal);
        return RuntimeEngine.emit(ctx, "cors-misconfiguration", 942, verdict.kind, "high",
                verdict.message, "CORS response headers", shown, src, location,
                blockable && exploit, false, exploit);
    }

    public static Map<String, Object> analyzeJwt(RequestContext ctx, int status, Map<String, Object> location,
                                                 boolean blockable, String explicitToken) {
        if (ctx == null || status < 200 || status >= 400) return null;
        List<Source> candidates = new ArrayList<>();
        if (explicitToken != null) {
            candidates.add(new Source("header", "Authorization", explicitToken));
        } else {
            for (Source s : ctx.getSources()) {
                if (("header".equals(s.origin) && "authorization".equalsIgnoreCase(s.name))
                        || "cookie".equals(s.origin)) {
                    if (s.value != null && s.value.contains("eyJ") && s.value.indexOf('.') >= 0) {
                        candidates.add(s);
                    }
                }
            }
        }
        for (Source s : candidates) {
            String jwtAlg = ApiSecurityDetector.extractJwtAlgorithm(s.value);
            if (jwtAlg != null) {
                CbomRegistry.recordJwt(jwtAlg, location);
            }
            ApiSecurityDetector.Verdict verdict = ApiSecurityDetector.classifyJwt(s.value, status);
            if (verdict == null) continue;
            boolean exploit = "exploit".equals(verdict.kind);
            // Redact raw JWT bearer token so credentials/claims never leave the process.
            Source redacted = new Source(s.origin, s.name, "<" + verdict.summary + ">");
            return RuntimeEngine.emit(ctx, "insecure-jwt", 347, verdict.kind, "high",
                    verdict.message, "JWT authentication", verdict.summary, redacted, location,
                    blockable && exploit, false, exploit);
        }
        return null;
    }

    public static boolean inspect(int status, List<Map.Entry<String, String>> headers, byte[] rawBody,
                                  String textBody, String ownHost, boolean secure,
                                  Map<String, Object> location, boolean blockable) {
        if (!RuntimeEngine.config().enabled || ContextHolder.isBusy()) return false;
        RequestContext ctx = ContextHolder.current();
        if (ctx == null) return false;

        boolean blocked = false;
        try (ContextHolder.Scope ignored = ContextHolder.guard()) {
            if (status >= 300 && status < 400) {
                String loc = getHeader(headers, "location");
                if (loc != null && !loc.isEmpty()) {
                    Map<String, Object> f = analyzeRedirect(ctx, loc, ownHost, location, blockable);
                    if (f != null && Boolean.TRUE.equals(f.get("blocked"))) blocked = true;
                }
            }
            for (CookieEntry ce : parseSetCookies(headers)) {
                analyzeCookie(ctx, ce.name, ce.attributes, secure, location);
            }
            String acao = getHeader(headers, "access-control-allow-origin");
            if (acao != null && !acao.isEmpty()) {
                String acac = getHeader(headers, "access-control-allow-credentials");
                if (acac != null && "true".equalsIgnoreCase(acac.trim())) {
                    Map<String, Object> f = analyzeCors(ctx, acao, true, ownHost, location, blockable, null);
                    if (f != null && Boolean.TRUE.equals(f.get("blocked"))) blocked = true;
                }
            }
            if (status >= 200 && status < 400) {
                Map<String, Object> f = analyzeJwt(ctx, status, location, blockable, null);
                if (f != null && Boolean.TRUE.equals(f.get("blocked"))) blocked = true;
            }
            String ct = getHeader(headers, "content-type");
            boolean isHtml = ct == null || ct.isEmpty()
                    || ct.toLowerCase(Locale.ROOT).contains("text/html")
                    || ct.toLowerCase(Locale.ROOT).contains("application/xhtml+xml");
            if (isHtml) {
                String decoded = textBody;
                if ((decoded == null || decoded.isEmpty()) && rawBody != null && rawBody.length > 0) {
                    decoded = decompressBody(rawBody, getHeader(headers, "content-encoding"));
                }
                if (decoded != null && !decoded.isEmpty()) {
                    Map<String, Object> f = analyzeReflection(ctx, decoded, location, blockable);
                    if (f != null && Boolean.TRUE.equals(f.get("blocked"))) blocked = true;
                }
            }
        } catch (Throwable err) {
            Log.debug("response inspection failed", err);
            return false;
        }
        return blocked;
    }

    private static String getHeader(List<Map.Entry<String, String>> headers, String name) {
        if (headers == null) return null;
        for (Map.Entry<String, String> h : headers) {
            if (h.getKey() != null && name.equalsIgnoreCase(h.getKey())) {
                return h.getValue();
            }
        }
        return null;
    }
}
