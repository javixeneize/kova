package io.kova.agent.detection;

import io.kova.agent.json.Json;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Modern API security detectors: dangerous CORS reflection and insecure JWT acceptance.
 * Pure JDK stdlib (no third-party dependencies).
 */
public final class ApiSecurityDetector {
    private static final Set<String> TWO_LABEL_TLDS = Set.of(
            "co.uk", "org.uk", "ac.uk", "gov.uk",
            "com.au", "net.au", "org.au", "edu.au",
            "com.br", "net.br", "org.br",
            "co.jp", "ne.jp", "or.jp",
            "co.nz", "co.in", "com.mx", "com.es", "com.ar"
    );
    private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "::1");
    private static final Pattern IPV4_RE = Pattern.compile("^\\d{1,3}(?:\\.\\d{1,3}){3}$");

    private static final List<String> WEAK_JWT_SECRETS = List.of(
            "secret",
            "secret123",
            "password",
            "123456",
            "changeme",
            "jwt_secret",
            "jwt-secret",
            "supersecret",
            "mysecret",
            "default",
            "test",
            "admin",
            "dev",
            "your-256-bit-secret",
            "shhhhh"
    );

    private static final Map<String, String> HMAC_ALGS = Map.of(
            "HS256", "HmacSHA256",
            "HS384", "HmacSHA384",
            "HS512", "HmacSHA512"
    );

    private static final int MAX_JWT_LEN = 16 * 1024;
    private static final int MAX_CACHE_ENTRIES = 2048;
    private static final ConcurrentHashMap<String, Boolean> WEAK_CACHE = new ConcurrentHashMap<>();

    private ApiSecurityDetector() {}

    public static final class Verdict {
        public final String kind;
        public final String message;
        public final String summary;

        public Verdict(String kind, String message, String summary) {
            this.kind = kind;
            this.message = message;
            this.summary = summary;
        }
    }

    private static String stripHostPort(String raw) {
        if (raw == null) return "";
        String host = raw.trim().toLowerCase(Locale.ROOT);
        if (host.isEmpty()) return "";
        if (host.contains("://")) {
            try {
                URI uri = new URI(host);
                String h = uri.getHost();
                return h == null ? "" : trimBracketsAndDot(h.toLowerCase(Locale.ROOT));
            } catch (Exception ignored) {
                return "";
            }
        }
        if (host.startsWith("[")) {
            int end = host.indexOf(']');
            return end > 0 ? host.substring(1, end).toLowerCase(Locale.ROOT) : host;
        }
        int colon = host.indexOf(':');
        if (colon >= 0 && host.indexOf(':', colon + 1) < 0) {
            host = host.substring(0, colon);
        }
        return trimBracketsAndDot(host);
    }

    private static String trimBracketsAndDot(String h) {
        String s = h;
        if (s.startsWith("[") && s.endsWith("]") && s.length() >= 2) {
            s = s.substring(1, s.length() - 1);
        }
        while (s.endsWith(".")) {
            s = s.substring(0, s.length() - 1);
        }
        return s;
    }

    private static String originHostname(String origin) {
        if (origin == null) return "";
        String raw = origin.trim();
        if (raw.isEmpty() || "null".equalsIgnoreCase(raw)) return "";
        try {
            URI uri = new URI(raw);
            String scheme = uri.getScheme();
            if (scheme == null || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))) {
                return "";
            }
            String h = uri.getHost();
            return h == null ? "" : trimBracketsAndDot(h.toLowerCase(Locale.ROOT));
        } catch (Exception ignored) {
            return "";
        }
    }

    private static boolean isIpLiteral(String host) {
        return host.indexOf(':') >= 0 || IPV4_RE.matcher(host).matches();
    }

    private static String registrableSite(String host) {
        String[] parts = host.split("\\.");
        if (parts.length < 2) return "";
        String lastTwo = parts[parts.length - 2] + "." + parts[parts.length - 1];
        if (TWO_LABEL_TLDS.contains(lastTwo) && parts.length >= 3) {
            return parts[parts.length - 3] + "." + lastTwo;
        }
        return lastTwo;
    }

    public static boolean isSameSite(String origin, String ownHost) {
        String origHost = originHostname(origin);
        String own = stripHostPort(ownHost);
        if (origHost.isEmpty() || own.isEmpty()) return false;
        if (origHost.equals(own)) return true;
        if (LOOPBACK_HOSTS.contains(origHost) && LOOPBACK_HOSTS.contains(own)) return true;
        if (isIpLiteral(origHost) || isIpLiteral(own)) return false;
        String siteOrig = registrableSite(origHost);
        String siteOwn = registrableSite(own);
        return !siteOrig.isEmpty() && siteOrig.equals(siteOwn);
    }

    public static Verdict classifyCors(String origin, String ownHost, String allowOrigin, boolean allowCredentials) {
        if (!allowCredentials) return null;
        String acao = allowOrigin == null ? "" : allowOrigin.trim();
        if (acao.isEmpty()) return null;
        if ("*".equals(acao)) {
            return new Verdict("vulnerable",
                    "CORS sets wildcard '*' alongside Access-Control-Allow-Credentials: true", null);
        }
        if ("null".equalsIgnoreCase(acao)) {
            return new Verdict("exploit",
                    "CORS allows the 'null' origin with Access-Control-Allow-Credentials: true", null);
        }
        String reqOrig = origin == null ? "" : origin.trim();
        if (!reqOrig.isEmpty() && acao.equalsIgnoreCase(reqOrig)) {
            if (!isSameSite(reqOrig, ownHost)) {
                return new Verdict("exploit",
                        "CORS reflected an untrusted cross-site Origin header with Access-Control-Allow-Credentials: true",
                        null);
            }
        }
        return null;
    }

    public static String extractJwtCandidate(String raw) {
        if (raw == null || raw.isEmpty()) return null;
        String val = raw.trim();
        if (val.length() > MAX_JWT_LEN) return null;
        if (val.length() >= 7 && val.substring(0, 7).equalsIgnoreCase("bearer ")) {
            val = val.substring(7).trim();
        }
        if (!val.startsWith("eyJ")) return null;
        int d1 = val.indexOf('.');
        if (d1 <= 0) return null;
        int d2 = val.indexOf('.', d1 + 1);
        if (d2 <= d1 + 1) return null;
        if (val.indexOf('.', d2 + 1) >= 0) return null;
        return val;
    }

    private static byte[] b64urlDecode(String segment) {
        if (segment == null || segment.isEmpty() || segment.length() > 8192) return null;
        try {
            return Base64.getUrlDecoder().decode(segment);
        } catch (IllegalArgumentException ignored) {
            return null;
        }
    }

    private static boolean isDangerousKid(String kid) {
        if (kid == null || kid.isEmpty()) return false;
        String low = kid.toLowerCase(Locale.ROOT);
        if (kid.contains("..") || kid.startsWith("/") || kid.startsWith("\\")) return true;
        return low.contains("'") || low.contains("\"") || low.contains(";")
                || low.contains("--") || low.contains("union ")
                || low.contains("/dev/null") || low.contains("/etc/");
    }

    private static boolean matchesWeakSecret(String alg, String signingInput, String sigB64) {
        String jcaAlg = HMAC_ALGS.get(alg);
        if (jcaAlg == null) return false;
        byte[] sigBytes = b64urlDecode(sigB64);
        if (sigBytes == null || sigBytes.length == 0) return false;
        String cacheKey = alg + ":" + sigB64 + ":" + signingInput.hashCode();
        Boolean cached = WEAK_CACHE.get(cacheKey);
        if (cached != null) return cached;

        byte[] data = signingInput.getBytes(StandardCharsets.US_ASCII);
        boolean matched = false;
        try {
            Mac mac = Mac.getInstance(jcaAlg);
            for (String secret : WEAK_JWT_SECRETS) {
                mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), jcaAlg));
                byte[] expected = mac.doFinal(data);
                if (MessageDigest.isEqual(expected, sigBytes)) {
                    matched = true;
                    break;
                }
            }
        } catch (Exception ignored) {
            return false;
        }
        if (WEAK_CACHE.size() >= MAX_CACHE_ENTRIES) {
            WEAK_CACHE.clear();
        }
        WEAK_CACHE.put(cacheKey, matched);
        return matched;
    }

    public static String extractJwtAlgorithm(String rawToken) {
        String token = extractJwtCandidate(rawToken);
        if (token == null) return null;
        int d1 = token.indexOf('.');
        if (d1 <= 0) return null;
        byte[] headerBytes = b64urlDecode(token.substring(0, d1));
        if (headerBytes == null) return null;
        try {
            Map<String, Object> header = Json.parseObject(new String(headerBytes, StandardCharsets.UTF_8));
            Object algRaw = header.get("alg");
            if (algRaw == null) return null;
            String alg = algRaw.toString().trim();
            return alg.isEmpty() ? null : alg;
        } catch (Exception ignored) {
            return null;
        }
    }

    public static Verdict classifyJwt(String rawToken, int status) {
        if (status < 200 || status >= 400) return null;
        String token = extractJwtCandidate(rawToken);
        if (token == null) return null;
        int d1 = token.indexOf('.');
        int d2 = token.indexOf('.', d1 + 1);
        String hB64 = token.substring(0, d1);
        String pB64 = token.substring(d1 + 1, d2);
        String sB64 = token.substring(d2 + 1);

        byte[] headerBytes = b64urlDecode(hB64);
        if (headerBytes == null) return null;
        Map<String, Object> header;
        try {
            header = Json.parseObject(new String(headerBytes, StandardCharsets.UTF_8));
        } catch (Exception ignored) {
            return null;
        }
        Object algRaw = header.get("alg");
        if (algRaw == null) return null;

        String alg = algRaw.toString().trim();
        String algLower = alg.toLowerCase(Locale.ROOT);
        String algUpper = alg.toUpperCase(Locale.ROOT);

        if ("none".equals(algLower)) {
            return new Verdict("exploit",
                    "Application accepted an unsigned JWT with alg='none'",
                    "JWT alg=" + alg + " (unsigned)");
        }
        if (sB64.isEmpty()) {
            return new Verdict("exploit",
                    "Application accepted an unsigned JWT with empty signature (alg=" + alg + ")",
                    "JWT alg=" + alg + " (empty signature)");
        }
        if (header.get("jwk") instanceof Map) {
            return new Verdict("exploit",
                    "Application accepted a JWT carrying an attacker-controlled 'jwk' header",
                    "JWT alg=" + alg + " (embedded jwk)");
        }
        for (String keyHdr : List.of("jku", "x5u")) {
            Object v = header.get(keyHdr);
            if (v instanceof String && !((String) v).trim().isEmpty()) {
                return new Verdict("exploit",
                        "Application accepted a JWT specifying a remote '" + keyHdr + "' key URL",
                        "JWT alg=" + alg + " (" + keyHdr + " header)");
            }
        }
        Object kidObj = header.get("kid");
        if (kidObj instanceof String && isDangerousKid((String) kidObj)) {
            return new Verdict("exploit",
                    "Application accepted a JWT with an injection payload in the 'kid' header",
                    "JWT alg=" + alg + " (unsafe kid)");
        }
        if (HMAC_ALGS.containsKey(algUpper) && matchesWeakSecret(algUpper, hB64 + "." + pB64, sB64)) {
            return new Verdict("vulnerable",
                    "Application accepted a " + algUpper + " JWT signed with a well-known weak secret",
                    "JWT alg=" + algUpper + " (weak HMAC secret)");
        }
        return null;
    }
}
