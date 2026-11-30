package io.kova.agent.scrub;

import io.kova.agent.context.RequestContext;
import io.kova.agent.context.Source;

import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Redacts sensitive cookies, headers, parameter values, and inline Bearer/Basic tokens.
 */
public final class SecretScrubber {
    private static final Set<String> SENSITIVE_HEADERS = Set.of(
            "authorization", "proxy-authorization", "x-api-key", "x-auth-token",
            "x-access-token", "x-csrf-token", "api-key", "x-secret-key", "x-amz-security-token"
    );

    private static final String[] SENSITIVE_PARAM_WORDS = {
            "password", "passwd", "secret", "token", "api_key", "apikey", "private_key"
    };

    private static final Pattern INLINE_AUTH_RE =
            Pattern.compile("(?i)\\b(Bearer|Basic)\\s+[A-Za-z0-9._~+/=-]{8,}");

    private SecretScrubber() {}

    public static boolean isSensitiveSource(Source source) {
        if (source == null) return false;
        if ("cookie".equals(source.origin)) return true;
        String name = source.name == null ? "" : source.name.toLowerCase(Locale.ROOT);
        if ("header".equals(source.origin) && SENSITIVE_HEADERS.contains(name)) return true;
        for (String word : SENSITIVE_PARAM_WORDS) {
            if (name.contains(word)) return true;
        }
        return false;
    }

    public static String scrubSecrets(RequestContext ctx, String sinkValue) {
        if (sinkValue == null || sinkValue.isEmpty()) return sinkValue == null ? "" : sinkValue;
        String out = sinkValue;
        if (ctx != null) {
            List<Source> sources = ctx.getSources();
            for (Source s : sources) {
                if (s == null || s.value == null || s.value.length() < 4 || !isSensitiveSource(s)) continue;
                if (out.contains(s.value)) {
                    out = out.replace(s.value, "<redacted>");
                }
                if ("header".equals(s.origin) && s.value.contains(" ")) {
                    int idx = s.value.indexOf(' ');
                    String cred = s.value.substring(idx + 1).trim();
                    if (cred.length() >= 4 && out.contains(cred)) {
                        out = out.replace(cred, "<redacted>");
                    }
                }
            }
        }
        return INLINE_AUTH_RE.matcher(out).replaceAll("$1 <redacted>");
    }
}
