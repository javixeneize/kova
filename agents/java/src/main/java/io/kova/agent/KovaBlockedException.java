package io.kova.agent;

import java.util.Map;

/**
 * Thrown in RASP block mode right before an exploit reaches a dangerous sink.
 */
public class KovaBlockedException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    private final Map<String, Object> finding;
    private final int statusCode = 403;

    public KovaBlockedException(Map<String, Object> finding) {
        super(extractMessage(finding));
        this.finding = finding;
    }

    private static String extractMessage(Map<String, Object> finding) {
        if (finding == null) return "Blocked by Kova RASP";
        Object msg = finding.get("message");
        if (msg != null && !msg.toString().isEmpty()) {
            return msg.toString();
        }
        Object rule = finding.get("rule");
        return "Blocked by Kova (" + (rule == null ? "security-policy" : rule) + ")";
    }

    public Map<String, Object> getFinding() {
        return finding;
    }

    public int getStatusCode() {
        return statusCode;
    }
}
