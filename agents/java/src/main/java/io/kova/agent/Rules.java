package io.kova.agent;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Canonical Kova rule definitions matching iast_agent/rules.py and docs/protocol.md.
 */
public final class Rules {
    public static final List<String> SEVERITY_ORDER = List.of("critical", "high", "medium", "low");
    public static final Map<String, Rule> ALL;

    static {
        Map<String, Rule> m = new LinkedHashMap<>();
        m.put("sql-injection", new Rule("SQL injection", 89, "critical", "Request input reaches an SQL query."));
        m.put("command-injection", new Rule("OS command injection", 78, "critical",
                "Request input reaches a shell command, or chooses the program to run."));
        m.put("argument-injection", new Rule("Argument injection", 88, "medium",
                "Request input adds options or arguments to a command."));
        m.put("path-traversal", new Rule("Path traversal", 22, "high",
                "Request input chooses a file, or climbs out of its folder."));
        m.put("ssrf", new Rule("Server-side request forgery", 918, "critical",
                "Request input chooses where the server connects to."));
        m.put("code-injection", new Rule("Code injection", 94, "critical",
                "Request input reaches dynamic expression or code execution."));
        m.put("ssti", new Rule("Server-side template injection", 1336, "critical",
                "Request input becomes part of a template's source."));
        m.put("insecure-deserialization", new Rule("Insecure deserialization", 502, "critical",
                "Request data is deserialized with an unsafe deserializer."));
        m.put("open-redirect", new Rule("Open redirect", 601, "medium",
                "Request input chooses where the browser is redirected."));
        m.put("reflected-xss", new Rule("Reflected cross-site scripting", 79, "high",
                "Request input with markup comes back unescaped in an HTML page."));
        m.put("weak-hash", new Rule("Weak hash", 328, "medium",
                "Request input is hashed with MD5 or SHA-1."));
        m.put("insecure-cookie", new Rule("Insecure cookie", 1004, "medium",
                "A cookie is set without HttpOnly, SameSite or Secure."));
        m.put("regex-injection", new Rule("Regular expression injection", 1333, "high",
                "Request input is used as a regular expression."));
        m.put("nosql-injection", new Rule("NoSQL injection", 943, "critical",
                "Request input adds operators or JavaScript to a MongoDB query."));
        m.put("ldap-injection", new Rule("LDAP injection", 90, "critical",
                "Request input changes an LDAP search filter, DN, or JNDI lookup."));
        m.put("xxe", new Rule("XML external entities", 611, "critical",
                "Request XML is parsed with external entities resolved, so it can read files or reach other hosts."));
        m.put("cors-misconfiguration", new Rule("CORS misconfiguration", 942, "high",
                "Access-Control-Allow-Origin reflects an untrusted origin or 'null' with credentials enabled."));
        m.put("insecure-jwt", new Rule("Insecure JWT", 347, "critical",
                "Application accepted an unsigned/alg:none JWT, untrusted key header, or weak HMAC signing secret."));
        ALL = Collections.unmodifiableMap(m);
    }

    private Rules() {}

    public static final class Rule {
        public final String title;
        public final int cwe;
        public final String severity;
        public final String summary;

        public Rule(String title, int cwe, String severity, String summary) {
            this.title = title;
            this.cwe = cwe;
            this.severity = severity;
            this.summary = summary;
        }
    }
}
