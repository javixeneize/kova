"""The rules the agent reports. SARIF, the README and the dashboard take their names from here."""

from __future__ import annotations

from typing import Dict, NamedTuple


class Rule(NamedTuple):
    title: str
    cwe: int
    severity: str  # of every finding the rule raises, attack seen or not
    summary: str


RULES: Dict[str, Rule] = {
    "sql-injection": Rule("SQL injection", 89, "critical", "Request input reaches an SQL query."),
    "command-injection": Rule("OS command injection", 78, "critical",
                              "Request input reaches a shell command, or chooses the program to run."),
    "argument-injection": Rule("Argument injection", 88, "medium", "Request input adds options or arguments to a command."),
    "path-traversal": Rule("Path traversal", 22, "high", "Request input chooses a file, or climbs out of its folder."),
    "ssrf": Rule("Server-side request forgery", 918, "critical", "Request input chooses where the server connects to."),
    "code-injection": Rule("Code injection", 94, "critical", "Request input reaches eval or exec."),
    "ssti": Rule("Server-side template injection", 1336, "critical", "Request input becomes part of a template's source."),
    "insecure-deserialization": Rule("Insecure deserialization", 502, "critical", "Request data is unpickled."),
    "open-redirect": Rule("Open redirect", 601, "medium", "Request input chooses where the browser is redirected."),
    "reflected-xss": Rule("Reflected cross-site scripting", 79, "high",
                          "Request input with markup comes back unescaped in an HTML page."),
    "weak-hash": Rule("Weak hash", 328, "medium", "Request input is hashed with MD5 or SHA-1."),
    "insecure-cookie": Rule("Insecure cookie", 1004, "medium", "A cookie is set without HttpOnly, SameSite or Secure."),
    "regex-injection": Rule("Regular expression injection", 1333, "high", "Request input is used as a regular expression."),
    "nosql-injection": Rule("NoSQL injection", 943, "critical",
                            "Request input adds operators or JavaScript to a MongoDB query."),
    "ldap-injection": Rule("LDAP injection", 90, "critical",
                           "Request input changes an LDAP search filter or DN."),
    "xxe": Rule("XML external entities", 611, "critical",
                "Request XML is parsed with external entities resolved, so it can read files or reach other hosts."),
    "cors-misconfiguration": Rule("CORS misconfiguration", 942, "high",
                                  "Access-Control-Allow-Origin reflects an untrusted origin or 'null' with credentials enabled."),
    "insecure-jwt": Rule("Insecure JWT", 347, "critical",
                         "Application accepted an unsigned/alg:none JWT, untrusted key header, or weak HMAC signing secret."),
}
