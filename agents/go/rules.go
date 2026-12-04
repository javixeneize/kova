package kova

// Rule defines canonical metadata for a Kova vulnerability class (matching spec/protocol).
type Rule struct {
	ID       string
	Title    string
	CWE      int
	Severity string
	Summary  string
}

// SeverityOrder lists severities from most severe to least severe.
var SeverityOrder = []string{"critical", "high", "medium", "low"}

// Rules maps rule IDs to canonical metadata.
var Rules = map[string]Rule{
	"sql-injection": {
		ID: "sql-injection", Title: "SQL injection", CWE: 89, Severity: "critical",
		Summary: "Request input reaches an SQL query.",
	},
	"nosql-injection": {
		ID: "nosql-injection", Title: "NoSQL injection", CWE: 943, Severity: "critical",
		Summary: "Request input adds operators or JavaScript to a MongoDB query.",
	},
	"ldap-injection": {
		ID: "ldap-injection", Title: "LDAP injection", CWE: 90, Severity: "critical",
		Summary: "Request input changes an LDAP search filter or DN.",
	},
	"command-injection": {
		ID: "command-injection", Title: "OS command injection", CWE: 78, Severity: "critical",
		Summary: "Request input reaches a shell command, or chooses the program to run.",
	},
	"argument-injection": {
		ID: "argument-injection", Title: "Argument injection", CWE: 88, Severity: "medium",
		Summary: "Request input adds options or arguments to a command.",
	},
	"path-traversal": {
		ID: "path-traversal", Title: "Path traversal", CWE: 22, Severity: "high",
		Summary: "Request input chooses a file, or climbs out of its folder.",
	},
	"ssrf": {
		ID: "ssrf", Title: "Server-side request forgery", CWE: 918, Severity: "critical",
		Summary: "Request input chooses where the server connects to.",
	},
	"code-injection": {
		ID: "code-injection", Title: "Code injection", CWE: 94, Severity: "critical",
		Summary: "Request input reaches dynamic code execution.",
	},
	"ssti": {
		ID: "ssti", Title: "Server-side template injection", CWE: 1336, Severity: "critical",
		Summary: "Request input becomes part of a template's source.",
	},
	"insecure-deserialization": {
		ID: "insecure-deserialization", Title: "Insecure deserialization", CWE: 502, Severity: "critical",
		Summary: "Untrusted request data is deserialized unsafely.",
	},
	"xxe": {
		ID: "xxe", Title: "XML external entities", CWE: 611, Severity: "critical",
		Summary: "Request XML is parsed with external entities enabled.",
	},
	"regex-injection": {
		ID: "regex-injection", Title: "Regular expression injection", CWE: 1333, Severity: "high",
		Summary: "Request input is compiled as a regular expression.",
	},
	"reflected-xss": {
		ID: "reflected-xss", Title: "Reflected cross-site scripting", CWE: 79, Severity: "high",
		Summary: "Request input with markup comes back unescaped in an HTML page.",
	},
	"open-redirect": {
		ID: "open-redirect", Title: "Open redirect", CWE: 601, Severity: "medium",
		Summary: "Request input chooses where the browser is redirected.",
	},
	"weak-hash": {
		ID: "weak-hash", Title: "Weak hash", CWE: 328, Severity: "medium",
		Summary: "Request input is hashed with MD5 or SHA-1.",
	},
	"insecure-cookie": {
		ID: "insecure-cookie", Title: "Insecure cookie", CWE: 1004, Severity: "medium",
		Summary: "A cookie is set without HttpOnly, SameSite or Secure.",
	},
	"cors-misconfiguration": {
		ID: "cors-misconfiguration", Title: "CORS misconfiguration", CWE: 942, Severity: "high",
		Summary: "Access-Control-Allow-Origin reflects an untrusted origin or 'null' with credentials enabled.",
	},
	"insecure-jwt": {
		ID: "insecure-jwt", Title: "Insecure JWT", CWE: 347, Severity: "critical",
		Summary: "Application accepted an unsigned/alg:none JWT, untrusted key header, or weak HMAC signing secret.",
	},
}
