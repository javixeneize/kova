package kova

import (
	"regexp"
	"strings"
)

var (
	sensitiveParamNames = []string{
		"password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
		"access_token", "refresh_token", "auth", "authorization", "private_key",
		"session", "jwt", "credential", "credit_card", "cvv", "ssn",
	}
	sensitiveHeaders = map[string]bool{
		"authorization":       true,
		"proxy-authorization": true,
		"x-api-key":           true,
		"x-auth-token":        true,
		"x-access-token":      true,
		"cookie":              true,
		"set-cookie":          true,
	}
	inlineAuthRe = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{4,}`)
)

// IsSensitiveSource reports whether a request source carries credentials or cookies that must be redacted.
func IsSensitiveSource(s Source) bool {
	if strings.EqualFold(s.Origin, "cookie") {
		return true
	}
	lname := strings.ToLower(strings.TrimSpace(s.Name))
	if strings.EqualFold(s.Origin, "header") && sensitiveHeaders[lname] {
		return true
	}
	for _, marker := range sensitiveParamNames {
		if strings.Contains(lname, marker) {
			return true
		}
	}
	return false
}

// ScrubSecrets redacts cookies, sensitive headers/parameters, and inline Bearer/Basic credentials
// before sink evidence leaves the process.
func ScrubSecrets(rc *RequestContext, text string) string {
	if text == "" {
		return text
	}
	out := text
	if rc != nil {
		for _, s := range rc.Sources() {
			if len(s.Value) < 3 || !IsSensitiveSource(s) {
				continue
			}
			if strings.Contains(out, s.Value) {
				out = strings.ReplaceAll(out, s.Value, "<redacted>")
			}
			if strings.EqualFold(s.Origin, "header") && strings.Contains(s.Value, " ") {
				_, cred, _ := strings.Cut(s.Value, " ")
				cred = strings.TrimSpace(cred)
				if len(cred) >= 4 && strings.Contains(out, cred) {
					out = strings.ReplaceAll(out, cred, "<redacted>")
				}
			}
		}
	}
	return inlineAuthRe.ReplaceAllString(out, "$1 <redacted>")
}
