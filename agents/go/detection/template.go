package detection

import (
	"regexp"
	"strings"
	"unicode"
)

const (
	TemplateSyntax = "syntax"
	TemplateText   = "text"
)

var templateSyntaxRE = regexp.MustCompile(
	`(?s)\{\{[-+]?\s*[^\s{}]+|\{%[-+]?\s*[A-Za-z_]|(?:\{\{|\{%|\{#).{1,256}?(?:\}\}|%\}|#\})`,
)

// TemplateRank returns severity ordering for SSTI verdicts.
func TemplateRank(verdict string) int {
	switch verdict {
	case TemplateText:
		return 1
	case TemplateSyntax:
		return 2
	default:
		return 0
	}
}

// TemplateHasMeta reports whether value introduces template delimiters/directives
// (Go text/template & html/template `{{...}}`, `{{- ... -}}`, Jinja `{%...%}`, `{#...#}`).
func TemplateHasMeta(value string) bool {
	return templateSyntaxRE.MatchString(value)
}

// ClassifyTemplate determines whether value injects template syntax or plain text into source.
func ClassifyTemplate(source, value string) string {
	if value == "" || !strings.Contains(source, value) {
		return ""
	}
	if TemplateHasMeta(value) {
		return TemplateSyntax
	}
	hasAlnum := false
	for _, r := range value {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			hasAlnum = true
			break
		}
	}
	if !hasAlnum {
		return ""
	}
	offset := 0
	for {
		rel := strings.Index(source[offset:], value)
		if rel < 0 {
			break
		}
		start := offset + rel
		end := start + len(value)
		if !isAlnumAt(source, start-1) && !isAlnumAt(source, end) {
			return TemplateText
		}
		offset = start + 1
	}
	return ""
}
