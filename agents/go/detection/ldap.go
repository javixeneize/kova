package detection

import (
	"regexp"
	"strings"
)

const (
	LDAPStructure = "structure"
	LDAPWildcard  = "wildcard"
	LDAPValue     = "value"
	LDAPAttribute = "attribute"
)

type LDAPToken struct {
	Kind  string // open, close, op, attr, cmp, value, other (filters); type, value (DNs)
	Start int
	End   int
}

var (
	ldapCmpRE = regexp.MustCompile(`~=|>=|<=|:=|=`)
)

// LDAPRank returns severity ordering for LDAP filter/DN verdicts.
func LDAPRank(verdict string) int {
	switch verdict {
	case LDAPAttribute:
		return 1
	case LDAPValue:
		return 2
	case LDAPWildcard:
		return 3
	case LDAPStructure:
		return 4
	default:
		return 0
	}
}

// LDAPHasMeta reports whether value contains LDAP filter or DN metacharacters.
func LDAPHasMeta(value string) bool {
	return strings.ContainsAny(value, "()*\\&|!=,+;\"<>\x00")
}

func ldapEscaped(text string, i int) bool {
	bs := 0
	for i-1-bs >= 0 && text[i-1-bs] == '\\' {
		bs++
	}
	return bs%2 == 1
}

// IsBrokenLDAPFilter reports whether an LDAP filter has unbalanced parentheses.
func IsBrokenLDAPFilter(text string) bool {
	depth := 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		if (c == '(' || c == ')') && !ldapEscaped(text, i) {
			if c == '(' {
				depth++
			} else {
				depth--
				if depth < 0 {
					return true
				}
			}
		}
	}
	return depth != 0
}

// TokenizeLDAPFilter lexes an RFC 4515 LDAP search filter.
func TokenizeLDAPFilter(text string) []LDAPToken {
	var tokens []LDAPToken
	i, n := 0, len(text)
	for i < n {
		c := text[i]
		switch {
		case c == '(':
			tokens = append(tokens, LDAPToken{Kind: "open", Start: i, End: i + 1})
			i++
		case c == ')':
			tokens = append(tokens, LDAPToken{Kind: "close", Start: i, End: i + 1})
			i++
		case (c == '&' || c == '|' || c == '!') && len(tokens) > 0 && tokens[len(tokens)-1].Kind == "open":
			tokens = append(tokens, LDAPToken{Kind: "op", Start: i, End: i + 1})
			i++
		case isASCIIOrSpace(c):
			i++
		default:
			j := i
			for j < n && text[j] != '(' && text[j] != ')' {
				j++
			}
			loc := ldapCmpRE.FindStringIndex(text[i:j])
			if loc == nil {
				tokens = append(tokens, LDAPToken{Kind: "other", Start: i, End: j})
			} else {
				cmpStart := i + loc[0]
				cmpEnd := i + loc[1]
				tokens = append(tokens, LDAPToken{Kind: "attr", Start: i, End: cmpStart})
				tokens = append(tokens, LDAPToken{Kind: "cmp", Start: cmpStart, End: cmpEnd})
				if cmpEnd < j {
					tokens = append(tokens, LDAPToken{Kind: "value", Start: cmpEnd, End: j})
				}
			}
			i = j
		}
	}
	return tokens
}

// TokenizeLDAPDN splits an RFC 4514 Distinguished Name into type/value tokens.
func TokenizeLDAPDN(dn string) []LDAPToken {
	var tokens []LDAPToken
	start, n := 0, len(dn)
	for i := 0; i <= n; i++ {
		if i == n || ((dn[i] == ',' || dn[i] == '+' || dn[i] == ';') && !ldapEscaped(dn, i)) {
			eq := strings.IndexByte(dn[start:i], '=')
			if eq < 0 {
				tokens = append(tokens, LDAPToken{Kind: "value", Start: start, End: i})
			} else {
				eqPos := start + eq
				tokens = append(tokens, LDAPToken{Kind: "type", Start: start, End: eqPos})
				tokens = append(tokens, LDAPToken{Kind: "value", Start: eqPos + 1, End: i})
			}
			start = i + 1
		}
	}
	return tokens
}

// ClassifyLDAPFilter determines how value sits in an RFC 4515 search filter.
func ClassifyLDAPFilter(text, value string, tokens []LDAPToken) string {
	if tokens == nil {
		tokens = TokenizeLDAPFilter(text)
	}
	return classifyLDAP(text, value, tokens, classifyLDAPFilterSpan)
}

// ClassifyLDAPDN determines how value sits in an RFC 4514 Distinguished Name.
func ClassifyLDAPDN(dn, value string, tokens []LDAPToken) string {
	if tokens == nil {
		tokens = TokenizeLDAPDN(dn)
	}
	return classifyLDAP(dn, value, tokens, classifyLDAPDMSpan)
}

func classifyLDAP(text, value string, tokens []LDAPToken, spanFn func(string, []LDAPToken, int, int) string) string {
	if value == "" || !strings.Contains(text, value) {
		return ""
	}
	worst := ""
	offset := 0
	for {
		rel := strings.Index(text[offset:], value)
		if rel < 0 {
			break
		}
		start := offset + rel
		v := spanFn(text, tokens, start, start+len(value))
		if LDAPRank(v) > LDAPRank(worst) {
			worst = v
			if worst == LDAPStructure {
				break
			}
		}
		offset = start + 1
	}
	return worst
}

func ldapWordContinues(text string, tok LDAPToken, i int) bool {
	return i >= tok.Start && i < tok.End && isAlnumAt(text, i)
}

func classifyLDAPFilterSpan(text string, tokens []LDAPToken, s, e int) string {
	var hit []LDAPToken
	for _, t := range tokens {
		if t.Start < e && t.End > s {
			hit = append(hit, t)
		}
	}
	if len(hit) == 0 {
		return ""
	}
	if len(hit) == 1 {
		tok := hit[0]
		if tok.Kind == "value" {
			if ldapWordContinues(text, tok, s-1) || ldapWordContinues(text, tok, e) {
				return ""
			}
			if strings.Contains(text[s:e], "*") {
				return LDAPWildcard
			}
			return LDAPValue
		}
		if tok.Kind == "attr" {
			if strings.TrimSpace(text[tok.Start:tok.End]) == strings.TrimSpace(text[s:e]) {
				return LDAPAttribute
			}
			return ""
		}
	}
	return LDAPStructure
}

func classifyLDAPDMSpan(dn string, tokens []LDAPToken, s, e int) string {
	for i := s; i < e; i++ {
		if strings.IndexByte(",+;\"<>\x00", dn[i]) >= 0 && !ldapEscaped(dn, i) {
			return LDAPStructure
		}
	}
	val := dn[s:e]
	trailing := len(val) - len(strings.TrimRight(val, "\\"))
	if trailing%2 == 1 && e < len(dn) && strings.IndexByte(",+;", dn[e]) >= 0 {
		return LDAPStructure
	}
	var hit []LDAPToken
	for _, t := range tokens {
		if t.Start < e && t.End > s {
			hit = append(hit, t)
		}
	}
	if len(hit) != 1 {
		return LDAPStructure
	}
	tok := hit[0]
	if tok.Kind == "type" {
		if s == tok.Start && e == tok.End {
			return LDAPAttribute
		}
		return ""
	}
	if ldapWordContinues(dn, tok, s-1) || ldapWordContinues(dn, tok, e) {
		return ""
	}
	return LDAPValue
}
