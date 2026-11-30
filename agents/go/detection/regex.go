package detection

import (
	"strconv"
	"strings"
	"unicode"
)

const (
	RegexNested  = "nested"
	RegexPattern = "pattern"
)

// RegexRank returns severity ordering for regex injection verdicts.
func RegexRank(verdict string) int {
	switch verdict {
	case RegexPattern:
		return 1
	case RegexNested:
		return 2
	default:
		return 0
	}
}

// ClassifyRegex reports RegexNested for patterns with nested quantifiers or overlapping
// repeated alternations, RegexPattern for benign user-controlled patterns, or "" if unrelated.
func ClassifyRegex(pattern, value string) string {
	if value == "" || !strings.Contains(pattern, value) {
		return ""
	}
	if HasNestedQuantifier(value) {
		return RegexNested
	}
	return RegexPattern
}

func readBraceQuantifier(text string, pos int) (bool, int) {
	end := strings.IndexByte(text[pos+1:], '}')
	if end < 0 {
		return false, pos + 1
	}
	endPos := pos + 1 + end
	body := text[pos+1 : endPos]
	if !strings.Contains(body, ",") {
		if n, err := strconv.Atoi(body); err == nil && isAllDigits(body) {
			return n > 1, endPos + 1
		}
		return false, pos + 1
	}
	low, high, _ := strings.Cut(body, ",")
	if (low != "" && !isAllDigits(low)) || (high != "" && !isAllDigits(high)) {
		return false, pos + 1
	}
	if low == "" && high == "" {
		return false, pos + 1
	}
	if high == "" {
		return true, endPos + 1
	}
	hi, err := strconv.Atoi(high)
	if err != nil {
		return false, pos + 1
	}
	return hi > 1, endPos + 1
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

const (
	catAlpha = 1 << iota
	catDigit
	catUnder
	catSpace
	catOther
	catAll = catAlpha | catDigit | catUnder | catSpace | catOther
)

func escapeCats(code byte) int {
	switch code {
	case 'w':
		return catAlpha | catDigit | catUnder
	case 'W':
		return catSpace | catOther
	case 'd':
		return catDigit
	case 'D':
		return catAlpha | catUnder | catSpace | catOther
	case 's':
		return catSpace
	case 'S':
		return catAlpha | catDigit | catUnder | catOther
	default:
		return 0
	}
}

func charCat(c byte) int {
	r := rune(c)
	switch {
	case unicode.IsDigit(r):
		return catDigit
	case unicode.IsLetter(r):
		return catAlpha
	case c == '_':
		return catUnder
	case unicode.IsSpace(r):
		return catSpace
	default:
		return catOther
	}
}

func branchHead(branch string) (exact byte, hasExact bool, broad int) {
	if strings.HasPrefix(branch, ".") {
		return 0, false, catAll
	}
	if strings.HasPrefix(branch, "\\") && len(branch) >= 2 {
		code := branch[1]
		if bc := escapeCats(code); bc != 0 {
			return 0, false, bc
		}
		return code, true, 0
	}
	if strings.HasPrefix(branch, "[") {
		if end := strings.IndexByte(branch[1:], ']'); end >= 0 {
			inner := branch[1 : 1+end]
			negated := strings.HasPrefix(inner, "^")
			if negated {
				inner = inner[1:]
			}
			cats := 0
			for i := 0; i < len(inner); {
				if inner[i] == '\\' && i+1 < len(inner) {
					code := inner[i+1]
					if bc := escapeCats(code); bc != 0 {
						cats |= bc
					} else {
						cats |= charCat(code)
					}
					i += 2
				} else if i+2 < len(inner) && inner[i+1] == '-' {
					lo, hi := inner[i], inner[i+2]
					if isASCIIDigit(lo) || isASCIIDigit(hi) {
						cats |= catDigit
					}
					if unicode.IsLetter(rune(lo)) || unicode.IsLetter(rune(hi)) {
						cats |= catAlpha
					}
					if lo == '_' || hi == '_' || (lo <= '_' && '_' <= hi) {
						cats |= catUnder
					}
					if !(isAlphaNum(lo) && isAlphaNum(hi)) {
						cats |= catOther
					}
					i += 3
				} else {
					cats |= charCat(inner[i])
					i++
				}
			}
			if negated {
				if cats != 0 {
					cats = catAll &^ cats
				} else {
					cats = catAll
				}
			}
			if cats == 0 {
				cats = catAll
			}
			return 0, false, cats
		}
	}
	return branch[0], true, 0
}

func alternationOverlaps(groupBody string) bool {
	body := groupBody
	if strings.HasPrefix(body, "?:") || strings.HasPrefix(body, "?>") {
		body = body[2:]
	} else if strings.HasPrefix(body, "?P<") {
		if gt := strings.IndexByte(body, '>'); gt >= 0 {
			body = body[gt+1:]
		}
	}
	var branches []string
	depth := 0
	inClass := false
	start := 0
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c == '\\' {
			i++
			continue
		}
		if inClass {
			if c == ']' {
				inClass = false
			}
			continue
		}
		switch c {
		case '[':
			inClass = true
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case '|':
			if depth == 0 {
				branches = append(branches, body[start:i])
				start = i + 1
			}
		}
	}
	if len(branches) == 0 {
		return false
	}
	branches = append(branches, body[start:])

	seenExact := make(map[byte]bool)
	seenExactCats := 0
	seenBroad := 0
	for _, b := range branches {
		if b == "" {
			return true
		}
		ex, hasEx, broad := branchHead(b)
		if broad != 0 {
			if (broad&seenBroad) != 0 || (broad&seenExactCats) != 0 {
				return true
			}
			seenBroad |= broad
		} else if hasEx {
			cat := charCat(ex)
			if seenExact[ex] || (cat&seenBroad) != 0 {
				return true
			}
			seenExact[ex] = true
			seenExactCats |= cat
		}
	}
	return false
}

// HasNestedQuantifier runs an O(N) check for nested repeating quantifiers or overlapping
// repeated alternations (e.g. `(a+)+`, `(a+){50}`, `(\w|a)+`).
func HasNestedQuantifier(pattern string) bool {
	type frame struct {
		inner     bool
		bodyStart int
	}
	var stack []frame
	inClass := false
	n := len(pattern)

	for i := 0; i < n; {
		c := pattern[i]
		if c == '\\' {
			i += 2
			continue
		}
		if inClass {
			if c == ']' {
				inClass = false
			}
			i++
			continue
		}
		if c == '[' {
			inClass = true
			i++
			if i < n && pattern[i] == '^' {
				i++
			}
			if i < n && pattern[i] == ']' {
				i++
			}
			continue
		}
		if c == '(' {
			if i+2 < n && pattern[i+1:i+3] == "?#" {
				if closeIdx := strings.IndexByte(pattern[i+3:], ')'); closeIdx >= 0 {
					i = i + 3 + closeIdx + 1
				} else {
					i = n
				}
				continue
			}
			stack = append(stack, frame{inner: false, bodyStart: i + 1})
			i++
			continue
		}
		if c == ')' {
			var f frame
			if len(stack) > 0 {
				f = stack[len(stack)-1]
				stack = stack[:len(stack)-1]
			} else {
				f = frame{bodyStart: i}
			}
			bodyEnd := i
			i++
			j := i
			for j < n && isASCIIOrSpace(pattern[j]) {
				j++
			}
			repeating := false
			if j < n {
				if pattern[j] == '+' || pattern[j] == '*' {
					repeating = true
					i = j + 1
				} else if pattern[j] == '{' {
					rep, nextI := readBraceQuantifier(pattern, j)
					if rep {
						repeating = true
						i = nextI
					}
				}
			}
			if repeating {
				if f.inner || alternationOverlaps(pattern[f.bodyStart:bodyEnd]) {
					return true
				}
				if len(stack) > 0 {
					stack[len(stack)-1].inner = true
				}
			} else if f.inner && len(stack) > 0 {
				stack[len(stack)-1].inner = true
			}
			continue
		}
		if c == '+' || c == '*' {
			if len(stack) > 0 {
				stack[len(stack)-1].inner = true
			}
			i++
			continue
		}
		if c == '{' {
			rep, nextI := readBraceQuantifier(pattern, i)
			if rep && len(stack) > 0 {
				stack[len(stack)-1].inner = true
			}
			i = nextI
			continue
		}
		i++
	}
	return false
}
