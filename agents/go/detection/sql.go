package detection

import (
	"strings"
	"unicode"
)

const (
	SQLStructure  = "structure"
	SQLLiteral    = "literal"
	SQLNumber     = "number"
	SQLIdentifier = "identifier"

	DialectSQLite     = "sqlite"
	DialectMySQL      = "mysql"
	DialectPostgres   = "postgres"
	DialectJavaScript = "javascript"
)

// SQLToken represents a lexical token within a SQL (or MongoDB $where JS) statement.
type SQLToken struct {
	Kind  string // string, quoted, open, comment, number, param, word, op, punct, other
	Start int
	End   int
}

// SQLRank returns severity ordering for SQL verdicts.
func SQLRank(verdict string) int {
	switch verdict {
	case SQLIdentifier:
		return 1
	case SQLNumber:
		return 2
	case SQLLiteral:
		return 3
	case SQLStructure:
		return 4
	default:
		return 0
	}
}

// SQLHasMeta reports whether value contains syntax-altering metacharacters for dialect.
func SQLHasMeta(value, dialect string) bool {
	var meta string
	switch dialect {
	case DialectMySQL:
		meta = "'\"`;#-/*\\"
	case DialectPostgres:
		meta = "'\";-/*$\\"
	case DialectJavaScript:
		meta = "'\"`;\\/(){}|&+"
	default:
		meta = "'\"`;#-/*"
	}
	return strings.ContainsAny(value, meta)
}

// SQLIsBroken reports whether statement leaves a string/identifier literal or block comment unclosed.
func SQLIsBroken(statement string, tokens []SQLToken) bool {
	for _, tok := range tokens {
		if tok.Kind == "open" {
			return true
		}
		if tok.Kind == "comment" && strings.HasPrefix(statement[tok.Start:], "/*") {
			text := statement[tok.Start:tok.End]
			if len(text) < 4 || !strings.HasSuffix(text, "*/") {
				return true
			}
		}
	}
	return false
}

// TokenizeSQL lexes statement according to dialect rules (sqlite, mysql, postgres, javascript).
func TokenizeSQL(statement, dialect string) []SQLToken {
	if dialect == "" {
		dialect = DialectSQLite
	}
	var tokens []SQLToken
	n := len(statement)
	i := 0

	for i < n {
		c := statement[i]

		// Whitespace
		if isASCIIOrSpace(c) {
			i++
			continue
		}

		// Comments
		if tok, next, ok := scanSQLComment(statement, i, dialect); ok {
			tokens = append(tokens, tok)
			i = next
			continue
		}

		// PostgreSQL dollar-quoted string ($tag$...$tag$)
		if dialect == DialectPostgres && c == '$' {
			if tok, next, ok := scanPGDollarString(statement, i); ok {
				tokens = append(tokens, tok)
				i = next
				continue
			}
		}

		// Prefixed strings (E'...', N'...', B'...', X'...', U&'...', U&"...", _utf8'...')
		if tok, next, ok := scanPrefixedQuote(statement, i, dialect); ok {
			tokens = append(tokens, tok)
			i = next
			continue
		}

		// Direct quoted strings / identifiers
		if c == '\'' || c == '"' || c == '`' {
			tok, next := scanQuoted(statement, i, i, dialect)
			tokens = append(tokens, tok)
			i = next
			continue
		}

		// Numbers
		if isASCIIDigit(c) || (c == '.' && i+1 < n && isASCIIDigit(statement[i+1])) {
			next := scanSQLNumber(statement, i)
			tokens = append(tokens, SQLToken{Kind: "number", Start: i, End: next})
			i = next
			continue
		}

		// Bind parameters (?, ?1, $1, %s, %(name)s, :name, @name — NOT MySQL @@sysvar)
		if tok, next, ok := scanSQLParam(statement, i, dialect); ok {
			tokens = append(tokens, tok)
			i = next
			continue
		}

		// Words / Identifiers
		if isWordStart(c, dialect) {
			next := i + 1
			for next < n && isWordCont(statement[next], dialect) {
				next++
			}
			tokens = append(tokens, SQLToken{Kind: "word", Start: i, End: next})
			i = next
			continue
		}

		// Operators
		if next, ok := scanSQLOp(statement, i, dialect); ok {
			tokens = append(tokens, SQLToken{Kind: "op", Start: i, End: next})
			i = next
			continue
		}

		// Punctuation
		if strings.IndexByte("(),;.[]{}", c) >= 0 {
			tokens = append(tokens, SQLToken{Kind: "punct", Start: i, End: i + 1})
			i++
			continue
		}

		tokens = append(tokens, SQLToken{Kind: "other", Start: i, End: i + 1})
		i++
	}
	return tokens
}

func scanSQLComment(s string, i int, dialect string) (SQLToken, int, bool) {
	n := len(s)
	// /* ... */
	if i+1 < n && s[i] == '/' && s[i+1] == '*' {
		end := strings.Index(s[i+2:], "*/")
		if end < 0 {
			return SQLToken{Kind: "comment", Start: i, End: n}, n, true
		}
		stop := i + 2 + end + 2
		return SQLToken{Kind: "comment", Start: i, End: stop}, stop, true
	}
	// // ... (JavaScript)
	if dialect == DialectJavaScript && i+1 < n && s[i] == '/' && s[i+1] == '/' {
		end := strings.IndexByte(s[i+2:], '\n')
		stop := n
		if end >= 0 {
			stop = i + 2 + end
		}
		return SQLToken{Kind: "comment", Start: i, End: stop}, stop, true
	}
	// -- ... (MySQL requires space or EOF after --)
	if dialect != DialectJavaScript && i+1 < n && s[i] == '-' && s[i+1] == '-' {
		if dialect != DialectMySQL || i+2 == n || isASCIIOrSpace(s[i+2]) {
			end := strings.IndexByte(s[i+2:], '\n')
			stop := n
			if end >= 0 {
				stop = i + 2 + end
			}
			return SQLToken{Kind: "comment", Start: i, End: stop}, stop, true
		}
	}
	// # ... (SQLite, MySQL)
	if (dialect == DialectSQLite || dialect == DialectMySQL) && s[i] == '#' {
		end := strings.IndexByte(s[i+1:], '\n')
		stop := n
		if end >= 0 {
			stop = i + 1 + end
		}
		return SQLToken{Kind: "comment", Start: i, End: stop}, stop, true
	}
	return SQLToken{}, i, false
}

func scanPGDollarString(s string, i int) (SQLToken, int, bool) {
	n := len(s)
	j := i + 1
	if j < n && s[j] != '$' {
		if !isAlphaOrUnderscore(s[j]) {
			return SQLToken{}, i, false
		}
		j++
		for j < n && (isAlphaNum(s[j]) || s[j] == '_') {
			j++
		}
	}
	if j >= n || s[j] != '$' {
		return SQLToken{}, i, false
	}
	tag := s[i : j+1] // e.g. "$$" or "$tag$"
	closeIdx := strings.Index(s[j+1:], tag)
	if closeIdx < 0 {
		return SQLToken{Kind: "open", Start: i, End: n}, n, true
	}
	stop := j + 1 + closeIdx + len(tag)
	return SQLToken{Kind: "string", Start: i, End: stop}, stop, true
}

func scanPrefixedQuote(s string, i int, dialect string) (SQLToken, int, bool) {
	n := len(s)
	if dialect == DialectJavaScript {
		return SQLToken{}, i, false
	}
	c := s[i]
	// Single-char prefix: n/N/e/E/b/B/x/X followed by '
	if i+1 < n && s[i+1] == '\'' {
		switch c {
		case 'n', 'N', 'b', 'B', 'x', 'X':
			tok, next := scanQuoted(s, i, i+1, dialect)
			return tok, next, true
		case 'e', 'E':
			if dialect == DialectSQLite || dialect == DialectPostgres {
				tok, next := scanQuoted(s, i, i+1, dialect)
				return tok, next, true
			}
		}
	}
	// Postgres U&'...' or U&"..."
	if dialect == DialectPostgres && i+2 < n && (c == 'u' || c == 'U') && s[i+1] == '&' && (s[i+2] == '\'' || s[i+2] == '"') {
		tok, next := scanQuoted(s, i, i+2, dialect)
		return tok, next, true
	}
	// MySQL _charset'...'
	if dialect == DialectMySQL && c == '_' {
		j := i + 1
		for j < n && isAlphaNum(s[j]) {
			j++
		}
		if j > i+1 && j < n && s[j] == '\'' {
			tok, next := scanQuoted(s, i, j, dialect)
			return tok, next, true
		}
	}
	return SQLToken{}, i, false
}

func scanQuoted(s string, tokStart, quotePos int, dialect string) (SQLToken, int) {
	n := len(s)
	q := s[quotePos]

	kind := "string"
	if dialect == DialectSQLite && (q == '"' || q == '`') {
		kind = "quoted"
	} else if dialect == DialectMySQL && q == '`' {
		kind = "quoted"
	} else if dialect == DialectPostgres && q == '"' {
		kind = "quoted"
	}

	backslashEsc := false
	switch dialect {
	case DialectJavaScript:
		backslashEsc = true
	case DialectMySQL:
		backslashEsc = q != '`'
	case DialectPostgres:
		backslashEsc = q == '\'' && quotePos > tokStart && (s[tokStart] == 'e' || s[tokStart] == 'E')
	}

	j := quotePos + 1
	for j < n {
		ch := s[j]
		if dialect == DialectJavaScript && (q == '\'' || q == '"') && ch == '\n' {
			return SQLToken{Kind: "open", Start: tokStart, End: n}, n
		}
		if backslashEsc && ch == '\\' {
			if j+1 < n {
				j += 2
				continue
			}
			return SQLToken{Kind: "open", Start: tokStart, End: n}, n
		}
		if ch == q {
			// Doubled quote escape in SQL ('', "", ``)
			if dialect != DialectJavaScript && j+1 < n && s[j+1] == q {
				j += 2
				continue
			}
			return SQLToken{Kind: kind, Start: tokStart, End: j + 1}, j + 1
		}
		j++
	}
	return SQLToken{Kind: "open", Start: tokStart, End: n}, n
}

func scanSQLNumber(s string, i int) int {
	n := len(s)
	if i+2 < n && s[i] == '0' && (s[i+1] == 'x' || s[i+1] == 'X') && isHexDigit(s[i+2]) {
		j := i + 2
		for j < n && isHexDigit(s[j]) {
			j++
		}
		return j
	}
	j := i
	for j < n && isASCIIDigit(s[j]) {
		j++
	}
	if j < n && s[j] == '.' {
		j++
		for j < n && isASCIIDigit(s[j]) {
			j++
		}
	}
	if j < n && (s[j] == 'e' || s[j] == 'E') {
		k := j + 1
		if k < n && (s[k] == '+' || s[k] == '-') {
			k++
		}
		if k < n && isASCIIDigit(s[k]) {
			j = k + 1
			for j < n && isASCIIDigit(s[j]) {
				j++
			}
		}
	}
	return j
}

func scanSQLParam(s string, i int, dialect string) (SQLToken, int, bool) {
	if dialect == DialectJavaScript {
		return SQLToken{}, i, false
	}
	n := len(s)
	c := s[i]

	// ? or ?123
	if c == '?' && (dialect == DialectSQLite || dialect == DialectMySQL) {
		j := i + 1
		if dialect == DialectSQLite {
			for j < n && isASCIIDigit(s[j]) {
				j++
			}
		}
		return SQLToken{Kind: "param", Start: i, End: j}, j, true
	}

	// $1 (Postgres, SQLite)
	if c == '$' && (dialect == DialectPostgres || dialect == DialectSQLite) && i+1 < n && isASCIIDigit(s[i+1]) {
		j := i + 1
		for j < n && isASCIIDigit(s[j]) {
			j++
		}
		return SQLToken{Kind: "param", Start: i, End: j}, j, true
	}

	// %s, %(name)s (Python/MySQL/Postgres style)
	if c == '%' && i+1 < n {
		if s[i+1] == 's' || (dialect == DialectPostgres && (s[i+1] == 'b' || s[i+1] == 't')) {
			return SQLToken{Kind: "param", Start: i, End: i + 2}, i + 2, true
		}
		if s[i+1] == '(' {
			closeIdx := strings.IndexByte(s[i+2:], ')')
			if closeIdx > 0 {
				after := i + 2 + closeIdx + 1
				if after < n && (s[after] == 's' || (dialect == DialectPostgres && (s[after] == 'b' || s[after] == 't'))) {
					inner := s[i+2 : i+2+closeIdx]
					if !strings.ContainsAny(inner, " \t\r\n") {
						return SQLToken{Kind: "param", Start: i, End: after + 1}, after + 1, true
					}
				}
			}
		}
	}

	// :name / @name (SQLite), single-@ @name (MySQL — NOT @@sysvar!)
	if c == ':' && dialect == DialectSQLite && i+1 < n && isAlphaOrUnderscore(s[i+1]) {
		j := i + 2
		for j < n && (isAlphaNum(s[j]) || s[j] == '_') {
			j++
		}
		return SQLToken{Kind: "param", Start: i, End: j}, j, true
	}
	if c == '@' && (dialect == DialectSQLite || dialect == DialectMySQL) {
		if dialect == DialectMySQL && ((i > 0 && s[i-1] == '@') || (i+1 < n && s[i+1] == '@')) {
			return SQLToken{}, i, false
		}
		if i+1 < n && isAlphaOrUnderscore(s[i+1]) {
			j := i + 2
			for j < n && (isAlphaNum(s[j]) || s[j] == '_' || (dialect == DialectMySQL && (s[j] == '.' || s[j] == '$'))) {
				j++
			}
			return SQLToken{Kind: "param", Start: i, End: j}, j, true
		}
	}
	return SQLToken{}, i, false
}

func scanSQLOp(s string, i int, dialect string) (int, bool) {
	rem := s[i:]
	var multi []string
	switch dialect {
	case DialectJavaScript:
		multi = []string{"===", "!==", "==", "!=", "<=", ">=", "&&", "||", "=>", "++", "--"}
	case DialectMySQL:
		multi = []string{"<=>", "->>", "->", ":=", "&&", "<>", "<=", ">=", "!=", "||", "<<", ">>"}
	case DialectPostgres:
		multi = []string{"::", "->>", "->", "#>>", "#>", "@>", "<@", "<>", "<=", ">=", "!=", "||", "<<", ">>"}
	default:
		multi = []string{"<>", "<=", ">=", "!=", "==", "||", "::", "<<", ">>"}
	}
	for _, op := range multi {
		if strings.HasPrefix(rem, op) {
			return i + len(op), true
		}
	}
	singles := "-+*/%=<>!~&|^"
	if dialect == DialectPostgres {
		singles += "#@?"
	} else if dialect == DialectJavaScript {
		singles += "?:"
	}
	if strings.IndexByte(singles, s[i]) >= 0 {
		return i + 1, true
	}
	return i, false
}

// ClassifySQL determines how request input value sits inside SQL (or JS) statement:
// SQLStructure (exploit), SQLLiteral / SQLNumber / SQLIdentifier (vulnerable), or "" (safe).
func ClassifySQL(statement, value string, tokens []SQLToken, dialect string) string {
	if value == "" || !strings.Contains(statement, value) {
		return ""
	}
	if dialect == "" {
		dialect = DialectSQLite
	}
	if tokens == nil {
		tokens = TokenizeSQL(statement, dialect)
	}
	worst := ""
	offset := 0
	for {
		idx := strings.Index(statement[offset:], value)
		if idx < 0 {
			break
		}
		start := offset + idx
		verdict := classifySQLSpan(statement, tokens, start, start+len(value), dialect)
		if SQLRank(verdict) > SQLRank(worst) {
			worst = verdict
			if worst == SQLStructure {
				break
			}
		}
		offset = start + 1
	}
	return worst
}

func sqlContentSpan(statement string, tok SQLToken) (int, int) {
	text := statement[tok.Start:tok.End]
	if strings.HasPrefix(text, "$") {
		idx := strings.IndexByte(text[1:], '$')
		if idx >= 0 {
			tagLen := idx + 2
			return tok.Start + tagLen, tok.End - tagLen
		}
	}
	q := 0
	for q < len(text) && text[q] != '\'' && text[q] != '"' && text[q] != '`' {
		q++
	}
	return tok.Start + q + 1, tok.End - 1
}

func sqlTakesBackslashes(text, dialect string) bool {
	switch dialect {
	case DialectJavaScript:
		return true
	case DialectMySQL:
		return !strings.HasPrefix(text, "`")
	case DialectPostgres:
		return len(text) > 0 && (text[0] == 'e' || text[0] == 'E')
	default:
		return false
	}
}

func sqlEscapesQuote(statement string, tok SQLToken, s, e int, dialect string) bool {
	if !sqlTakesBackslashes(statement[tok.Start:tok.End], dialect) {
		return false
	}
	val := statement[s:e]
	trailing := len(val) - len(strings.TrimRight(val, "\\"))
	return trailing%2 == 1 && e < len(statement) && (statement[e] == '\'' || statement[e] == '"')
}

func isAlnumAt(s string, i int) bool {
	if i < 0 || i >= len(s) {
		return false
	}
	r := rune(s[i])
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

func classifySQLSpan(statement string, tokens []SQLToken, s, e int, dialect string) string {
	var hit []SQLToken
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
		switch tok.Kind {
		case "open":
			return SQLStructure
		case "string", "quoted":
			cs, ce := sqlContentSpan(statement, tok)
			if !(cs <= s && e <= ce) {
				return SQLStructure
			}
			if sqlEscapesQuote(statement, tok, s, e, dialect) {
				return SQLStructure
			}
			if isAlnumAt(statement, s-1) || isAlnumAt(statement, e) {
				return ""
			}
			return SQLLiteral
		case "comment":
			if s <= tok.Start {
				return SQLStructure
			}
			return ""
		}
		if s != tok.Start || e != tok.End {
			return ""
		}
		switch tok.Kind {
		case "number":
			return SQLNumber
		case "word":
			return SQLIdentifier
		case "param":
			return ""
		default:
			return SQLStructure
		}
	}

	first, last := hit[0], hit[len(hit)-1]
	cutStart := (first.Kind == "word" || first.Kind == "number") && first.Start < s
	cutEnd := (last.Kind == "word" || last.Kind == "number") && last.End > e
	if cutStart || cutEnd {
		hasSyntax := false
		hasOpenOrComment := false
		for _, t := range hit {
			switch t.Kind {
			case "open", "comment":
				hasOpenOrComment = true
				hasSyntax = true
			case "op", "punct", "string", "quoted":
				hasSyntax = true
			}
		}
		underscoreStart := cutStart && s > 0 && statement[s-1] == '_'
		underscoreEnd := cutEnd && e < len(statement) && statement[e] == '_'
		if cutStart && cutEnd {
			if !(hasOpenOrComment || (hasSyntax && underscoreStart && underscoreEnd)) {
				return ""
			}
		} else if !(hasSyntax || underscoreStart || underscoreEnd) {
			return ""
		}
	}
	if isQualifiedSQLIdentifier(statement, hit) {
		return SQLIdentifier
	}
	return SQLStructure
}

func isQualifiedSQLIdentifier(statement string, hit []SQLToken) bool {
	if len(hit) < 3 || len(hit)%2 == 0 {
		return false
	}
	for i, tok := range hit {
		if i%2 == 0 {
			if tok.Kind != "word" && tok.Kind != "quoted" {
				return false
			}
		} else if tok.Kind != "punct" || statement[tok.Start:tok.End] != "." {
			return false
		}
	}
	return true
}

func isASCIIOrSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'
}

func isASCIIDigit(c byte) bool { return c >= '0' && c <= '9' }
func isHexDigit(c byte) bool {
	return isASCIIDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
func isAlphaOrUnderscore(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c >= 0x80
}
func isAlphaNum(c byte) bool { return isAlphaOrUnderscore(c) || isASCIIDigit(c) }
func isWordStart(c byte, dialect string) bool {
	if isAlphaOrUnderscore(c) {
		return true
	}
	return dialect == DialectJavaScript && c == '$'
}
func isWordCont(c byte, dialect string) bool {
	if isAlphaNum(c) {
		return true
	}
	return (dialect == DialectPostgres || dialect == DialectJavaScript) && c == '$'
}
