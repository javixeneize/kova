package kova

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"encoding/gob"
	"hash"
	htmltmpl "html/template"
	"io"
	"regexp"
	"strings"
	texttmpl "text/template"

	"github.com/javixeneize/kova/agents/go/detection"
)

// --- Template Injection (SSTI, CWE-1336) ---

// AnalyzeTemplate inspects a template source string for SSTI (text/template, html/template, etc.).
func AnalyzeTemplate(rc *RequestContext, tmplSource, sink string) *Finding {
	if rc == nil || tmplSource == "" {
		return nil
	}
	if sink == "" {
		sink = "text/template.Parse"
	}
	minLen := ActiveConfig().MinLength

	var bestVerdict string
	var bestSrc Source
	for _, src := range rc.Sources() {
		v := src.Value
		if len(v) < minLen && !detection.TemplateHasMeta(v) {
			continue
		}
		verdict := detection.ClassifyTemplate(tmplSource, v)
		if verdict != "" && detection.TemplateRank(verdict) > detection.TemplateRank(bestVerdict) {
			bestVerdict = verdict
			bestSrc = src
			if bestVerdict == detection.TemplateSyntax {
				break
			}
		}
	}
	if bestVerdict == "" {
		return nil
	}
	if bestVerdict == detection.TemplateSyntax {
		return Emit(rc, "ssti", 1336, "exploit", "high",
			"Request input injected template syntax into template source",
			sink, tmplSource, bestSrc, DefaultEmitOptions())
	}
	return Emit(rc, "ssti", 1336, "vulnerable", "medium",
		"Request input was concatenated into template source",
		sink, tmplSource, bestSrc, DefaultEmitOptions())
}

// CheckTemplate checks a template source string against the active RequestContext.
func CheckTemplate(tmplSource, sink string) error {
	_, err := Guarded(func(rc *RequestContext) *Finding {
		return AnalyzeTemplate(rc, tmplSource, sink)
	})
	return err
}

// HookTextTemplateParse wraps `text/template.New(...).Parse(text)` in -toolexec builds.
func HookTextTemplateParse(t *texttmpl.Template, text string) (*texttmpl.Template, error) {
	if err := CheckTemplate(text, "text/template.Parse"); err != nil {
		return nil, err
	}
	return t.Parse(text)
}

// HookHTMLTemplateParse wraps `html/template.New(...).Parse(text)` in -toolexec builds.
func HookHTMLTemplateParse(t *htmltmpl.Template, text string) (*htmltmpl.Template, error) {
	if err := CheckTemplate(text, "html/template.Parse"); err != nil {
		return nil, err
	}
	return t.Parse(text)
}

// HookTextTemplateParseFiles replaces text/template.ParseFiles in -toolexec builds.
func HookTextTemplateParseFiles(filenames ...string) (*texttmpl.Template, error) {
	for _, f := range filenames {
		if err := CheckFilePath("text/template.ParseFiles", f); err != nil {
			return nil, err
		}
	}
	return texttmpl.ParseFiles(filenames...)
}

// HookHTMLTemplateParseFiles replaces html/template.ParseFiles in -toolexec builds.
func HookHTMLTemplateParseFiles(filenames ...string) (*htmltmpl.Template, error) {
	for _, f := range filenames {
		if err := CheckFilePath("html/template.ParseFiles", f); err != nil {
			return nil, err
		}
	}
	return htmltmpl.ParseFiles(filenames...)
}

// --- Weak Cryptographic Hashes (CWE-328: MD5, SHA-1) ---

func isWeakHashAlgo(algo string) (string, bool) {
	a := strings.ToLower(strings.TrimSpace(algo))
	a = strings.ReplaceAll(a, "-", "")
	switch a {
	case "md5":
		return "MD5", true
	case "sha1":
		return "SHA-1", true
	default:
		return "", false
	}
}

// AnalyzeHash flags untrusted request input hashed with a weak algorithm (MD5 or SHA-1).
func AnalyzeHash(rc *RequestContext, algorithm, data, sink string) *Finding {
	if rc == nil || data == "" {
		return nil
	}
	label, weak := isWeakHashAlgo(algorithm)
	if !weak {
		return nil
	}
	if sink == "" {
		sink = "crypto/" + strings.ToLower(strings.ReplaceAll(label, "-", ""))
	}
	minLen := ActiveConfig().MinLength
	var matched *Source
	for _, src := range rc.Sources() {
		if len(src.Value) < minLen {
			continue
		}
		if strings.Contains(data, src.Value) {
			if matched == nil || len(src.Value) > len(matched.Value) {
				cp := src
				matched = &cp
			}
		}
	}
	if matched == nil {
		return nil
	}
	return Emit(rc, "weak-hash", 328, "vulnerable", "high",
		"Request input was hashed with weak algorithm "+label,
		sink, data, *matched, EmitOptions{Blockable: false, Redact: true, Repeat: true})
}

// HookMD5Sum replaces crypto/md5.Sum in -toolexec instrumented packages.
func HookMD5Sum(data []byte) [md5.Size]byte {
	RecordCrypto(CryptoAsset{Algorithm: "MD5", Primitive: "hash", KeyBits: 128, Library: "crypto/md5", API: "md5.Sum"})
	_, _ = Guarded(func(rc *RequestContext) *Finding {
		return AnalyzeHash(rc, "md5", string(data), "crypto/md5.Sum")
	})
	return md5.Sum(data)
}

// HookSHA1Sum replaces crypto/sha1.Sum in -toolexec instrumented packages.
func HookSHA1Sum(data []byte) [sha1.Size]byte {
	RecordCrypto(CryptoAsset{Algorithm: "SHA-1", Primitive: "hash", KeyBits: 160, Library: "crypto/sha1", API: "sha1.Sum"})
	_, _ = Guarded(func(rc *RequestContext) *Finding {
		return AnalyzeHash(rc, "sha1", string(data), "crypto/sha1.Sum")
	})
	return sha1.Sum(data)
}

type watchedHash struct {
	hash.Hash
	algo    string
	sink    string
	buf     bytes.Buffer
	checked bool
}

func (w *watchedHash) Write(p []byte) (int, error) {
	if !w.checked && len(p) > 0 && w.buf.Len() < 4096 {
		rem := 4096 - w.buf.Len()
		if len(p) <= rem {
			_, _ = w.buf.Write(p)
		} else {
			_, _ = w.buf.Write(p[:rem])
		}
	}
	return w.Hash.Write(p)
}

func (w *watchedHash) Sum(b []byte) []byte {
	if !w.checked && w.buf.Len() > 0 {
		w.checked = true
		data := w.buf.String()
		_, _ = Guarded(func(rc *RequestContext) *Finding {
			return AnalyzeHash(rc, w.algo, data, w.sink)
		})
	}
	return w.Hash.Sum(b)
}

func (w *watchedHash) Reset() {
	w.buf.Reset()
	w.checked = false
	w.Hash.Reset()
}

// HookMD5New replaces crypto/md5.New in -toolexec instrumented packages.
func HookMD5New() hash.Hash {
	RecordCrypto(CryptoAsset{Algorithm: "MD5", Primitive: "hash", KeyBits: 128, Library: "crypto/md5", API: "md5.New"})
	return &watchedHash{Hash: md5.New(), algo: "md5", sink: "crypto/md5.New"}
}

// HookSHA1New replaces crypto/sha1.New in -toolexec instrumented packages.
func HookSHA1New() hash.Hash {
	RecordCrypto(CryptoAsset{Algorithm: "SHA-1", Primitive: "hash", KeyBits: 160, Library: "crypto/sha1", API: "sha1.New"})
	return &watchedHash{Hash: sha1.New(), algo: "sha1", sink: "crypto/sha1.New"}
}

// --- Insecure Deserialization (encoding/gob on untrusted request input, CWE-502) ---

// AnalyzeGobDecode flags untrusted request data reaching encoding/gob.Decoder.
func AnalyzeGobDecode(rc *RequestContext, raw []byte, sink string) *Finding {
	if rc == nil || len(raw) == 0 {
		return nil
	}
	if sink == "" {
		sink = "encoding/gob.NewDecoder"
	}
	text := string(raw)
	minLen := ActiveConfig().MinLength
	var matched *Source
	for _, src := range rc.Sources() {
		if len(src.Value) < minLen {
			continue
		}
		if strings.Contains(text, src.Value) {
			if matched == nil || len(src.Value) > len(matched.Value) {
				cp := src
				matched = &cp
			}
		}
	}
	if matched == nil {
		return nil
	}
	return Emit(rc, "insecure-deserialization", 502, "vulnerable", "medium",
		"Untrusted request data reached encoding/gob deserialization",
		sink, "<gob stream>", *matched, EmitOptions{Blockable: false, Repeat: true})
}

// HookGobNewDecoder replaces encoding/gob.NewDecoder in -toolexec instrumented packages, peeking
// up to 32KB non-destructively to detect untrusted request bytes entering gob decoding.
func HookGobNewDecoder(r io.Reader) *gob.Decoder {
	if r == nil || !ActiveConfig().Enabled || Busy() || Current() == nil {
		return gob.NewDecoder(r)
	}
	var peeked []byte
	RunGuarded(func() {
		peeked, _ = io.ReadAll(io.LimitReader(r, 32*1024))
	})
	if len(peeked) > 0 {
		_, _ = Guarded(func(rc *RequestContext) *Finding {
			return AnalyzeGobDecode(rc, peeked, "encoding/gob.NewDecoder")
		})
	}
	return gob.NewDecoder(io.MultiReader(bytes.NewReader(peeked), r))
}

// --- Regular Expression Injection (CWE-1333) ---

// AnalyzeRegex inspects a compiled regular expression pattern against untrusted request sources.
// When re2LinearSafe is true (Go stdlib `regexp` RE2 engine, which guarantees linear-time execution
// and is immune to catastrophic backtracking), even nested quantifiers are classified as "vulnerable"
// (medium confidence, non-blocking) rather than ReDoS "exploit".
// When re2LinearSafe is false (backtracking PCRE engines or cross-language vector checks), nested
// quantifiers and overlapping repeated alternations are classified as "exploit".
func AnalyzeRegex(rc *RequestContext, pattern, sink string, re2LinearSafe bool) *Finding {
	if rc == nil || pattern == "" {
		return nil
	}
	if sink == "" {
		sink = "regexp.Compile"
	}
	minLen := ActiveConfig().MinLength

	var bestVerdict string
	var bestSrc Source
	for _, src := range rc.Sources() {
		v := src.Value
		if len(v) < minLen {
			continue
		}
		verdict := detection.ClassifyRegex(pattern, v)
		if verdict != "" && detection.RegexRank(verdict) > detection.RegexRank(bestVerdict) {
			bestVerdict = verdict
			bestSrc = src
			if bestVerdict == detection.RegexNested {
				break
			}
		}
	}
	if bestVerdict == "" {
		return nil
	}

	if bestVerdict == detection.RegexNested && !re2LinearSafe {
		return Emit(rc, "regex-injection", 1333, "exploit", "high",
			"Request input introduced a ReDoS nested quantifier into a regular expression",
			sink, pattern, bestSrc, DefaultEmitOptions())
	}
	msg := "Request input controlled a regular expression pattern"
	if re2LinearSafe && bestVerdict == detection.RegexNested {
		msg = "Request input controlled a regex pattern with nested quantifiers (Go RE2 runs in linear time, preventing ReDoS backtracking)"
	}
	return Emit(rc, "regex-injection", 1333, "vulnerable", "medium",
		msg, sink, pattern, bestSrc, EmitOptions{Blockable: false, Repeat: true})
}

// HookRegexpCompile replaces regexp.Compile in -toolexec instrumented packages.
func HookRegexpCompile(expr string) (*regexp.Regexp, error) {
	_, _ = Guarded(func(rc *RequestContext) *Finding {
		return AnalyzeRegex(rc, expr, "regexp.Compile", true)
	})
	return regexp.Compile(expr)
}

// HookRegexpCompilePOSIX replaces regexp.CompilePOSIX in -toolexec instrumented packages.
func HookRegexpCompilePOSIX(expr string) (*regexp.Regexp, error) {
	_, _ = Guarded(func(rc *RequestContext) *Finding {
		return AnalyzeRegex(rc, expr, "regexp.CompilePOSIX", true)
	})
	return regexp.CompilePOSIX(expr)
}

// HookRegexpMustCompile replaces regexp.MustCompile in -toolexec instrumented packages.
func HookRegexpMustCompile(expr string) *regexp.Regexp {
	_, _ = Guarded(func(rc *RequestContext) *Finding {
		return AnalyzeRegex(rc, expr, "regexp.MustCompile", true)
	})
	return regexp.MustCompile(expr)
}

// HookRegexpMustCompilePOSIX replaces regexp.MustCompilePOSIX in -toolexec instrumented packages.
func HookRegexpMustCompilePOSIX(expr string) *regexp.Regexp {
	_, _ = Guarded(func(rc *RequestContext) *Finding {
		return AnalyzeRegex(rc, expr, "regexp.MustCompilePOSIX", true)
	})
	return regexp.MustCompilePOSIX(expr)
}

// --- NoSQL Injection (MongoDB, CWE-943) ---

// AnalyzeNoSQL inspects MongoDB filter/update/pipeline documents (bson.M, bson.D, bson.A, map[string]any)
// for request-supplied operator objects (`{$ne: null}`), dynamic operator keys (`$gt`), or
// JavaScript injection in `$where` / `$function.body`.
func AnalyzeNoSQL(rc *RequestContext, queries []any, sink string) *Finding {
	if rc == nil || len(queries) == 0 {
		return nil
	}
	if sink == "" {
		sink = "mongo.Collection"
	}
	normQueries := make([]any, len(queries))
	for i, q := range queries {
		normQueries[i] = detection.NormalizeBSON(q)
	}
	sources := rc.Sources()
	minLen := ActiveConfig().MinLength

	// 1. Check for request-supplied operator objects (exact match or merged superset dict) or chosen $-operator keys.
	opKeys := make(map[string]bool)
	for _, q := range normQueries {
		for _, k := range detection.NoSQLOperatorKeys(q) {
			opKeys[k] = true
		}
	}

	for _, src := range sources {
		if parsed := detection.ParseNoSQLOperators(src.Value); parsed != nil {
			for _, q := range normQueries {
				if detection.NoSQLDocContainsSubdoc(q, parsed) {
					return Emit(rc, "nosql-injection", 943, "exploit", "high",
						"Request input supplied a NoSQL query operator object",
						sink, detection.CanonicalJSON(q), src, DefaultEmitOptions())
				}
			}
		}
		if strings.HasPrefix(src.Value, "$") && opKeys[src.Value] {
			return Emit(rc, "nosql-injection", 943, "exploit", "high",
				"Request input chose a NoSQL query operator key",
				sink, detection.CanonicalJSON(normQueries), src, DefaultEmitOptions())
		}
	}

	// 2. Check JavaScript inside $where / $function.body using SQL/JS structural classifier.
	var bestVerdict string
	var bestSrc Source
	var bestScript string
	for _, q := range normQueries {
		for _, script := range detection.NoSQLJavaScript(q) {
			tokens := detection.TokenizeSQL(script, detection.DialectJavaScript)
			broken := detection.SQLIsBroken(script, tokens)
			for _, src := range sources {
				v := src.Value
				if len(v) < minLen && !(detection.SQLHasMeta(v, detection.DialectJavaScript) && (broken || len(v) >= 2)) {
					continue
				}
				verdict := detection.ClassifySQL(script, v, tokens, detection.DialectJavaScript)
				if verdict != "" && detection.SQLRank(verdict) > detection.SQLRank(bestVerdict) {
					bestVerdict = verdict
					bestSrc = src
					bestScript = script
					if bestVerdict == detection.SQLStructure {
						break
					}
				}
			}
		}
	}
	if bestVerdict == "" {
		return nil
	}
	if bestVerdict == detection.SQLStructure {
		return Emit(rc, "nosql-injection", 943, "exploit", "high",
			"Request input altered JavaScript syntax inside a MongoDB $where/$function expression",
			sink, bestScript, bestSrc, DefaultEmitOptions())
	}
	return Emit(rc, "nosql-injection", 943, "vulnerable", "high",
		"Request input was concatenated into a MongoDB $where/$function expression",
		sink, bestScript, bestSrc, DefaultEmitOptions())
}

// CheckMongoQuery validates MongoDB query documents for go.mongodb.org/mongo-driver callers.
func CheckMongoQuery(ctx context.Context, sink string, queries ...any) error {
	if !ActiveConfig().Enabled || Busy() || len(queries) == 0 {
		return nil
	}
	rc := FromContext(ctx)
	if rc == nil {
		return nil
	}
	var finding *Finding
	func() {
		g := Guard()
		defer g.Close()
		defer func() {
			if r := recover(); r != nil {
				logDebug("mongo check panicked (failing open): %v", r)
				finding = nil
			}
		}()
		finding = AnalyzeNoSQL(rc, queries, sink)
	}()
	if finding != nil && finding.Blocked {
		return NewBlockedError(finding)
	}
	return nil
}

// --- LDAP Injection (CWE-90) ---

const (
	ldapEscapedFilterNote = "ldap_escaped_filter"
	ldapEscapedDNNote     = "ldap_escaped_dn"
)

// MarkLDAPEscaped records that value was safely escaped by an LDAP library helper (e.g.
// ldap.EscapeFilter or ldap.EscapeDN) during this request.
func MarkLDAPEscaped(rc *RequestContext, kind, value string) {
	if rc == nil || value == "" {
		return
	}
	noteKey := ldapEscapedFilterNote
	if kind == "dn" {
		noteKey = ldapEscapedDNNote
	}
	existing, _ := rc.Note(noteKey)
	set, _ := existing.(map[string]bool)
	if set == nil {
		set = make(map[string]bool)
	}
	set[value] = true
	rc.SetNote(noteKey, set)
}

func isLDAPEscaped(rc *RequestContext, kind, value string) bool {
	if rc == nil || value == "" {
		return false
	}
	noteKey := ldapEscapedFilterNote
	if kind == "dn" {
		noteKey = ldapEscapedDNNote
	}
	existing, ok := rc.Note(noteKey)
	if !ok {
		return false
	}
	set, _ := existing.(map[string]bool)
	return set[value]
}

// AnalyzeLDAPFilter inspects an RFC 4515 LDAP search filter against untrusted sources.
func AnalyzeLDAPFilter(rc *RequestContext, filter, sink string) *Finding {
	if rc == nil || filter == "" {
		return nil
	}
	if sink == "" {
		sink = "ldap.Search"
	}
	tokens := detection.TokenizeLDAPFilter(filter)
	broken := detection.IsBrokenLDAPFilter(filter)
	minLen := ActiveConfig().MinLength

	var bestVerdict string
	var bestSrc Source
	for _, src := range rc.Sources() {
		v := src.Value
		if isLDAPEscaped(rc, "filter", v) {
			continue
		}
		if len(v) < minLen && !detection.LDAPHasMeta(v) {
			continue
		}
		if len(v) < minLen && !broken && !strings.ContainsAny(v, "*()") {
			continue
		}
		verdict := detection.ClassifyLDAPFilter(filter, v, tokens)
		if verdict != "" && detection.LDAPRank(verdict) > detection.LDAPRank(bestVerdict) {
			bestVerdict = verdict
			bestSrc = src
			if bestVerdict == detection.LDAPStructure {
				break
			}
		}
	}
	if bestVerdict == "" {
		return nil
	}
	if bestVerdict == detection.LDAPStructure || bestVerdict == detection.LDAPWildcard {
		return Emit(rc, "ldap-injection", 90, "exploit", "high",
			"Request input altered an LDAP search filter",
			sink, filter, bestSrc, DefaultEmitOptions())
	}
	return Emit(rc, "ldap-injection", 90, "vulnerable", "medium",
		"Unescaped request input reached an LDAP search filter",
		sink, filter, bestSrc, DefaultEmitOptions())
}

// AnalyzeLDAPDN inspects an RFC 4514 LDAP Distinguished Name against untrusted sources.
func AnalyzeLDAPDN(rc *RequestContext, dn, sink string) *Finding {
	if rc == nil || dn == "" {
		return nil
	}
	if sink == "" {
		sink = "ldap.Bind"
	}
	tokens := detection.TokenizeLDAPDN(dn)
	minLen := ActiveConfig().MinLength

	var bestVerdict string
	var bestSrc Source
	for _, src := range rc.Sources() {
		v := src.Value
		if isLDAPEscaped(rc, "dn", v) {
			continue
		}
		if len(v) < minLen && !detection.LDAPHasMeta(v) {
			continue
		}
		verdict := detection.ClassifyLDAPDN(dn, v, tokens)
		if verdict != "" && detection.LDAPRank(verdict) > detection.LDAPRank(bestVerdict) {
			bestVerdict = verdict
			bestSrc = src
			if bestVerdict == detection.LDAPStructure {
				break
			}
		}
	}
	if bestVerdict == "" {
		return nil
	}
	if bestVerdict == detection.LDAPStructure {
		return Emit(rc, "ldap-injection", 90, "exploit", "high",
			"Request input injected components into an LDAP Distinguished Name",
			sink, dn, bestSrc, DefaultEmitOptions())
	}
	return Emit(rc, "ldap-injection", 90, "vulnerable", "medium",
		"Unescaped request input reached an LDAP Distinguished Name",
		sink, dn, bestSrc, DefaultEmitOptions())
}

// CheckLDAPSearch validates an LDAP base DN and search filter for github.com/go-ldap/ldap/v3 callers.
func CheckLDAPSearch(ctx context.Context, baseDN, filter string) error {
	if !ActiveConfig().Enabled || Busy() {
		return nil
	}
	rc := FromContext(ctx)
	if rc == nil {
		return nil
	}
	var finding *Finding
	RunGuarded(func() {
		if baseDN != "" {
			if f := AnalyzeLDAPDN(rc, baseDN, "ldap.Search"); f != nil && f.Blocked {
				finding = f
				return
			}
		}
		if filter != "" {
			if f := AnalyzeLDAPFilter(rc, filter, "ldap.Search"); f != nil && f.Blocked {
				finding = f
			}
		}
	})
	if finding != nil && finding.Blocked {
		return NewBlockedError(finding)
	}
	return nil
}

// CheckLDAPBind validates an LDAP bind DN for github.com/go-ldap/ldap/v3 callers.
func CheckLDAPBind(ctx context.Context, dn string) error {
	if !ActiveConfig().Enabled || Busy() || dn == "" {
		return nil
	}
	rc := FromContext(ctx)
	if rc == nil {
		return nil
	}
	var finding *Finding
	RunGuarded(func() {
		finding = AnalyzeLDAPDN(rc, dn, "ldap.Bind")
	})
	if finding != nil && finding.Blocked {
		return NewBlockedError(finding)
	}
	return nil
}

// --- XML External Entity Injection (XXE, CWE-611) ---

// AnalyzeXML inspects an XML document passed to a parser with external entity resolution enabled.
func AnalyzeXML(rc *RequestContext, doc, sink string) *Finding {
	if rc == nil || doc == "" {
		return nil
	}
	if sink == "" {
		sink = "xml.Parser"
	}
	minLen := ActiveConfig().MinLength
	var matched *Source
	hasExt := detection.XMLExternalEntities(doc)
	docStripped := detection.StripXMLProlog(doc)

	for _, src := range rc.Sources() {
		v := src.Value
		if len(v) < minLen {
			continue
		}
		if strings.Contains(doc, v) || (docStripped != "" && strings.Contains(docStripped, detection.StripXMLProlog(v))) {
			if hasExt && detection.XMLExternalEntities(v) {
				cp := src
				return Emit(rc, "xxe", 611, "exploit", "high",
					"Request input supplied XML with external entity or DTD declarations",
					sink, doc, cp, DefaultEmitOptions())
			}
			if matched == nil || len(v) > len(matched.Value) {
				cp := src
				matched = &cp
			}
		}
	}
	if matched == nil {
		return nil
	}
	if hasExt {
		return Emit(rc, "xxe", 611, "exploit", "high",
			"Request input reached an XML document with external entity declarations",
			sink, doc, *matched, DefaultEmitOptions())
	}
	return Emit(rc, "xxe", 611, "vulnerable", "medium",
		"Untrusted XML reached a parser with external entity resolution enabled",
		sink, doc, *matched, EmitOptions{Blockable: false, Repeat: true})
}

// CheckXML validates raw XML bytes/text before passing to an external-entity-resolving parser.
func CheckXML(ctx context.Context, raw []byte, sink string) error {
	if !ActiveConfig().Enabled || Busy() || len(raw) == 0 {
		return nil
	}
	rc := FromContext(ctx)
	if rc == nil {
		return nil
	}
	doc := detection.DecodeXMLBytes(raw)
	var finding *Finding
	RunGuarded(func() {
		finding = AnalyzeXML(rc, doc, sink)
	})
	if finding != nil && finding.Blocked {
		return NewBlockedError(finding)
	}
	return nil
}
