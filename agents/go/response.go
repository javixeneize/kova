package kova

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/javixeneize/kova/agents/go/detection"
)

const (
	maxInspectBodyBytes = 512 * 1024
	maxMarkupScanBytes  = 32 * 1024

	RedirectOffsite = "offsite"
	RedirectTarget  = "target"
)

// Linear-time RE2 regex detecting executable HTML/script/event markup in reflected request inputs
// without matching benign static tags like "<div>" or "<p>".
var reflectedMarkupRE = regexp.MustCompile(
	`(?is)` +
		`<\s*script\b[^>]*?(?:\bsrc\s*=|>\s*[^<\s])` +
		`|<\s*(?:svg|iframe|object|embed|math|applet|marquee)\b[^<>]*(?:[=/]|>\s*[^<\s])` +
		`|<\s*[a-z][a-z0-9-]*(?:[\s/][^<>]*?)?[\s/]on[a-z]+\s*=` +
		`|<\s*[a-z][a-z0-9-]*[\s/][^<>]*?\b(?:href|src|action|formaction|xlink:href|data)\s*=\s*(?:['"]\s*)?(?:javascript|vbscript|data)\s*:` +
		`|["'` + "`" + `][^"'` + "`" + `<>]*?\bon[a-z]+\s*=` +
		`|["'` + "`" + `]\s*>\s*<\s*[a-z!/]` +
		`|</\s*(?:script|style|title|textarea|noscript|xmp)\s*>\s*<`,
)

var scriptSchemes = map[string]bool{
	"javascript": true,
	"data":       true,
	"vbscript":   true,
}

func urlHasMeta(v string) bool {
	return strings.Contains(v, "://") ||
		strings.HasPrefix(v, "//") ||
		strings.HasPrefix(v, "/\\") ||
		strings.HasPrefix(v, "\\\\")
}

func redirectRank(verdict string) int {
	switch verdict {
	case RedirectTarget:
		return 1
	case RedirectOffsite:
		return 3
	default:
		return 0
	}
}

// ClassifyRedirect determines whether a request input value controls a 3xx Location header.
// Returns RedirectOffsite ("offsite") for external hosts/protocol-relative/backslash/script URLs,
// RedirectTarget ("target") for attacker-chosen on-site paths, or "" when unrelated.
func ClassifyRedirect(location, value, ownHost string) string {
	if value == "" || location == "" {
		return ""
	}
	loc := strings.TrimLeft(location, " \t\r\n")
	val := strings.TrimLeft(value, " \t\r\n")
	if val == "" {
		val = value
	}
	atStart := strings.HasPrefix(loc, val) || strings.HasPrefix(location, value)
	afterSlash := !atStart && strings.HasPrefix(loc, "/"+val) &&
		(strings.HasPrefix(loc, "//") || strings.HasPrefix(loc, "/\\"))
	afterScheme := false
	if !atStart && !afterSlash {
		low := strings.ToLower(loc)
		for _, prefix := range []string{"http://", "https://", "//"} {
			if strings.HasPrefix(low, prefix) && strings.HasPrefix(loc[len(prefix):], val) {
				afterScheme = true
				break
			}
		}
	}
	if !atStart && !afterSlash && !afterScheme {
		return ""
	}

	// WHATWG URL parsers normalize backslashes to slashes in special & scheme-relative URLs
	// (e.g. `https://evil.example\@app.example` navigates to `evil.example`).
	lowered := strings.ToLower(loc)
	normalized := loc
	if strings.HasPrefix(lowered, "http://") || strings.HasPrefix(lowered, "https://") ||
		strings.HasPrefix(lowered, "//") || strings.HasPrefix(lowered, "/\\") || strings.HasPrefix(lowered, "\\\\") {
		normalized = strings.ReplaceAll(loc, "\\", "/")
	}

	parsed, err := url.Parse(normalized)
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scriptSchemes[scheme] {
		return RedirectOffsite
	}
	host := strings.ToLower(parsed.Hostname())
	own := strings.ToLower(stripHostPort(ownHost))
	if strings.HasPrefix(normalized, "//") || parsed.Host != "" {
		if host == "" || host != own {
			return RedirectOffsite
		}
		return RedirectTarget
	}
	if atStart {
		return RedirectTarget
	}
	return ""
}

func stripHostPort(hostport string) string {
	h := strings.TrimSpace(hostport)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(h, "[]")
}

// CheckOpenRedirect inspects a 3xx Location header against the request's untrusted sources.
func CheckOpenRedirect(rc *RequestContext, location, ownHost string, loc *Location, blockable bool) *Finding {
	if rc == nil || location == "" {
		return nil
	}
	var bestVerdict string
	var bestSrc Source
	minLen := ActiveConfig().MinLength
	for _, src := range rc.Sources() {
		if len(src.Value) < minLen && !urlHasMeta(src.Value) {
			continue
		}
		v := ClassifyRedirect(location, src.Value, ownHost)
		if v != "" && redirectRank(v) > redirectRank(bestVerdict) {
			bestVerdict = v
			bestSrc = src
		}
	}
	if bestVerdict == "" {
		return nil
	}
	kind := "vulnerable"
	conf := "medium"
	msg := "Request input chose where the browser is redirected"
	if bestVerdict == RedirectOffsite {
		kind = "exploit"
		conf = "high"
		msg = "Request input redirected the browser to another site"
	}
	return Emit(rc, "open-redirect", 601, kind, conf, msg,
		"redirect (Location header)", location, bestSrc,
		EmitOptions{Location: loc, Blockable: blockable, Repeat: true})
}

// CheckSetCookie inspects a single Set-Cookie header value for missing HttpOnly, SameSite, or Secure flags.
func CheckSetCookie(rc *RequestContext, rawSetCookie string, isHTTPS bool, loc *Location) *Finding {
	if rc == nil || strings.TrimSpace(rawSetCookie) == "" {
		return nil
	}
	parts := strings.Split(rawSetCookie, ";")
	name, _, _ := strings.Cut(strings.TrimSpace(parts[0]), "=")
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}

	attrs := make(map[string]string)
	attrOrder := make([]string, 0, len(parts))
	for _, rawPart := range parts[1:] {
		p := strings.TrimSpace(rawPart)
		if p == "" {
			continue
		}
		k, v, hasVal := strings.Cut(p, "=")
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" {
			continue
		}
		if _, exists := attrs[lk]; !exists {
			attrOrder = append(attrOrder, lk)
		}
		if hasVal {
			attrs[lk] = strings.TrimSpace(v)
		} else {
			attrs[lk] = ""
		}
	}

	// Ignore cookie deletion headers (Max-Age <= 0 or Expires in 1970).
	if rawMaxAge, ok := attrs["max-age"]; ok {
		if n, err := strconv.Atoi(rawMaxAge); err == nil && n <= 0 {
			return nil
		}
	}
	if exp, ok := attrs["expires"]; ok && strings.Contains(exp, "1970") {
		return nil
	}

	var missing []string
	if _, ok := attrs["httponly"]; !ok {
		missing = append(missing, "HttpOnly")
	}
	if _, ok := attrs["samesite"]; !ok {
		missing = append(missing, "SameSite")
	}
	if isHTTPS {
		if _, ok := attrs["secure"]; !ok {
			missing = append(missing, "Secure")
		}
	}
	if len(missing) == 0 {
		return nil
	}

	flagDesc := missing[0]
	if len(missing) > 1 {
		flagDesc = strings.Join(missing[:len(missing)-1], ", ") + " and " + missing[len(missing)-1]
	}

	var shown strings.Builder
	shown.WriteString(name)
	shown.WriteString("=<redacted>")
	for _, k := range attrOrder {
		v := attrs[k]
		if v == "" {
			shown.WriteString("; ")
			shown.WriteString(k)
		} else {
			shown.WriteString("; ")
			shown.WriteString(k)
			shown.WriteByte('=')
			shown.WriteString(v)
		}
	}

	return Emit(rc, "insecure-cookie", 1004, "vulnerable", "high",
		fmt.Sprintf("A cookie is set without %s", flagDesc),
		"Set-Cookie header", shown.String(),
		Source{Origin: "response", Name: name, Value: ""},
		EmitOptions{Location: loc, Blockable: false, Repeat: false})
}

// CheckReflectedXSS inspects an HTML response body for unescaped executable markup originating
// from an untrusted request source.
func CheckReflectedXSS(rc *RequestContext, body string, loc *Location, blockable bool) *Finding {
	if rc == nil || body == "" {
		return nil
	}
	minLen := ActiveConfig().MinLength
	if minLen < 3 {
		minLen = 3
	}
	var best *Source
	for _, src := range rc.Sources() {
		v := src.Value
		if len(v) < minLen {
			continue
		}
		if !strings.Contains(body, v) {
			continue
		}
		scan := v
		if len(scan) > maxMarkupScanBytes {
			scan = scan[:maxMarkupScanBytes]
		}
		if !reflectedMarkupRE.MatchString(scan) {
			continue
		}
		if best == nil || len(v) > len(best.Value) {
			cp := src
			best = &cp
		}
	}
	if best == nil {
		return nil
	}
	idx := strings.Index(body, best.Value)
	start := idx - 80
	if start < 0 {
		start = 0
	}
	end := idx + len(best.Value) + 80
	if end > len(body) {
		end = len(body)
	}
	snippet := body[start:end]
	return Emit(rc, "reflected-xss", 79, "exploit", "high",
		"Request input with markup came back unescaped in an HTML page",
		"HTML response", snippet, *best,
		EmitOptions{Location: loc, Blockable: blockable, Repeat: true})
}

// CheckCORS inspects Access-Control-Allow-Origin and Access-Control-Allow-Credentials headers.
func CheckCORS(rc *RequestContext, allowOrigin string, allowCredentials bool, ownHost string,
	loc *Location, blockable bool, explicitOrigin string) *Finding {
	if rc == nil || strings.TrimSpace(allowOrigin) == "" {
		return nil
	}
	originVal := explicitOrigin
	var originSrc *Source
	if originVal == "" {
		for _, src := range rc.Sources() {
			if src.Origin == "header" && strings.EqualFold(src.Name, "origin") {
				cp := src
				originSrc = &cp
				originVal = src.Value
				break
			}
		}
	} else {
		s := Source{Origin: "header", Name: "Origin", Value: originVal}
		originSrc = &s
	}
	verdict := detection.ClassifyCORS(originVal, ownHost, allowOrigin, allowCredentials)
	if verdict == nil {
		return nil
	}
	exploit := verdict.Kind == "exploit"
	shown := fmt.Sprintf("Access-Control-Allow-Origin: %s; Access-Control-Allow-Credentials: true", allowOrigin)
	src := Source{Origin: "header", Name: "Origin", Value: originVal}
	if originSrc != nil {
		src = *originSrc
	}
	return Emit(rc, "cors-misconfiguration", 942, verdict.Kind, "high", verdict.Message,
		"CORS response headers", shown, src,
		EmitOptions{Location: loc, Blockable: blockable && exploit, Repeat: exploit})
}

// CheckJWT inspects request Authorization/cookie JWTs when the handler accepted the request (HTTP 2xx/3xx).
func CheckJWT(rc *RequestContext, status int, loc *Location, blockable bool, explicitToken string) *Finding {
	if rc == nil || status < 200 || status >= 400 {
		return nil
	}
	type cand struct {
		src Source
		raw string
	}
	var cands []cand
	if explicitToken != "" {
		cands = append(cands, cand{src: Source{Origin: "header", Name: "Authorization", Value: explicitToken}, raw: explicitToken})
	} else {
		for _, src := range rc.Sources() {
			if (src.Origin == "header" && strings.EqualFold(src.Name, "authorization")) || src.Origin == "cookie" {
				if strings.Contains(src.Value, "eyJ") && strings.Count(src.Value, ".") >= 2 {
					cands = append(cands, cand{src: src, raw: src.Value})
				}
			}
		}
	}
	for _, c := range cands {
		if alg := detection.ExtractJWTAlgorithm(c.raw); alg != "" {
			RecordJWTAlgorithm(alg, loc)
		}
		verdict := detection.ClassifyJWT(c.raw, status)
		if verdict == nil {
			continue
		}
		exploit := verdict.Kind == "exploit"
		// Never record the raw JWT bearer token or user claims in findings telemetry.
		redacted := Source{Origin: c.src.Origin, Name: c.src.Name, Value: "<" + verdict.Summary + ">"}
		return Emit(rc, "insecure-jwt", 347, verdict.Kind, "high", verdict.Message,
			"JWT authentication", verdict.Summary, redacted,
			EmitOptions{Location: loc, Blockable: blockable && exploit, Repeat: exploit})
	}
	return nil
}

// InspectResponse runs all response-level checks (open-redirect, insecure-cookie, reflected-xss
// including gzipped HTML bodies). Returns true when RASP block mode requires replacing the response
// with HTTP 403.
func InspectResponse(rc *RequestContext, status int, headers http.Header, body []byte,
	ownHost string, isHTTPS bool, loc *Location, blockable bool) bool {
	if !ActiveConfig().Enabled || Busy() || rc == nil {
		return false
	}
	blocked := false
	func() {
		g := Guard()
		defer g.Close()
		defer func() {
			if r := recover(); r != nil {
				logDebug("response inspection panicked (failing open): %v", r)
			}
		}()

		if status >= 300 && status < 400 {
			if target := headers.Get("Location"); target != "" {
				if f := CheckOpenRedirect(rc, target, ownHost, loc, blockable); f != nil && f.Blocked {
					blocked = true
				}
			}
		}

		for _, sc := range headers.Values("Set-Cookie") {
			_ = CheckSetCookie(rc, sc, isHTTPS, loc)
		}

		if acao := headers.Get("Access-Control-Allow-Origin"); acao != "" {
			if strings.EqualFold(strings.TrimSpace(headers.Get("Access-Control-Allow-Credentials")), "true") {
				if f := CheckCORS(rc, acao, true, ownHost, loc, blockable, ""); f != nil && f.Blocked {
					blocked = true
				}
			}
		}

		if status >= 200 && status < 400 {
			if f := CheckJWT(rc, status, loc, blockable, ""); f != nil && f.Blocked {
				blocked = true
			}
		}

		if len(body) > 0 && isHTMLContentType(headers.Get("Content-Type")) {
			htmlBody := decodeResponseBody(body, headers.Get("Content-Encoding"))
			if htmlBody != "" {
				if f := CheckReflectedXSS(rc, htmlBody, loc, blockable); f != nil && f.Blocked {
					blocked = true
				}
			}
		}
	}()
	return blocked
}

func isHTMLContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if ct == "" {
		return false
	}
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	return ct == "text/html" || ct == "application/xhtml+xml"
}

func decodeResponseBody(body []byte, contentEncoding string) string {
	if len(body) == 0 {
		return ""
	}
	if strings.Contains(strings.ToLower(contentEncoding), "gzip") {
		gz, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return ""
		}
		defer gz.Close()
		decoded, err := io.ReadAll(io.LimitReader(gz, maxInspectBodyBytes))
		if err != nil && len(decoded) == 0 {
			return ""
		}
		return string(decoded)
	}
	if len(body) > maxInspectBodyBytes {
		body = body[:maxInspectBodyBytes]
	}
	return string(body)
}

// responseInspector wraps http.ResponseWriter to inspect Location redirects, Set-Cookie headers,
// and HTML bodies (including gzipped responses), buffering HTML/3xx in RASP block mode so exploits
// can be replaced cleanly with HTTP 403 before headers/bytes are committed.
type responseInspector struct {
	w             http.ResponseWriter
	req           *http.Request
	rc            *RequestContext
	blockMode     bool
	headerBuf     http.Header
	statusCode    int
	wroteHeader   bool
	committed     bool
	buffering     bool
	blocked       bool
	bodyBuf       bytes.Buffer
	inspectCopy   bytes.Buffer
	headersDone   bool
	skipRedirect  bool
	skipCookies   map[string]bool
}

func newResponseInspector(w http.ResponseWriter, r *http.Request, rc *RequestContext) *responseInspector {
	blockMode := ActiveConfig().Mode == "block"
	ri := &responseInspector{
		w:         w,
		req:       r,
		rc:        rc,
		blockMode: blockMode,
	}
	if blockMode {
		ri.headerBuf = make(http.Header)
	}
	return ri
}

func (ri *responseInspector) Header() http.Header {
	if ri.blockMode && !ri.committed {
		return ri.headerBuf
	}
	return ri.w.Header()
}

func (ri *responseInspector) WriteHeader(code int) {
	if ri.wroteHeader {
		return
	}
	ri.wroteHeader = true
	ri.statusCode = code

	if !ri.blockMode {
		ri.inspectHeadersOnce(ri.w.Header(), false)
		ri.committed = true
		ri.w.WriteHeader(code)
		return
	}

	// In block mode, inspect 3xx redirects before committing headers.
	if code >= 300 && code < 400 {
		if ri.inspectHeadersOnce(ri.headerBuf, true) {
			ri.commitBlocked()
			return
		}
		ri.commitBufferedHeaders(code)
		return
	}

	// Buffer HTML responses (or responses whose Content-Type isn't set yet, since net/http sniffs
	// on first Write) so reflected XSS can be blocked cleanly before reaching the client.
	ct := ri.headerBuf.Get("Content-Type")
	if ct == "" || isHTMLContentType(ct) {
		ri.buffering = true
		return
	}

	ri.inspectHeadersOnce(ri.headerBuf, false)
	ri.commitBufferedHeaders(code)
}

func (ri *responseInspector) Write(p []byte) (int, error) {
	if ri.blocked {
		return len(p), nil
	}
	if !ri.wroteHeader {
		// Detect Content-Type before WriteHeader if the handler didn't set it explicitly.
		if ri.Header().Get("Content-Type") == "" && len(p) > 0 {
			ri.Header().Set("Content-Type", http.DetectContentType(p))
		}
		ri.WriteHeader(http.StatusOK)
		if ri.blocked {
			return len(p), nil
		}
	}

	if ri.buffering && !ri.committed {
		// If this turns out not to be HTML (e.g. Content-Type became non-HTML) or exceeds the
		// buffer cap, flush immediately and switch to streaming.
		ct := ri.headerBuf.Get("Content-Type")
		if ct == "" && len(p) > 0 {
			ct = http.DetectContentType(p)
			ri.headerBuf.Set("Content-Type", ct)
		}
		if !isHTMLContentType(ct) || ri.bodyBuf.Len()+len(p) > maxInspectBodyBytes {
			ri.flushBufferWithoutBlocking()
			return ri.w.Write(p)
		}
		return ri.bodyBuf.Write(p)
	}

	// In report mode (or after committing), keep a bounded copy of HTML bodies for post-request XSS inspection.
	if isHTMLContentType(ri.w.Header().Get("Content-Type")) && ri.inspectCopy.Len() < maxInspectBodyBytes {
		rem := maxInspectBodyBytes - ri.inspectCopy.Len()
		if len(p) <= rem {
			_, _ = ri.inspectCopy.Write(p)
		} else {
			_, _ = ri.inspectCopy.Write(p[:rem])
		}
	}
	return ri.w.Write(p)
}

// Finish completes response inspection and flushes any buffered HTML response (or writes HTTP 403
// if an exploit was detected in block mode).
func (ri *responseInspector) Finish() {
	if ri.blocked {
		return
	}
	if ri.blockMode && ri.buffering && !ri.committed {
		raw := ri.bodyBuf.Bytes()
		// Inspect cookies + reflected XSS before sending the buffered HTML response.
		ri.inspectHeadersOnce(ri.headerBuf, false)
		if len(raw) > 0 && isHTMLContentType(ri.headerBuf.Get("Content-Type")) {
			htmlBody := decodeResponseBody(raw, ri.headerBuf.Get("Content-Encoding"))
			if htmlBody != "" {
				var blocked bool
				RunGuarded(func() {
					if f := CheckReflectedXSS(ri.rc, htmlBody, nil, true); f != nil && f.Blocked {
						blocked = true
					}
				})
				if blocked {
					ri.commitBlocked()
					return
				}
			}
		}
		ri.commitBufferedHeaders(ri.statusCode)
		if len(raw) > 0 {
			_, _ = ri.w.Write(raw)
		}
		return
	}

	// Non-buffered (report mode or already committed): inspect collected headers/body passively.
	if !ri.wroteHeader {
		return
	}
	hdrs := ri.w.Header()
	ri.inspectHeadersOnce(hdrs, false)
	if ri.inspectCopy.Len() > 0 && isHTMLContentType(hdrs.Get("Content-Type")) {
		htmlBody := decodeResponseBody(ri.inspectCopy.Bytes(), hdrs.Get("Content-Encoding"))
		if htmlBody != "" {
			RunGuarded(func() {
				_ = CheckReflectedXSS(ri.rc, htmlBody, nil, false)
			})
		}
	}
}

func (ri *responseInspector) inspectHeadersOnce(hdrs http.Header, blockable bool) bool {
	if ri.headersDone || !ActiveConfig().Enabled || Busy() || ri.rc == nil {
		return false
	}
	ri.headersDone = true
	blocked := false
	ownHost := ""
	isHTTPS := false
	if ri.req != nil {
		ownHost = ri.req.Host
		isHTTPS = isRequestHTTPS(ri.req)
	}
	RunGuarded(func() {
		if !ri.skipRedirect && ri.statusCode >= 300 && ri.statusCode < 400 {
			if target := hdrs.Get("Location"); target != "" {
				if f := CheckOpenRedirect(ri.rc, target, ownHost, nil, blockable); f != nil && f.Blocked {
					blocked = true
				}
			}
		}
		for _, sc := range hdrs.Values("Set-Cookie") {
			if ri.skipCookies != nil {
				name, _, _ := strings.Cut(strings.TrimSpace(strings.Split(sc, ";")[0]), "=")
				if ri.skipCookies[strings.TrimSpace(name)] {
					continue
				}
			}
			_ = CheckSetCookie(ri.rc, sc, isHTTPS, nil)
		}
	})
	return blocked
}

func (ri *responseInspector) commitBufferedHeaders(code int) {
	if ri.committed {
		return
	}
	dst := ri.w.Header()
	for k, vals := range ri.headerBuf {
		cp := make([]string, len(vals))
		copy(cp, vals)
		dst[k] = cp
	}
	ri.committed = true
	ri.buffering = false
	if code == 0 {
		code = http.StatusOK
	}
	ri.w.WriteHeader(code)
}

func (ri *responseInspector) flushBufferWithoutBlocking() {
	if ri.committed {
		return
	}
	ri.inspectHeadersOnce(ri.headerBuf, false)
	ri.commitBufferedHeaders(ri.statusCode)
	if ri.bodyBuf.Len() > 0 {
		raw := ri.bodyBuf.Bytes()
		if isHTMLContentType(ri.w.Header().Get("Content-Type")) && ri.inspectCopy.Len() < maxInspectBodyBytes {
			_, _ = ri.inspectCopy.Write(raw)
		}
		_, _ = ri.w.Write(raw)
		ri.bodyBuf.Reset()
	}
}

func (ri *responseInspector) commitBlocked() {
	ri.blocked = true
	ri.buffering = false
	ri.bodyBuf.Reset()
	if ri.committed {
		return
	}
	ri.committed = true
	method := http.MethodGet
	if ri.req != nil {
		method = ri.req.Method
	}
	writeBlockedHTTP(ri.w, method)
}

// WriteBlocked writes an HTTP 403 response if headers have not yet been committed.
func (ri *responseInspector) WriteBlocked() {
	ri.commitBlocked()
}

// Flush implements http.Flusher for streaming handlers (SSE, chunked responses).
func (ri *responseInspector) Flush() {
	if ri.blocked {
		return
	}
	if ri.buffering && !ri.committed {
		ri.flushBufferWithoutBlocking()
	}
	if fl, ok := ri.w.(http.Flusher); ok {
		fl.Flush()
	}
}

// Hijack implements http.Hijacker for WebSocket upgrades.
func (ri *responseInspector) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hj, ok := ri.w.(http.Hijacker); ok {
		ri.committed = true
		ri.buffering = false
		return hj.Hijack()
	}
	return nil, nil, fmt.Errorf("underlying http.ResponseWriter does not support Hijack")
}

// Unwrap returns the underlying http.ResponseWriter for Go 1.20+ http.ResponseController.
func (ri *responseInspector) Unwrap() http.ResponseWriter {
	return ri.w
}

func isRequestHTTPS(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		return true
	}
	if r.URL != nil && strings.EqualFold(r.URL.Scheme, "https") {
		return true
	}
	return false
}
