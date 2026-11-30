package kova

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
)

const (
	maxJSONDepth = 16
	maxJSONNodes = 500
	maxBodyBytes = 256 * 1024
)

var skipHeaders = map[string]bool{
	"host":                      true,
	"content-length":            true,
	"content-type":              true,
	"connection":                true,
	"accept":                    true,
	"accept-encoding":           true,
	"accept-language":           true,
	"transfer-encoding":         true,
	"cache-control":             true,
	"pragma":                    true,
	"upgrade-insecure-requests": true,
	"cookie":                    true,
}

// SourcesFromQuery extracts query parameter sources from a raw URL or query string.
func SourcesFromQuery(rawURLOrQuery string) []Source {
	if rawURLOrQuery == "" {
		return nil
	}
	qs := rawURLOrQuery
	if idx := strings.IndexByte(qs, '?'); idx >= 0 {
		qs = qs[idx+1:]
	}
	if qs == "" {
		return nil
	}
	var out []Source
	for _, pair := range strings.Split(qs, "&") {
		if pair == "" {
			continue
		}
		k, v, hasEq := strings.Cut(pair, "=")
		key := safeQueryUnescape(k)
		val := ""
		if hasEq {
			val = safeQueryUnescape(v)
		}
		if val != "" {
			out = append(out, Source{Origin: "query", Name: key, Value: val})
		}
	}
	return out
}

// SourcesFromParams converts route path parameters into path sources.
func SourcesFromParams(params map[string]string) []Source {
	if len(params) == 0 {
		return nil
	}
	out := make([]Source, 0, len(params))
	for k, v := range params {
		if v != "" {
			out = append(out, Source{Origin: "path", Name: k, Value: v})
		}
	}
	return out
}

// SourcesFromHeader extracts first-wins headers and leniently parsed Cookie values from http.Header.
func SourcesFromHeader(h http.Header) []Source {
	if len(h) == 0 {
		return nil
	}
	var out []Source
	seen := make(map[string]bool)
	for rawKey, vals := range h {
		lk := strings.ToLower(strings.TrimSpace(rawKey))
		if lk == "" || len(vals) == 0 {
			continue
		}
		if lk == "cookie" {
			for _, c := range vals {
				out = append(out, SourcesFromCookieHeader(c)...)
			}
			continue
		}
		if skipHeaders[lk] || seen[lk] {
			continue
		}
		if vals[0] != "" {
			seen[lk] = true
			out = append(out, Source{Origin: "header", Name: lk, Value: vals[0]})
		}
	}
	return out
}

// SourcesFromCookieHeader leniently parses a Cookie header without dropping non-RFC attack payloads.
func SourcesFromCookieHeader(header string) []Source {
	if header == "" {
		return nil
	}
	var out []Source
	for _, chunk := range strings.Split(header, ";") {
		chunk = strings.TrimSpace(chunk)
		name, val, ok := strings.Cut(chunk, "=")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		val = strings.TrimSpace(val)
		if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
			val = val[1 : len(val)-1]
		}
		if unescaped := safeQueryUnescape(val); unescaped != "" {
			val = unescaped
		}
		if name != "" && val != "" {
			out = append(out, Source{Origin: "cookie", Name: name, Value: val})
		}
	}
	return out
}

// SourcesFromBody extracts sources from form-urlencoded, multipart (including uploaded filenames),
// JSON (bounded BFS), or XML bodies.
func SourcesFromBody(data []byte, contentType string) []Source {
	if len(data) == 0 {
		return nil
	}
	if len(data) > maxBodyBytes {
		data = data[:maxBodyBytes]
	}
	mediaType, params, _ := mime.ParseMediaType(contentType)
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))

	switch {
	case mediaType == "application/x-www-form-urlencoded":
		return sourcesFromForm(string(data))
	case strings.HasPrefix(mediaType, "multipart/"):
		if boundary := params["boundary"]; boundary != "" {
			return sourcesFromMultipart(data, boundary)
		}
	}

	trimmed := bytes.TrimSpace(data)
	isJSON := mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
	if isJSON || (len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')) {
		var parsed any
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&parsed); err == nil {
			if srcs := SourcesFromJSON(parsed); len(srcs) > 0 {
				return srcs
			}
		}
	}

	isXML := mediaType == "application/xml" || mediaType == "text/xml" || strings.HasSuffix(mediaType, "+xml")
	if isXML || (len(trimmed) > 0 && trimmed[0] == '<') {
		return sourcesFromXML(trimmed)
	}
	return nil
}

func sourcesFromForm(raw string) []Source {
	var out []Source
	for _, pair := range strings.Split(raw, "&") {
		if pair == "" {
			continue
		}
		k, v, hasEq := strings.Cut(pair, "=")
		if !hasEq {
			continue
		}
		key := safeQueryUnescape(k)
		val := safeQueryUnescape(v)
		if val != "" {
			out = append(out, Source{Origin: "form", Name: key, Value: val})
		}
	}
	return out
}

func sourcesFromMultipart(data []byte, boundary string) []Source {
	var out []Source
	mr := multipart.NewReader(bytes.NewReader(data), boundary)
	for i := 0; i < 100; i++ {
		part, err := mr.NextPart()
		if err != nil {
			break
		}
		name := part.FormName()
		filename := rawMultipartFilename(part)
		if filename != "" {
			out = append(out, Source{Origin: "filename", Name: name, Value: filename})
		} else if name != "" {
			buf, _ := io.ReadAll(io.LimitReader(part, maxBodyBytes))
			if len(buf) > 0 {
				out = append(out, Source{Origin: "form", Name: name, Value: string(buf)})
			}
		}
		_ = part.Close()
	}
	return out
}

// SourcesFromJSON performs a bounded BFS walk over decoded JSON values, capturing strings,
// numbers, and MongoDB-style $-operator keys without risking stack overflow or DoS.
func SourcesFromJSON(root any) []Source {
	if root == nil {
		return nil
	}
	type item struct {
		node  any
		path  string
		depth int
	}
	queue := []item{{node: root, path: "$", depth: 0}}
	var out []Source
	visited := 0

	for len(queue) > 0 && visited < maxJSONNodes {
		cur := queue[0]
		queue = queue[1:]
		visited++

		switch v := cur.node.(type) {
		case string:
			if v != "" {
				out = append(out, Source{Origin: "json", Name: cur.path, Value: v})
			}
		case json.Number:
			if s := v.String(); s != "" {
				out = append(out, Source{Origin: "json", Name: cur.path, Value: s})
			}
		case float64:
			out = append(out, Source{Origin: "json", Name: cur.path, Value: fmt.Sprintf("%g", v)})
		case int:
			out = append(out, Source{Origin: "json", Name: cur.path, Value: fmt.Sprintf("%d", v)})
		case int64:
			out = append(out, Source{Origin: "json", Name: cur.path, Value: fmt.Sprintf("%d", v)})
		case map[string]any:
			hasOp := false
			for k := range v {
				if strings.HasPrefix(k, "$") {
					hasOp = true
					out = append(out, Source{Origin: "json", Name: cur.path + "." + k, Value: k})
				}
			}
			if hasOp {
				if encoded, err := json.Marshal(v); err == nil && len(encoded) <= maxBodyBytes {
					out = append(out, Source{Origin: "json", Name: cur.path, Value: string(encoded)})
				}
			}
			if cur.depth < maxJSONDepth {
				for k, child := range v {
					if visited+len(queue) >= maxJSONNodes*2 {
						break
					}
					nextPath := cur.path + "." + k
					if len(nextPath) > 256 {
						nextPath = cur.path
					}
					queue = append(queue, item{node: child, path: nextPath, depth: cur.depth + 1})
				}
			}
		case []any:
			if cur.depth < maxJSONDepth {
				for i, child := range v {
					if visited+len(queue) >= maxJSONNodes*2 {
						break
					}
					nextPath := fmt.Sprintf("%s[%d]", cur.path, i)
					if len(nextPath) > 256 {
						nextPath = cur.path
					}
					queue = append(queue, item{node: child, path: nextPath, depth: cur.depth + 1})
				}
			}
		}
	}
	return out
}

func sourcesFromXML(raw []byte) []Source {
	out := []Source{{Origin: "body", Name: "body", Value: string(raw)}}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	count := 0
	for count < 200 {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if cd, ok := tok.(xml.CharData); ok {
			if txt := strings.TrimSpace(string(cd)); txt != "" {
				out = append(out, Source{Origin: "xml", Name: "xml", Value: txt})
				count++
			}
		}
	}
	return out
}

// PeekAndRestoreBody reads up to maxBodyBytes from r.Body without losing any data for downstream
// handlers (the read bytes are re-prepended in front of any remaining unread stream).
func PeekAndRestoreBody(r *http.Request) []byte {
	if r == nil || r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	orig := r.Body
	buf, err := io.ReadAll(io.LimitReader(orig, maxBodyBytes))
	if err != nil && len(buf) == 0 {
		r.Body = orig
		return nil
	}
	r.Body = struct {
		io.Reader
		io.Closer
	}{
		Reader: io.MultiReader(bytes.NewReader(buf), orig),
		Closer: orig,
	}
	return buf
}

// ExtractHTTPRequestSources extracts query, path (Go 1.22+ ServeMux wildcards), header, cookie,
// and body sources from an *http.Request while preserving r.Body intact for the application handler.
func ExtractHTTPRequestSources(r *http.Request) []Source {
	if r == nil {
		return nil
	}
	var body []byte
	if r.Body != nil && r.Body != http.NoBody {
		body = PeekAndRestoreBody(r)
	}
	return ExtractHTTPRequestSourcesWithBody(r, body, r.Header.Get("Content-Type"))
}

// ExtractHTTPRequestSourcesWithBody extracts query, Go 1.22+ path values, headers, cookies, and
// pre-peeked body sources from an *http.Request.
func ExtractHTTPRequestSourcesWithBody(r *http.Request, body []byte, contentType string) []Source {
	if r == nil {
		return nil
	}
	var out []Source
	if r.URL != nil && r.URL.RawQuery != "" {
		out = append(out, SourcesFromQuery(r.URL.RawQuery)...)
	}
	if pat := requestPattern(r); pat != "" {
		for _, name := range patternWildcardNames(pat) {
			if val := r.PathValue(name); val != "" {
				out = append(out, Source{Origin: "path", Name: name, Value: val})
			}
		}
	}
	out = append(out, SourcesFromHeader(r.Header)...)
	if len(body) > 0 {
		out = append(out, SourcesFromBody(body, contentType)...)
	}
	return out
}

func patternWildcardNames(pattern string) []string {
	var names []string
	for i := 0; i < len(pattern); i++ {
		if pattern[i] != '{' {
			continue
		}
		end := strings.IndexByte(pattern[i+1:], '}')
		if end <= 0 {
			break
		}
		name := pattern[i+1 : i+1+end]
		name = strings.TrimSuffix(name, "...")
		if name != "" && name != "$" {
			names = append(names, name)
		}
		i += end + 1
	}
	return names
}

func safeQueryUnescape(raw string) string {
	if u, err := url.QueryUnescape(raw); err == nil {
		return u
	}
	return raw
}

func rawMultipartFilename(part *multipart.Part) string {
	if cd := part.Header.Get("Content-Disposition"); cd != "" {
		if _, params, err := mime.ParseMediaType(cd); err == nil {
			if fn := params["filename"]; fn != "" {
				return fn
			}
		}
	}
	return part.FileName()
}
