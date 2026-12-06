package detection

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"hash"
	"net"
	"net/url"
	"strings"
	"sync"
)

// APIVerdict describes a CORS misconfiguration or insecure JWT finding verdict.
type APIVerdict struct {
	Kind    string
	Message string
	Summary string
}

var twoLabelTLDs = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
	"com.au": true, "net.au": true, "org.au": true, "edu.au": true,
	"com.br": true, "net.br": true, "org.br": true,
	"co.jp": true, "ne.jp": true, "or.jp": true,
	"co.nz": true, "co.in": true, "com.mx": true, "com.es": true, "com.ar": true,
}

var loopbackHosts = map[string]bool{
	"localhost": true,
	"127.0.0.1": true,
	"::1":       true,
}

var weakJWTSecrets = []string{
	"secret",
	"secret123",
	"password",
	"123456",
	"changeme",
	"jwt_secret",
	"jwt-secret",
	"supersecret",
	"mysecret",
	"default",
	"test",
	"admin",
	"dev",
	"your-256-bit-secret",
	"shhhhh",
}

const (
	maxJWTLen         = 16 * 1024
	maxWeakCacheItems = 2048
)

var (
	weakCacheMu sync.Mutex
	weakCache   = make(map[string]bool)
)

func stripHostPortLower(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" {
		return ""
	}
	if strings.Contains(h, "://") {
		u, err := url.Parse(h)
		if err != nil {
			return ""
		}
		return strings.TrimRight(strings.Trim(strings.ToLower(u.Hostname()), "[]"), ".")
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		return strings.TrimRight(strings.Trim(host, "[]"), ".")
	}
	return strings.TrimRight(strings.Trim(h, "[]"), ".")
}

func originHostname(origin string) string {
	raw := strings.TrimSpace(origin)
	if raw == "" || strings.EqualFold(raw, "null") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	return strings.TrimRight(strings.Trim(strings.ToLower(u.Hostname()), "[]"), ".")
}

func registrableSite(host string) string {
	rawParts := strings.Split(host, ".")
	parts := make([]string, 0, len(rawParts))
	for _, p := range rawParts {
		if p != "" {
			parts = append(parts, p)
		}
	}
	if len(parts) < 2 {
		return ""
	}
	lastTwo := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if twoLabelTLDs[lastTwo] && len(parts) >= 3 {
		return parts[len(parts)-3] + "." + lastTwo
	}
	return lastTwo
}

// IsSameSite reports whether origin shares the same host, loopback dev host, or registrable site as ownHost.
func IsSameSite(origin, ownHost string) bool {
	origHost := originHostname(origin)
	own := stripHostPortLower(ownHost)
	if origHost == "" || own == "" {
		return false
	}
	if origHost == own {
		return true
	}
	if loopbackHosts[origHost] && loopbackHosts[own] {
		return true
	}
	if net.ParseIP(origHost) != nil || net.ParseIP(own) != nil {
		return false
	}
	siteOrig := registrableSite(origHost)
	siteOwn := registrableSite(own)
	return siteOrig != "" && siteOrig == siteOwn
}

// ClassifyCORS evaluates Access-Control-Allow-Origin and Access-Control-Allow-Credentials headers.
func ClassifyCORS(origin, ownHost, allowOrigin string, allowCredentials bool) *APIVerdict {
	if !allowCredentials {
		return nil
	}
	acao := strings.TrimSpace(allowOrigin)
	if acao == "" {
		return nil
	}
	if acao == "*" {
		return &APIVerdict{
			Kind:    "vulnerable",
			Message: "CORS sets wildcard '*' alongside Access-Control-Allow-Credentials: true",
		}
	}
	if strings.EqualFold(acao, "null") {
		return &APIVerdict{
			Kind:    "exploit",
			Message: "CORS allows the 'null' origin with Access-Control-Allow-Credentials: true",
		}
	}
	reqOrig := strings.TrimSpace(origin)
	if reqOrig != "" && strings.EqualFold(acao, reqOrig) {
		if !IsSameSite(reqOrig, ownHost) {
			return &APIVerdict{
				Kind:    "exploit",
				Message: "CORS reflected an untrusted cross-site Origin header with Access-Control-Allow-Credentials: true",
			}
		}
	}
	return nil
}

// ExtractJWTCandidate returns a compact JWS string (`a.b.c` starting with `eyJ`) or "".
func ExtractJWTCandidate(raw string) string {
	val := strings.TrimSpace(raw)
	if val == "" || len(val) > maxJWTLen {
		return ""
	}
	if len(val) >= 7 && strings.EqualFold(val[:7], "bearer ") {
		val = strings.TrimSpace(val[7:])
	}
	if !strings.HasPrefix(val, "eyJ") {
		return ""
	}
	parts := strings.Split(val, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	return val
}

func decodeB64URL(seg string) []byte {
	if seg == "" || len(seg) > 8192 {
		return nil
	}
	clean := strings.TrimRight(seg, "=")
	b, err := base64.RawURLEncoding.DecodeString(clean)
	if err != nil {
		return nil
	}
	return b
}

func isDangerousKid(kid string) bool {
	if kid == "" {
		return false
	}
	low := strings.ToLower(kid)
	if strings.Contains(kid, "..") || strings.HasPrefix(kid, "/") || strings.HasPrefix(kid, "\\") {
		return true
	}
	for _, tok := range []string{"'", "\"", ";", "--", "union ", "/dev/null", "/etc/"} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

func hmacFactory(alg string) func() hash.Hash {
	switch alg {
	case "HS256":
		return sha256.New
	case "HS384":
		return sha512.New384
	case "HS512":
		return sha512.New
	default:
		return nil
	}
}

func matchesWeakSecret(alg, signingInput, sigB64 string) bool {
	factory := hmacFactory(alg)
	if factory == nil {
		return false
	}
	sigBytes := decodeB64URL(sigB64)
	if len(sigBytes) == 0 {
		return false
	}
	sum := sha256.Sum256([]byte(signingInput))
	cacheKey := alg + ":" + sigB64 + ":" + hex.EncodeToString(sum[:8])

	weakCacheMu.Lock()
	if cached, ok := weakCache[cacheKey]; ok {
		weakCacheMu.Unlock()
		return cached
	}
	weakCacheMu.Unlock()

	data := []byte(signingInput)
	matched := false
	for _, secret := range weakJWTSecrets {
		mac := hmac.New(factory, []byte(secret))
		_, _ = mac.Write(data)
		if hmac.Equal(mac.Sum(nil), sigBytes) {
			matched = true
			break
		}
	}

	weakCacheMu.Lock()
	if len(weakCache) >= maxWeakCacheItems {
		weakCache = make(map[string]bool)
	}
	weakCache[cacheKey] = matched
	weakCacheMu.Unlock()
	return matched
}

// ExtractJWTAlgorithm parses a compact JWS header and returns its `alg` value, or "" if invalid.
func ExtractJWTAlgorithm(rawToken string) string {
	token := ExtractJWTCandidate(rawToken)
	if token == "" {
		return ""
	}
	hB64, _, ok := strings.Cut(token, ".")
	if !ok || hB64 == "" {
		return ""
	}
	headerBytes := decodeB64URL(hB64)
	if len(headerBytes) == 0 {
		return ""
	}
	var header map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil || header == nil {
		return ""
	}
	alg, ok := header["alg"].(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(alg)
}

// ClassifyJWT inspects a JWT presented on an accepted (HTTP 2xx/3xx) request.
// Never includes raw tokens or payload claims in the returned summary.
func ClassifyJWT(rawToken string, status int) *APIVerdict {
	if status < 200 || status >= 400 {
		return nil
	}
	token := ExtractJWTCandidate(rawToken)
	if token == "" {
		return nil
	}
	parts := strings.Split(token, ".")
	hB64, pB64, sB64 := parts[0], parts[1], parts[2]
	headerBytes := decodeB64URL(hB64)
	if len(headerBytes) == 0 {
		return nil
	}
	var header map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil || header == nil {
		return nil
	}
	algRaw, ok := header["alg"]
	if !ok || algRaw == nil {
		return nil
	}
	alg, ok := algRaw.(string)
	if !ok {
		return nil
	}
	alg = strings.TrimSpace(alg)
	algLower := strings.ToLower(alg)
	algUpper := strings.ToUpper(alg)

	if algLower == "none" {
		return &APIVerdict{
			Kind:    "exploit",
			Message: "Application accepted an unsigned JWT with alg='none'",
			Summary: "JWT alg=" + alg + " (unsigned)",
		}
	}
	if sB64 == "" {
		return &APIVerdict{
			Kind:    "exploit",
			Message: "Application accepted an unsigned JWT with empty signature (alg=" + alg + ")",
			Summary: "JWT alg=" + alg + " (empty signature)",
		}
	}
	if _, isMap := header["jwk"].(map[string]any); isMap {
		return &APIVerdict{
			Kind:    "exploit",
			Message: "Application accepted a JWT carrying an attacker-controlled 'jwk' header",
			Summary: "JWT alg=" + alg + " (embedded jwk)",
		}
	}
	for _, keyHdr := range []string{"jku", "x5u"} {
		if v, ok := header[keyHdr].(string); ok && strings.TrimSpace(v) != "" {
			return &APIVerdict{
				Kind:    "exploit",
				Message: "Application accepted a JWT specifying a remote '" + keyHdr + "' key URL",
				Summary: "JWT alg=" + alg + " (" + keyHdr + " header)",
			}
		}
	}
	if kid, ok := header["kid"].(string); ok && isDangerousKid(kid) {
		return &APIVerdict{
			Kind:    "exploit",
			Message: "Application accepted a JWT with an injection payload in the 'kid' header",
			Summary: "JWT alg=" + alg + " (unsafe kid)",
		}
	}
	if hmacFactory(algUpper) != nil && matchesWeakSecret(algUpper, hB64+"."+pB64, sB64) {
		return &APIVerdict{
			Kind:    "vulnerable",
			Message: "Application accepted a " + algUpper + " JWT signed with a well-known weak secret",
			Summary: "JWT alg=" + algUpper + " (weak HMAC secret)",
		}
	}
	return nil
}
