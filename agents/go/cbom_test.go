package kova

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/javixeneize/kova/agents/go/internal/toolexec"
)

func makeTestJWT(headerJSON, payloadJSON, sig string) string {
	b64 := base64.RawURLEncoding.EncodeToString
	return b64([]byte(headerJSON)) + "." + b64([]byte(payloadJSON)) + "." + b64([]byte(sig))
}

func TestGoCBOMHooksDeduplicationAndCycloneDX(t *testing.T) {
	Reset()
	defer Reset()
	SetConfig(Config{
		Enabled:     true,
		CBOMEnabled: true,
		Service:     "go-cbom-test",
		Environment: "ci",
		Release:     "v0.4.0",
		Output:      "/dev/null",
		Quiet:       true,
	})

	_ = HookMD5Sum([]byte("legacy"))
	for i := 0; i < 4; i++ {
		_ = HookSHA256Sum256([]byte("modern"))
	}
	mac := HookHMACNew(sha256.New, []byte("secret-key"))
	_, _ = mac.Write([]byte("msg"))
	_ = mac.Sum(nil)

	block, err := HookAESNewCipher(make([]byte, 32))
	if err != nil {
		t.Fatalf("HookAESNewCipher: %v", err)
	}
	if _, err := HookCipherNewGCM(block); err != nil {
		t.Fatalf("HookCipherNewGCM: %v", err)
	}
	if _, err := HookDESNewTripleDESCipher(make([]byte, 24)); err != nil {
		t.Fatalf("HookDESNewTripleDESCipher: %v", err)
	}
	if _, err := HookRC4NewCipher([]byte("secret-rc4-key")); err != nil {
		t.Fatalf("HookRC4NewCipher: %v", err)
	}
	if _, err := HookRSAGenerateKey(rand.Reader, 2048); err != nil {
		t.Fatalf("HookRSAGenerateKey(2048): %v", err)
	}
	if _, err := HookECDSAGenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatalf("HookECDSAGenerateKey: %v", err)
	}
	if _, _, err := HookEd25519GenerateKey(rand.Reader); err != nil {
		t.Fatalf("HookEd25519GenerateKey: %v", err)
	}

	RecordTLSConnectionState(tls.ConnectionState{
		Version:     tls.VersionTLS13,
		CipherSuite: tls.TLS_AES_256_GCM_SHA384,
		ServerName:  "api.payments.example",
	}, "api.payments.example:443")

	snap := CBOMSnapshot()
	byAlg := make(map[string]CryptoAsset)
	for _, a := range snap {
		byAlg[a.Algorithm] = a
	}

	if _, ok := byAlg["MD5"]; !ok {
		t.Fatalf("expected MD5 asset, got %+v", snap)
	}
	sha, ok := byAlg["SHA-256"]
	if !ok {
		t.Fatalf("expected SHA-256 asset")
	}
	if sha.Uses != 4 {
		t.Fatalf("expected deduplicated SHA-256 uses=4, got %d", sha.Uses)
	}
	if !strings.HasSuffix(sha.File, "cbom_test.go") || sha.Line <= 0 {
		t.Fatalf("expected cbom_test.go line attribution, got file=%q line=%d", sha.File, sha.Line)
	}
	if hm, ok := byAlg["HMAC-SHA256"]; !ok || hm.Primitive != "mac" {
		t.Fatalf("expected HMAC-SHA256 mac, got %+v", hm)
	}
	if aes256, ok := byAlg["AES-256"]; !ok || aes256.KeyBits != 256 {
		t.Fatalf("expected AES-256 256-bit asset, got %+v", aes256)
	}
	if gcm, ok := byAlg["AES-GCM"]; !ok || gcm.Mode != "gcm" || gcm.Primitive != "ae" {
		t.Fatalf("expected AES-GCM ae asset, got %+v", gcm)
	}
	if _, ok := byAlg["3DES"]; !ok {
		t.Fatalf("expected 3DES asset")
	}
	if _, ok := byAlg["RC4"]; !ok {
		t.Fatalf("expected RC4 asset")
	}
	if rsa2k, ok := byAlg["RSA-2048"]; !ok || rsa2k.KeyBits != 2048 {
		t.Fatalf("expected RSA-2048 asset, got %+v", rsa2k)
	}
	if ec, ok := byAlg["ECDSA-P-256"]; !ok || ec.KeyBits != 256 {
		t.Fatalf("expected ECDSA-P-256 asset, got %+v", ec)
	}
	if _, ok := byAlg["Ed25519"]; !ok {
		t.Fatalf("expected Ed25519 asset")
	}
	tlsAsset, ok := byAlg["TLSv1.3"]
	if !ok || tlsAsset.AssetType != "protocol" || tlsAsset.CipherSuite != "TLS_AES_256_GCM_SHA384" {
		t.Fatalf("expected TLSv1.3 protocol asset, got %+v", tlsAsset)
	}

	// Verify CycloneDX 1.6 serialization + local file write.
	tmpDir := t.TempDir()
	outPath := filepath.Join(tmpDir, "go.cdx.json")
	if err := WriteCBOM(outPath); err != nil {
		t.Fatalf("WriteCBOM: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var doc struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Metadata    struct {
			Component struct {
				Name string `json:"name"`
			} `json:"component"`
		} `json:"metadata"`
		Components []struct {
			Name       string `json:"name"`
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("Unmarshal CBOM: %v", err)
	}
	if doc.BomFormat != "CycloneDX" || doc.SpecVersion != "1.6" {
		t.Fatalf("unexpected CycloneDX header: %+v", doc)
	}
	if doc.Metadata.Component.Name != "go-cbom-test" {
		t.Fatalf("unexpected component name: %q", doc.Metadata.Component.Name)
	}
	risks := make(map[string]string)
	for _, c := range doc.Components {
		for _, p := range c.Properties {
			if p.Name == "kova:risk" {
				risks[c.Name] = p.Value
			}
		}
	}
	if risks["MD5"] != "weak" || risks["3DES"] != "weak" || risks["RC4"] != "weak" {
		t.Fatalf("expected weak risk for MD5/3DES/RC4, got %+v", risks)
	}
	if risks["RSA-2048"] != "quantum-vulnerable" || risks["Ed25519"] != "quantum-vulnerable" || risks["TLSv1.3"] != "quantum-vulnerable" {
		t.Fatalf("expected quantum-vulnerable risk for RSA-2048/Ed25519/TLSv1.3, got %+v", risks)
	}
	if risks["SHA-256"] != "quantum-safe" || risks["AES-GCM"] != "quantum-safe" || risks["HMAC-SHA256"] != "quantum-safe" {
		t.Fatalf("expected quantum-safe risk for SHA-256/AES-GCM/HMAC-SHA256, got %+v", risks)
	}
}

func TestGoCBOMGuardIsolationAndJWT(t *testing.T) {
	Reset()
	defer Reset()

	RunGuarded(func() {
		_ = HookSHA256Sum256([]byte("internal-agent-hash"))
		_ = HookMD5Sum([]byte("internal-agent-md5"))
	})
	if snap := CBOMSnapshot(); len(snap) != 0 {
		t.Fatalf("expected guarded calls to be excluded from CBOM, got %+v", snap)
	}

	rsTok := makeTestJWT(`{"alg":"RS256","typ":"JWT"}`, `{"sub":"u1"}`, "fake-rsa-sig")
	rc := NewRequestContext("net/http", "GET", "/me", func() []Source {
		return []Source{{Origin: "header", Name: "Authorization", Value: "Bearer " + rsTok}}
	}, nil)
	InspectResponse(rc, 200, http.Header{}, nil, "example.com", true, &Location{
		File: "auth.go", Relative: "auth.go", Line: 42, Function: "MeHandler",
	}, false)

	snap := CBOMSnapshot()
	if len(snap) != 1 || snap[0].Algorithm != "RS256" || snap[0].Library != "jwt" {
		t.Fatalf("expected healthy RS256 JWT asset recorded, got %+v", snap)
	}
}

func TestGoCBOMCollectorDeliveryAndShutdownWrite(t *testing.T) {
	Reset()
	defer Reset()

	var (
		mu       sync.Mutex
		bodies   [][]byte
		authHdrs []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/crypto" {
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			bodies = append(bodies, b)
			authHdrs = append(authHdrs, r.Header.Get("Authorization"))
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"stored":2,"new":2}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	outPath := filepath.Join(t.TempDir(), "shutdown.cdx.json")
	SetConfig(Config{
		Enabled:           true,
		CBOMEnabled:       true,
		CBOMOutput:        outPath,
		Service:           "billing-go",
		Environment:       "staging",
		Release:           "v1.2.3",
		Collector:         srv.URL,
		Token:             "go-cbom-tok",
		PolicyPollSeconds: 0,
		FlushOnRequest:    true,
		Output:            "/dev/null",
		Quiet:             true,
	})

	_ = HookMD5Sum([]byte("a"))
	_ = HookSHA256Sum256([]byte("b"))
	Shutdown()

	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 1 {
		t.Fatalf("expected 1 POST /api/crypto request, got %d", len(bodies))
	}
	if authHdrs[0] != "Bearer go-cbom-tok" {
		t.Fatalf("unexpected Authorization header: %q", authHdrs[0])
	}
	var payload struct {
		Service     string        `json:"service"`
		Language    string        `json:"language"`
		Environment string        `json:"environment"`
		Release     string        `json:"release"`
		Assets      []CryptoAsset `json:"assets"`
	}
	if err := json.Unmarshal(bodies[0], &payload); err != nil {
		t.Fatalf("Unmarshal payload: %v", err)
	}
	if payload.Service != "billing-go" || payload.Language != "go" || payload.Environment != "staging" || payload.Release != "v1.2.3" {
		t.Fatalf("unexpected metadata in payload: %+v", payload)
	}
	if len(payload.Assets) != 2 {
		t.Fatalf("expected 2 crypto assets in payload, got %d", len(payload.Assets))
	}
	if _, err := os.Stat(outPath); err != nil {
		t.Fatalf("expected Shutdown() to write CBOM file at %s: %v", outPath, err)
	}
}

func TestGoCBOMConfigEnvAndToolexecRewrites(t *testing.T) {
	cfgDefault := ConfigFromEnv(func(string) string { return "" })
	if !cfgDefault.CBOMEnabled || cfgDefault.CBOMOutput != "" {
		t.Fatalf("unexpected default CBOM config: %+v", cfgDefault)
	}
	cfgCustom := ConfigFromEnv(func(k string) string {
		switch k {
		case "IAST_CBOM":
			return "0"
		case "IAST_CBOM_OUTPUT":
			return "out/app.cdx.json"
		default:
			return ""
		}
	})
	if cfgCustom.CBOMEnabled || !strings.HasSuffix(cfgCustom.CBOMOutput, filepath.Join("out", "app.cdx.json")) {
		t.Fatalf("unexpected custom CBOM config: %+v", cfgCustom)
	}

	// Verify -toolexec AST rewriter instruments crypto/* and crypto/tls calls cleanly.
	src := `package sample

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"io"
)

func Demo(r io.Reader) {
	_ = sha256.Sum256([]byte("x"))
	_ = hmac.New(sha256.New, []byte("k"))
	_, _ = aes.NewCipher(make([]byte, 32))
	_, _ = rsa.GenerateKey(r, 2048)
	_, _ = tls.Dial("tcp", "example.com:443", nil)
}
`
	rewritten, changed, err := toolexec.RewriteFile("sample.go", []byte(src), toolexec.RewriteOptions{})
	if err != nil {
		t.Fatalf("RewriteFile: %v", err)
	}
	if !changed {
		t.Fatalf("expected RewriteFile to modify crypto calls")
	}
	out := string(rewritten)
	for _, want := range []string{
		"_kova.HookSHA256Sum256(",
		"_kova.HookHMACNew(",
		"_kova.HookAESNewCipher(",
		"_kova.HookRSAGenerateKey(",
		"_kova.HookTLSDial(",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("rewritten code missing %q:\n%s", want, out)
		}
	}
	// Avoid unused time import lint if needed
	_ = time.Second
}
