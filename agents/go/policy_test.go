package kova

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestConfigShouldBlockDefaultsAndLists(t *testing.T) {
	envMap := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}

	blockAll := ConfigFromEnv(envMap(map[string]string{"IAST_MODE": "block"}))
	if !blockAll.ShouldBlock("sql-injection", "exploit", true) {
		t.Fatal("expected sql-injection blocked by default in block mode")
	}
	if !blockAll.ShouldBlock("reflected-xss", "exploit", true) {
		t.Fatal("expected reflected-xss blocked by default in block mode")
	}
	if blockAll.ShouldBlock("sql-injection", "vulnerable", true) {
		t.Fatal("vulnerable findings must never be blocked")
	}
	if blockAll.ShouldBlock("weak-hash", "exploit", false) {
		t.Fatal("non-blockable findings must never be blocked")
	}

	report := ConfigFromEnv(envMap(map[string]string{"IAST_MODE": "report"}))
	if report.ShouldBlock("sql-injection", "exploit", true) {
		t.Fatal("report mode must never block")
	}

	unblocked := ConfigFromEnv(envMap(map[string]string{
		"IAST_MODE":          "block",
		"IAST_UNBLOCK_RULES": "reflected-xss, open-redirect",
	}))
	if !unblocked.ShouldBlock("sql-injection", "exploit", true) {
		t.Fatal("sql-injection should remain blocked")
	}
	if unblocked.ShouldBlock("reflected-xss", "exploit", true) {
		t.Fatal("reflected-xss should be unblocked")
	}
	if unblocked.ShouldBlock("open-redirect", "exploit", true) {
		t.Fatal("open-redirect should be unblocked")
	}

	allowlist := ConfigFromEnv(envMap(map[string]string{
		"IAST_MODE":          "block",
		"IAST_BLOCK_RULES":   "sql-injection,command-injection",
		"IAST_UNBLOCK_RULES": "command-injection",
	}))
	if !allowlist.ShouldBlock("sql-injection", "exploit", true) {
		t.Fatal("sql-injection should be blocked by allowlist")
	}
	if allowlist.ShouldBlock("command-injection", "exploit", true) {
		t.Fatal("unblock_rules should override block_rules")
	}
	if allowlist.ShouldBlock("ssrf", "exploit", true) {
		t.Fatal("ssrf should not be blocked outside allowlist")
	}
}

func TestGlobMatchAndExcludePathsLinear(t *testing.T) {
	if !GlobMatch("/health", "/health") {
		t.Fatal("exact match failed")
	}
	if GlobMatch("/health", "/healthz") {
		t.Fatal("exact match matched prefix")
	}
	if !GlobMatch("/health*", "/healthz") {
		t.Fatal("suffix wildcard failed")
	}
	if !GlobMatch("/static/*", "/static/js/app.js") {
		t.Fatal("nested wildcard failed")
	}
	if GlobMatch("/static/*", "/static") {
		t.Fatal("slash wildcard matched bare prefix")
	}
	if !GlobMatch("/api/*/status", "/api/v1/status") {
		t.Fatal("middle wildcard failed")
	}
	evilPat := "*" + strings.Repeat("a*", 25) + "b"
	evilTxt := strings.Repeat("a", 500)
	if GlobMatch(evilPat, evilTxt) {
		t.Fatal("adversarial glob should not match")
	}

	cfg := ConfigFromEnv(func(k string) string {
		if k == "IAST_EXCLUDE_PATHS" {
			return "/health, /metrics, /static/*"
		}
		return ""
	})
	if !cfg.IsPathExcluded("/health") || !cfg.IsPathExcluded("/health?probe=1") || !cfg.IsPathExcluded("/static/app.js") {
		t.Fatal("expected excluded paths to match")
	}
	if cfg.IsPathExcluded("/users/1") {
		t.Fatal("unexpected exclusion of /users/1")
	}
	if cfg.ShouldInspectPath("/health") || !cfg.ShouldInspectPath("/users/1") {
		t.Fatal("ShouldInspectPath mismatch")
	}
}

func TestConfigEnvReleaseAndServerlessPollDefaults(t *testing.T) {
	normal := ConfigFromEnv(func(k string) string {
		switch k {
		case "IAST_ENV":
			return "Production"
		case "IAST_RELEASE":
			return "v4.0.0-abc"
		case "IAST_COLLECTOR":
			return "http://127.0.0.1:8800"
		}
		return ""
	})
	if normal.Environment != "production" || normal.Release != "v4.0.0-abc" || normal.PolicyPollSeconds != 30 {
		t.Fatalf("unexpected normal config: env=%q rel=%q poll=%d", normal.Environment, normal.Release, normal.PolicyPollSeconds)
	}

	faas := ConfigFromEnv(func(k string) string {
		if k == "AWS_LAMBDA_FUNCTION_NAME" {
			return "go-checkout"
		}
		return ""
	})
	if faas.PolicyPollSeconds != 0 {
		t.Fatalf("expected serverless poll default 0, got %d", faas.PolicyPollSeconds)
	}
}

func TestLivePolicyPollerHTTPMiddlewareUnblockExcludeKillSwitchAndReset(t *testing.T) {
	Reset()
	defer Reset()

	var (
		mu               sync.Mutex
		curEtag          = `"v1-go"`
		curStatus        = http.StatusOK
		seenAuth         []string
		seenInm          []string
		receivedFindings []Finding
	)
	modeBlock := "block"
	enabledTrue := true
	enabledFalse := false
	emptySlice := []string{}
	unblockXSS := []string{"reflected-xss"}
	excludeHealth := []string{"/health", "/static/*"}
	curPolicy := Policy{
		Service:      "go-live",
		Version:      1,
		Enabled:      &enabledTrue,
		Mode:         &modeBlock,
		BlockRules:   &emptySlice,
		UnblockRules: &unblockXSS,
		ExcludePaths: &excludeHealth,
	}

	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/policy") {
			mu.Lock()
			seenAuth = append(seenAuth, r.Header.Get("Authorization"))
			inm := r.Header.Get("If-None-Match")
			seenInm = append(seenInm, inm)
			status := curStatus
			etag := curEtag
			pol := curPolicy
			mu.Unlock()

			if status != http.StatusOK {
				w.WriteHeader(status)
				return
			}
			if inm == etag {
				w.Header().Set("ETag", etag)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", etag)
			_ = json.NewEncoder(w).Encode(pol)
			return
		}
		if r.URL.Path == "/api/findings" {
			var batch []Finding
			if json.NewDecoder(r.Body).Decode(&batch) == nil {
				mu.Lock()
				receivedFindings = append(receivedFindings, batch...)
				mu.Unlock()
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"new":1,"updated":0,"rejected":0}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	StartWithConfig(Config{
		Enabled:           true,
		Mode:              "block",
		Output:            "/dev/null",
		Quiet:             true,
		Service:           "go-live",
		Collector:         collector.URL,
		Token:             "go-secret",
		Environment:       "production",
		Release:           "v4.2.0",
		PolicyPollSeconds: 0, // explicit SyncPolicy in test
	})

	appMux := http.NewServeMux()
	appMux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if err := CheckSQL(r.Context(), "SELECT * FROM users WHERE name = '"+q+"'", "postgres", "pgx.Query"); err != nil {
			panic(err)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	appMux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if err := CheckSQL(r.Context(), "SELECT * FROM users WHERE name = '"+q+"'", "postgres", "pgx.Query"); err != nil {
			panic(err)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("healthy"))
	})
	appMux.HandleFunc("/greet", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>Hello " + name + "</body></html>"))
	})

	handler := HTTPMiddleware("net/http", appMux)
	doReq := func(target string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, target, nil)
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	sqliTarget := "/search?q=" + url.QueryEscape("' OR '1'='1")
	xssTarget := "/greet?name=" + url.QueryEscape("<script>alert(1)</script>")
	healthTarget := "/health?q=" + url.QueryEscape("' OR '1'='1")

	// 1. Default in block mode: BOTH sql-injection and reflected-xss return HTTP 403!
	if code := doReq(sqliTarget); code != http.StatusForbidden {
		t.Fatalf("expected 403 for SQLi by default, got %d", code)
	}
	if code := doReq(xssTarget); code != http.StatusForbidden {
		t.Fatalf("expected 403 for XSS by default, got %d", code)
	}

	// 2. Sync live policy v1 -> unblocks reflected-xss and excludes /health without restart.
	if !SyncPolicy(2 * time.Second) {
		t.Fatal("expected first SyncPolicy to apply v1")
	}
	mu.Lock()
	lastAuth := seenAuth[len(seenAuth)-1]
	mu.Unlock()
	if lastAuth != "Bearer go-secret" {
		t.Fatalf("expected Bearer auth header, got %q", lastAuth)
	}

	// Second immediate sync sends If-None-Match -> 304 Not Modified -> returns false.
	if SyncPolicy(2 * time.Second) {
		t.Fatal("expected 304 Not Modified on second sync")
	}
	mu.Lock()
	lastInm := seenInm[len(seenInm)-1]
	mu.Unlock()
	if lastInm != `"v1-go"` {
		t.Fatalf("expected If-None-Match %q, got %q", `"v1-go"`, lastInm)
	}

	if code := doReq(xssTarget); code != http.StatusOK {
		t.Fatalf("expected 200 for unblocked reflected-xss, got %d", code)
	}
	if code := doReq(sqliTarget); code != http.StatusForbidden {
		t.Fatalf("expected 403 for sql-injection to remain blocked, got %d", code)
	}
	if code := doReq(healthTarget); code != http.StatusOK {
		t.Fatalf("expected 200 for excluded /health path, got %d", code)
	}

	// 3. HTTP 500 fails open and preserves active config.
	mu.Lock()
	curStatus = http.StatusInternalServerError
	mu.Unlock()
	if SyncPolicy(2 * time.Second) {
		t.Fatal("expected SyncPolicy to return false on HTTP 500")
	}
	if code := doReq(xssTarget); code != http.StatusOK {
		t.Fatalf("expected active policy preserved on HTTP 500, got %d", code)
	}

	// 4. Kill-switch enabled=false stops blocking & inspection immediately.
	mu.Lock()
	curStatus = http.StatusOK
	curEtag = `"v2-off"`
	curPolicy.Version = 2
	curPolicy.Enabled = &enabledFalse
	mu.Unlock()
	if !SyncPolicy(2 * time.Second) {
		t.Fatal("expected SyncPolicy to apply kill-switch")
	}
	if code := doReq(sqliTarget); code != http.StatusOK {
		t.Fatalf("expected 200 when kill-switch enabled=false, got %d", code)
	}

	// 5. Policy reset (all nil pointers) restores startup block-all defaults cleanly.
	mu.Lock()
	curEtag = `"v0-reset"`
	curPolicy = Policy{Service: "go-live", Version: 0}
	mu.Unlock()
	if !SyncPolicy(2 * time.Second) {
		t.Fatal("expected SyncPolicy to apply reset")
	}
	if code := doReq(sqliTarget); code != http.StatusForbidden {
		t.Fatalf("expected 403 after policy reset for SQLi, got %d", code)
	}
	if code := doReq(xssTarget); code != http.StatusForbidden {
		t.Fatalf("expected 403 after policy reset for XSS, got %d", code)
	}

	// 6. Flush and confirm collector received findings with environment & release and zero /health findings.
	Flush(2 * time.Second)
	mu.Lock()
	defer mu.Unlock()
	if len(receivedFindings) < 2 {
		t.Fatalf("expected at least 2 findings delivered, got %d", len(receivedFindings))
	}
	for _, f := range receivedFindings {
		if f.Environment != "production" || f.Release != "v4.2.0" {
			t.Fatalf("expected env=production release=v4.2.0 on finding, got env=%q release=%q", f.Environment, f.Release)
		}
		if f.Request.Path == "/health" {
			t.Fatal("excluded /health path must not emit findings")
		}
	}
}
