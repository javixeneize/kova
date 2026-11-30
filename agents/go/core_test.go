package kova

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func mapEnv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestConfigAndServerlessAutoDetection(t *testing.T) {
	// Default non-serverless config.
	cfg := ConfigFromEnv(mapEnv(map[string]string{}))
	if !cfg.Enabled || cfg.Mode != "report" || cfg.FlushOnRequest {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.FlushTimeoutMS != DefaultFlushTimeoutMS {
		t.Fatalf("expected default flush timeout %d, got %d", DefaultFlushTimeoutMS, cfg.FlushTimeoutMS)
	}

	// Explicit overrides.
	cfg = ConfigFromEnv(mapEnv(map[string]string{
		"IAST_MODE":             "block",
		"IAST_COLLECTOR":        "http://127.0.0.1:8080",
		"IAST_TOKEN":            "secret-tok",
		"IAST_DISABLE":          "weak-crypto, xss ",
		"IAST_FLUSH_ON_REQUEST": "true",
		"IAST_FLUSH_TIMEOUT_MS": "900",
		"IAST_SERVICE":          "billing-api",
	}))
	if cfg.Mode != "block" || cfg.Collector != "http://127.0.0.1:8080" || cfg.Token != "secret-tok" {
		t.Fatalf("unexpected override config: %+v", cfg)
	}
	if !cfg.Disabled["weak-crypto"] || !cfg.Disabled["xss"] {
		t.Fatalf("expected disabled rules parsed, got %+v", cfg.Disabled)
	}
	if !cfg.FlushOnRequest || cfg.FlushTimeoutMS != 900 || cfg.Service != "billing-api" {
		t.Fatalf("unexpected flush/service config: %+v", cfg)
	}

	// AWS Lambda auto-detection.
	lambdaEnv := mapEnv(map[string]string{
		"AWS_LAMBDA_FUNCTION_NAME": "orders-fn",
	})
	lcfg := ConfigFromEnv(lambdaEnv)
	if plat := DetectServerlessPlatform(lambdaEnv); plat != "aws-lambda" {
		t.Fatalf("expected aws-lambda, got %q", plat)
	}
	if !lcfg.FlushOnRequest {
		t.Fatalf("expected FlushOnRequest=true on AWS Lambda")
	}
	if lcfg.Service != "orders-fn" {
		t.Fatalf("expected Service=orders-fn, got %q", lcfg.Service)
	}
	if wantOut, _ := filepath.Abs(filepath.Join(os.TempDir(), "iast-findings.jsonl")); lcfg.Output != wantOut {
		t.Fatalf("expected tmp output path %q on Lambda, got %q", wantOut, lcfg.Output)
	}
	if rt := RuntimeVersion(lambdaEnv); !strings.Contains(rt, "aws-lambda") || len(rt) > 80 {
		t.Fatalf("unexpected runtime version %q", rt)
	}

	// Explicit IAST_FLUSH_ON_REQUEST=0 overrides Lambda auto-enable.
	lcfgOff := ConfigFromEnv(mapEnv(map[string]string{
		"AWS_LAMBDA_FUNCTION_NAME": "orders-fn",
		"IAST_FLUSH_ON_REQUEST":    "0",
	}))
	if lcfgOff.FlushOnRequest {
		t.Fatalf("expected explicit IAST_FLUSH_ON_REQUEST=0 to override auto-enable")
	}

	// Other FaaS platforms.
	cases := []struct {
		env      map[string]string
		platform string
		service  string
	}{
		{map[string]string{"K_SERVICE": "payments-run"}, "gcp-cloud-run", "payments-run"},
		{map[string]string{"FUNCTION_TARGET": "HandleWebhook"}, "gcp-functions", "HandleWebhook"},
		{map[string]string{"FUNCTIONS_WORKER_RUNTIME": "custom", "WEBSITE_SITE_NAME": "az-fn"}, "azure-functions", "az-fn"},
	}
	for _, tc := range cases {
		ge := mapEnv(tc.env)
		c := ConfigFromEnv(ge)
		if plat := DetectServerlessPlatform(ge); plat != tc.platform || c.Service != tc.service || !c.FlushOnRequest {
			t.Errorf("platform %s mismatch: plat=%q cfg=%+v", tc.platform, plat, c)
		}
	}
}

func TestContextAndGoroutineIsolation(t *testing.T) {
	Reset()
	const workers = 16
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		i := i
		go func() {
			defer wg.Done()
			path := "/worker/" + string(rune('a'+i))
			rc := NewRequestContext("net/http", "GET", path, nil, nil)
			scope := Enter(rc, false)
			defer scope.Close()

			if got := Current(); got != rc {
				t.Errorf("worker %d: Current()=%v want %v", i, got, rc)
			}
			ctx := WithRequestContext(context.Background(), rc)
			if got := FromContext(ctx); got != rc {
				t.Errorf("worker %d: FromContext()=%v want %v", i, got, rc)
			}
			if Busy() {
				t.Errorf("worker %d: expected Busy()=false", i)
			}
			g := Guard()
			if !Busy() {
				t.Errorf("worker %d: expected Busy()=true inside Guard()", i)
			}
			g.Close()
			if Busy() {
				t.Errorf("worker %d: expected Busy()=false after Guard().Close()", i)
			}
		}()
	}
	wg.Wait()
	if Current() != nil {
		t.Fatalf("expected Current() == nil after all workers finished")
	}
}

func TestSourcesExtractionAndLosslessBody(t *testing.T) {
	// Query + Path params + Headers (first-wins) + Lenient cookies.
	qSrcs := SourcesFromQuery("a=1&q=%27+OR+1%3D1--&empty=")
	if len(qSrcs) != 2 || qSrcs[1].Value != "' OR 1=1--" {
		t.Fatalf("unexpected query sources: %+v", qSrcs)
	}

	h := http.Header{}
	h.Add("X-Custom", "first-val")
	h.Add("X-Custom", "second-val")
	h.Add("Host", "ignored.local")
	h.Add("Cookie", `session="abc=123"; evil=' OR 1=1--`)
	hSrcs := SourcesFromHeader(h)
	foundCustom := 0
	foundEvilCookie := false
	for _, s := range hSrcs {
		if s.Origin == "header" && s.Name == "x-custom" {
			foundCustom++
			if s.Value != "first-val" {
				t.Fatalf("expected first-wins header value, got %q", s.Value)
			}
		}
		if s.Origin == "header" && s.Name == "host" {
			t.Fatalf("host header should be skipped")
		}
		if s.Origin == "cookie" && s.Name == "evil" && s.Value == "' OR 1=1--" {
			foundEvilCookie = true
		}
	}
	if foundCustom != 1 || !foundEvilCookie {
		t.Fatalf("header/cookie extraction failed: %+v", hSrcs)
	}

	// JSON with MongoDB $-operator + lossless PeekAndRestoreBody.
	jsonBody := `{"user":{"$ne":""},"name":"alice","count":42}`
	req := httptest.NewRequest(http.MethodPost, "/login?next=/home", strings.NewReader(jsonBody))
	req.Header.Set("Content-Type", "application/json")
	srcs := ExtractHTTPRequestSources(req)
	gotBody, err := io.ReadAll(req.Body)
	if err != nil || string(gotBody) != jsonBody {
		t.Fatalf("PeekAndRestoreBody lost body: got %q err=%v", string(gotBody), err)
	}
	hasOp := false
	hasAlice := false
	for _, s := range srcs {
		if s.Origin == "json" && s.Value == "$ne" {
			hasOp = true
		}
		if s.Origin == "json" && s.Value == "alice" {
			hasAlice = true
		}
	}
	if !hasOp || !hasAlice {
		t.Fatalf("expected JSON operator & string sources, got %+v", srcs)
	}

	// Multipart form including uploaded filename.
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	_ = mw.WriteField("title", "hello")
	fw, _ := mw.CreateFormFile("upload", "../../etc/passwd")
	_, _ = fw.Write([]byte("payload"))
	_ = mw.Close()

	mpSrcs := SourcesFromBody(mpBuf.Bytes(), mw.FormDataContentType())
	hasFilename := false
	hasField := false
	for _, s := range mpSrcs {
		if s.Origin == "filename" && s.Value == "../../etc/passwd" {
			hasFilename = true
		}
		if s.Origin == "form" && s.Name == "title" && s.Value == "hello" {
			hasField = true
		}
	}
	if !hasFilename || !hasField {
		t.Fatalf("expected multipart filename & field sources, got %+v", mpSrcs)
	}

	// XML body.
	xmlSrcs := SourcesFromBody([]byte(`<root><item>secret-xml</item></root>`), "application/xml")
	if len(xmlSrcs) < 2 {
		t.Fatalf("expected XML body and chardata sources, got %+v", xmlSrcs)
	}
}

func TestSecretScrubbing(t *testing.T) {
	if !IsSensitiveSource(Source{Origin: "cookie", Name: "sid", Value: "tok12345"}) {
		t.Fatalf("cookie should be sensitive")
	}
	if !IsSensitiveSource(Source{Origin: "header", Name: "authorization", Value: "Bearer xyz"}) {
		t.Fatalf("authorization header should be sensitive")
	}
	if !IsSensitiveSource(Source{Origin: "form", Name: "user_password", Value: "s3cr3t!"}) {
		t.Fatalf("password field should be sensitive")
	}
	if IsSensitiveSource(Source{Origin: "query", Name: "q", Value: "hello"}) {
		t.Fatalf("plain query q should not be sensitive")
	}

	rc := NewRequestContext("net/http", "GET", "/", func() []Source {
		return []Source{
			{Origin: "cookie", Name: "sid", Value: "supersecretcookie"},
			{Origin: "header", Name: "x-api-key", Value: "key-999888"},
		}
	}, nil)
	scrubbed := ScrubSecrets(rc, "Authorization: Bearer my-jwt-token-value cookie=supersecretcookie key=key-999888")
	if strings.Contains(scrubbed, "my-jwt-token-value") ||
		strings.Contains(scrubbed, "supersecretcookie") ||
		strings.Contains(scrubbed, "key-999888") {
		t.Fatalf("secrets leaked in scrubbed string: %q", scrubbed)
	}
}

func TestEmitReporterDedupAndSARIF(t *testing.T) {
	Reset()
	tmpDir := t.TempDir()
	jsonlPath := filepath.Join(tmpDir, "findings.jsonl")
	sarifPath := filepath.Join(tmpDir, "findings.sarif")

	StartWithConfig(Config{
		Enabled: true,
		Mode:    "block",
		Output:  jsonlPath,
		Sarif:   sarifPath,
		Service: "orders-svc",
		Quiet:   true,
	})

	rc := NewRequestContext("net/http", "GET", "/files", nil, func() string { return "/files" })
	scope := Enter(rc, false)
	defer scope.Close()

	// Sensitive source gets redacted automatically, exploit in block mode gets Blocked=true.
	f1 := Emit(rc, "path-traversal", 22, "exploit", "high", "Path traversal detected",
		"os.ReadFile", "/data/../../etc/passwd?token=mysecretval",
		Source{Origin: "cookie", Name: "token", Value: "mysecretval"},
		DefaultEmitOptions(),
	)
	if f1 == nil || !f1.Blocked || f1.Language != "go" || f1.CWE != "CWE-22" {
		t.Fatalf("unexpected finding: %+v", f1)
	}
	if f1.Source.Value != "<redacted>" || strings.Contains(f1.SinkValue, "mysecretval") {
		t.Fatalf("expected sensitive source redaction: %+v", f1)
	}
	if !rc.IsBlocked() {
		t.Fatalf("expected rc.IsBlocked() == true")
	}

	// Non-exploit ("vulnerable") must not be blocked even in block mode.
	f2 := Emit(rc, "weak-crypto", 328, "vulnerable", "medium", "MD5 hash used",
		"crypto/md5.Sum", "abc", Source{Origin: "query", Name: "q", Value: "abc"},
		DefaultEmitOptions(),
	)
	if f2 == nil || f2.Blocked {
		t.Fatalf("vulnerable finding should not be blocked: %+v", f2)
	}

	Shutdown()

	loaded, err := LoadFindings(jsonlPath)
	if err != nil || len(loaded) != 2 {
		t.Fatalf("expected 2 JSONL findings, got %d err=%v", len(loaded), err)
	}
	rawSarif, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatalf("expected SARIF output at %s: %v", sarifPath, err)
	}
	var sarifDoc map[string]any
	if err := json.Unmarshal(rawSarif, &sarifDoc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sarifDoc["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", sarifDoc["version"])
	}
	runs := sarifDoc["runs"].([]any)
	run0 := runs[0].(map[string]any)
	driver := run0["tool"].(map[string]any)["driver"].(map[string]any)
	if driver["name"] != "kova" {
		t.Fatalf("expected driver.name == kova, got %v", driver["name"])
	}
	results := run0["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("expected 2 SARIF results, got %d", len(results))
	}
}

func TestGuardedFailOpenAndRASPBlock(t *testing.T) {
	Reset()
	StartWithConfig(Config{Enabled: true, Mode: "block", Output: "/dev/null", Quiet: true})
	rc := NewRequestContext("net/http", "GET", "/cmd", nil, nil)
	scope := Enter(rc, false)
	defer scope.Close()

	// Panic inside sink analyzer must fail open cleanly.
	f, err := Guarded(func(_ *RequestContext) *Finding {
		panic("boom inside detector")
	})
	if f != nil || err != nil {
		t.Fatalf("expected fail-open (nil, nil) on panic, got (%v, %v)", f, err)
	}

	// Exploit in block mode returns *BlockedError.
	f, err = Guarded(func(ctx *RequestContext) *Finding {
		return Emit(ctx, "cmd-injection", 78, "exploit", "high", "Command injection",
			"os/exec.Command", "sh -c id", Source{Origin: "query", Name: "c", Value: "; id"},
			DefaultEmitOptions(),
		)
	})
	if f == nil || err == nil {
		t.Fatalf("expected BlockedError, got f=%v err=%v", f, err)
	}
	if _, ok := IsBlocked(err); !ok {
		t.Fatalf("expected IsBlocked(err) == true, got %T", err)
	}

	// Guard() prevents re-entrant analysis.
	g := Guard()
	called := false
	_, _ = Guarded(func(_ *RequestContext) *Finding {
		called = true
		return nil
	})
	g.Close()
	if called {
		t.Fatalf("Guarded should skip when Busy() is true")
	}
}

func TestServerlessFreezeSafeFlushAndAuth(t *testing.T) {
	Reset()
	var (
		mu             sync.Mutex
		gotFindings    int
		gotHits        int
		gotRoutes      int
		gotAuthHeaders []string
	)
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		gotAuthHeaders = append(gotAuthHeaders, r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/api/findings":
			var batch []Finding
			if json.Unmarshal(body, &batch) == nil {
				gotFindings += len(batch)
			}
		case "/api/hits":
			var p struct {
				Hits []HitEntry `json:"hits"`
			}
			if json.Unmarshal(body, &p) == nil {
				gotHits += len(p.Hits)
			}
		case "/api/routes":
			gotRoutes++
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	StartWithConfig(Config{
		Enabled:        true,
		Mode:           "report",
		Collector:      collector.URL,
		Token:          "tok-123",
		Service:        "lambda-go-test",
		Output:         "/dev/null",
		Quiet:          true,
		FlushOnRequest: true,
		FlushTimeoutMS: 2000,
	})

	SendRoutes("aws-lambda", []RouteEntry{{Method: "GET", Path: "/items/{id}"}})

	rc := NewRequestContext("aws-lambda", "GET", "/items/42", nil, func() string { return "/items/{id}" })
	scope := Enter(rc, true)
	Emit(rc, "sqli", 89, "exploit", "high", "SQLi", "database/sql.Query", "SELECT * FROM t WHERE id=1 OR 1=1",
		Source{Origin: "query", Name: "id", Value: "1 OR 1=1"}, DefaultEmitOptions())
	// Closing the outermost scope in FlushOnRequest mode must deterministically flush BEFORE returning.
	scope.Close()

	mu.Lock()
	defer mu.Unlock()
	if gotFindings != 1 || gotHits != 1 || gotRoutes != 1 {
		t.Fatalf("expected 1 finding, 1 hit, 1 routes post after freeze-safe flush; got findings=%d hits=%d routes=%d",
			gotFindings, gotHits, gotRoutes)
	}
	for _, ah := range gotAuthHeaders {
		if ah != "Bearer tok-123" {
			t.Fatalf("expected Bearer tok-123 header, got %q", ah)
		}
	}
}

func TestFlushFailOpenTimeoutOnHangingCollector(t *testing.T) {
	Reset()
	unblock := make(chan struct{})
	var reqCount atomic.Int32
	hanging := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount.Add(1)
		select {
		case <-unblock:
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer func() {
		close(unblock)
		hanging.Close()
	}()

	StartWithConfig(Config{
		Enabled:        true,
		Mode:           "report",
		Collector:      hanging.URL,
		Service:        "timeout-test",
		Output:         "/dev/null",
		Quiet:          true,
		FlushOnRequest: true,
		FlushTimeoutMS: 180,
	})

	rc := NewRequestContext("net/http", "GET", "/slow", nil, func() string { return "/slow" })
	scope := Enter(rc, true)
	Emit(rc, "xss", 79, "exploit", "high", "XSS", "http.ResponseWriter", "<script>",
		Source{Origin: "query", Name: "q", Value: "<script>"}, DefaultEmitOptions())

	start := time.Now()
	scope.Close()
	elapsed := time.Since(start)
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("Flush exceeded fail-open budget: elapsed=%v", elapsed)
	}
}

func TestMiddlewareGo122PathAndRASP403(t *testing.T) {
	Reset()
	StartWithConfig(Config{Enabled: true, Mode: "block", Output: "/dev/null", Quiet: true})

	mux := http.NewServeMux()
	mux.HandleFunc("POST /users/{id}", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		rc := FromContext(r.Context())
		if rc == nil {
			t.Errorf("expected active RequestContext in handler")
			return
		}
		if string(raw) != `{"role":"admin"}` {
			t.Errorf("body was corrupted: %q", string(raw))
		}
		if r.URL.Query().Get("block") == "1" {
			f := Emit(rc, "cmd-injection", 78, "exploit", "high", "Blocked command",
				"os/exec.Command", "sh -c id", Source{Origin: "query", Name: "c", Value: "id"},
				DefaultEmitOptions())
			panic(NewBlockedError(f))
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok:" + r.PathValue("id")))
	})

	h := Middleware(mux)

	// Normal request preserves body and path value.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/users/99", strings.NewReader(`{"role":"admin"}`))
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "ok:99" {
		t.Fatalf("unexpected normal response: status=%d body=%q", rec.Code, rec.Body.String())
	}

	// Blocked request returns 403.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/users/99?block=1", strings.NewReader(`{"role":"admin"}`))
	req2.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden || !strings.Contains(rec2.Body.String(), "Kova RASP") {
		t.Fatalf("expected 403 RASP response, got status=%d body=%q", rec2.Code, rec2.Body.String())
	}

	// HEAD blocked request returns 403 with empty body.
	headHandler := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f := Emit(Current(), "sqli", 89, "exploit", "high", "Blocked", "sql", "1=1",
			Source{Origin: "query", Name: "id", Value: "1"}, DefaultEmitOptions())
		panic(NewBlockedError(f))
	}))
	rec3 := httptest.NewRecorder()
	headHandler.ServeHTTP(rec3, httptest.NewRequest(http.MethodHead, "/check", nil))
	if rec3.Code != http.StatusForbidden || rec3.Body.Len() != 0 {
		t.Fatalf("HEAD blocked response should have empty body, got status=%d body=%q", rec3.Code, rec3.Body.String())
	}
}

func TestSenderRedirectRefusalAndCoverageCap(t *testing.T) {
	Reset()
	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/evil", http.StatusFound)
	}))
	defer redirectSrv.Close()

	s := newSender()
	if _, err := s.PostJSON(redirectSrv.URL+"/api/findings", []any{}, "tok", time.Second); err == nil {
		t.Fatalf("expected PostJSON to refuse HTTP 302 redirect")
	}

	if _, err := ValidateCollectorURL("file:///etc/passwd"); err == nil {
		t.Fatalf("expected non-http(s) collector URL to be rejected")
	}

	// Coverage unmatched cap prevents memory blowup from scanner 404 probes.
	StartWithConfig(Config{
		Enabled:        true,
		Collector:      redirectSrv.URL,
		Output:         "/dev/null",
		Quiet:          true,
		FlushOnRequest: true,
	})
	for i := 0; i < CoverageMaxUnmatched+50; i++ {
		rc := NewRequestContext("net/http", "GET", "/probe/"+string(rune('a'+(i%26)))+"/"+time.Duration(i).String(), nil, func() string { return "" })
		RecordRouteHit(rc)
	}
	hits := TakeCoverageHits()
	if len(hits) != CoverageMaxUnmatched {
		t.Fatalf("expected unmatched hits capped at %d, got %d", CoverageMaxUnmatched, len(hits))
	}
}
