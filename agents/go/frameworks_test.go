package kova

import (
	"bytes"
	"compress/gzip"
	"context"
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

	"github.com/javixeneize/kova/agents/go/internal/toolexec"
)

// --- Shared spec/vectors/*.json conformance for response rules ---

type responseVectorFile struct {
	Rule    string           `json:"rule"`
	Vectors []responseVector `json:"vectors"`
}

type responseVector struct {
	ID               string `json:"id"`
	Sink             string `json:"sink"`
	Body             string `json:"body"`
	Input            string `json:"input"`
	Location         string `json:"location"`
	Host             string `json:"host"`
	SetCookie        string `json:"set_cookie"`
	HTTPS            bool   `json:"https"`
	Origin           string `json:"origin"`
	AllowOrigin      string `json:"allow_origin"`
	AllowCredentials bool   `json:"allow_credentials"`
	Token            string `json:"token"`
	Status           int    `json:"status"`
	Expect           string `json:"expect"`
}

func TestResponseVectorsConformance(t *testing.T) {
	vecDir := filepath.Join("..", "..", "spec", "vectors")
	files := []string{"reflected-xss.json", "open-redirect.json", "insecure-cookie.json", "cors-misconfiguration.json", "insecure-jwt.json"}

	for _, name := range files {
		raw, err := os.ReadFile(filepath.Join(vecDir, name))
		if err != nil {
			t.Fatalf("read vector file %s: %v", name, err)
		}
		var vf responseVectorFile
		if err := json.Unmarshal(raw, &vf); err != nil {
			t.Fatalf("parse vector file %s: %v", name, err)
		}
		for _, v := range vf.Vectors {
			t.Run(vf.Rule+"/"+v.ID, func(t *testing.T) {
				Reset()
				StartWithConfig(Config{Enabled: true, Mode: "report", Output: "/dev/null", Quiet: true})
				rc := NewRequestContext("net/http", "GET", "/test", func() []Source {
					if v.Input == "" {
						return nil
					}
					return []Source{{Origin: "query", Name: "q", Value: v.Input}}
				}, nil)

				var f *Finding
				switch v.Sink {
				case "html":
					f = CheckReflectedXSS(rc, v.Body, nil, true)
				case "redirect":
					f = CheckOpenRedirect(rc, v.Location, v.Host, nil, true)
				case "cookie":
					f = CheckSetCookie(rc, v.SetCookie, v.HTTPS, nil)
				case "cors":
					f = CheckCORS(rc, v.AllowOrigin, v.AllowCredentials, v.Host, nil, true, v.Origin)
				case "jwt":
					f = CheckJWT(rc, v.Status, nil, true, v.Token)
				default:
					t.Fatalf("unknown response sink %q", v.Sink)
				}

				got := "none"
				if f != nil {
					got = f.Kind
				}
				if got != v.Expect {
					t.Fatalf("vector %s: got %q, want %q (finding=%+v)", v.ID, got, v.Expect, f)
				}
			})
		}
	}
}

func TestHTTPResponseInspectorGzipXSSRedirectCookieAndRASPBlock(t *testing.T) {
	// 1. Gzipped HTML reflected XSS blocked in block mode.
	Reset()
	tmpDir := t.TempDir()
	jsonl := filepath.Join(tmpDir, "findings.jsonl")
	StartWithConfig(Config{Enabled: true, Mode: "block", Output: jsonl, Quiet: true})

	gzipHandler := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Add("Set-Cookie", "sid=supersecret123; Path=/")
		var gzBuf bytes.Buffer
		gz := gzip.NewWriter(&gzBuf)
		_, _ = gz.Write([]byte("<html><body>Hello " + q + "</body></html>"))
		_ = gz.Close()
		_, _ = w.Write(gzBuf.Bytes())
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/greet?q=%3Cscript%3Ealert(1)%3C/script%3E", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	gzipHandler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for gzipped reflected XSS in block mode, got %d body=%q", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "<script>") {
		t.Fatalf("blocked XSS payload leaked into HTTP response body")
	}

	loaded, err := LoadFindings(jsonl)
	if err != nil {
		t.Fatalf("load findings: %v", err)
	}
	hasXSS := false
	hasCookie := false
	for _, f := range loaded {
		if f.Rule == "reflected-xss" && f.Blocked {
			hasXSS = true
		}
		if f.Rule == "insecure-cookie" {
			hasCookie = true
			if strings.Contains(f.SinkValue, "supersecret123") {
				t.Fatalf("cookie value must be redacted, got %q", f.SinkValue)
			}
			if !strings.Contains(f.Message, "Secure") {
				t.Fatalf("expected missing Secure flag over X-Forwarded-Proto: https, got %q", f.Message)
			}
		}
	}
	if !hasXSS || !hasCookie {
		t.Fatalf("expected reflected-xss + insecure-cookie findings, got %+v", loaded)
	}

	// 2. Non-HTML JSON response reflecting script markup must NOT be blocked or flagged as XSS.
	jsonHandler := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"echo":"` + r.URL.Query().Get("q") + `"}`))
	}))
	recJSON := httptest.NewRecorder()
	jsonHandler.ServeHTTP(recJSON, httptest.NewRequest(http.MethodGet, "/api?q=%3Cscript%3Ealert(1)%3C/script%3E", nil))
	if recJSON.Code != http.StatusOK {
		t.Fatalf("non-HTML JSON response should not be blocked, got %d", recJSON.Code)
	}

	// 3. Open redirect via raw Location header AND HookHTTPRedirect blocked with 403.
	redirHandler := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", r.URL.Query().Get("next"))
		w.WriteHeader(http.StatusFound)
	}))
	recRedir := httptest.NewRecorder()
	reqRedir := httptest.NewRequest(http.MethodGet, "/go?next=https://evil.example/phish", nil)
	reqRedir.Host = "app.example"
	redirHandler.ServeHTTP(recRedir, reqRedir)
	if recRedir.Code != http.StatusForbidden || recRedir.Header().Get("Location") != "" {
		t.Fatalf("expected 403 without Location header on open redirect, got code=%d loc=%q",
			recRedir.Code, recRedir.Header().Get("Location"))
	}

	hookRedirHandler := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		HookHTTPRedirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
	}))
	recRedir2 := httptest.NewRecorder()
	reqRedir2 := httptest.NewRequest(http.MethodHead, "/go2?next=//evil.example/x", nil)
	reqRedir2.Host = "app.example"
	hookRedirHandler.ServeHTTP(recRedir2, reqRedir2)
	if recRedir2.Code != http.StatusForbidden || recRedir2.Body.Len() != 0 {
		t.Fatalf("expected 403 empty body on HEAD HookHTTPRedirect, got code=%d body=%q",
			recRedir2.Code, recRedir2.Body.String())
	}
}

func TestServeMuxRouteDiscoveryAndCoverage(t *testing.T) {
	Reset()
	var (
		mu       sync.Mutex
		routes   []RouteEntry
		hitPaths []string
	)
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/routes":
			var p struct {
				Routes []RouteEntry `json:"routes"`
			}
			if json.Unmarshal(body, &p) == nil {
				routes = append(routes, p.Routes...)
			}
		case "/api/hits":
			var p struct {
				Hits []HitEntry `json:"hits"`
			}
			if json.Unmarshal(body, &p) == nil {
				for _, h := range p.Hits {
					hitPaths = append(hitPaths, h.Method+" "+h.Path)
				}
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	StartWithConfig(Config{
		Enabled:        true,
		Mode:           "report",
		Collector:      collector.URL,
		Service:        "mux-svc",
		Output:         "/dev/null",
		Quiet:          true,
		FlushOnRequest: true,
		FlushTimeoutMS: 2000,
	})

	mux := NewServeMux()
	var capturedPathVal string
	mux.HandleFunc("GET /users/{id}", func(w http.ResponseWriter, r *http.Request) {
		for _, s := range Current().Sources() {
			if s.Origin == "path" && s.Name == "id" {
				capturedPathVal = s.Value
			}
		}
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("POST /orders", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("created"))
	})

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/users/42", nil))
	if rec.Code != http.StatusOK || capturedPathVal != "42" {
		t.Fatalf("expected 200 and path source id=42, got code=%d id=%q", rec.Code, capturedPathVal)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(routes) != 2 {
		t.Fatalf("expected 2 discovered ServeMux routes, got %+v", routes)
	}
	if len(hitPaths) != 1 || hitPaths[0] != "GET /users/{id}" {
		t.Fatalf("expected hit 'GET /users/{id}', got %v", hitPaths)
	}
}

// --- Mock router types mirroring real Gin, Echo, Chi, Fiber structs without external deps ---

type mockGinRouteInfo struct {
	Method  string
	Path    string
	Handler string
}
type mockGinEngine struct {
	routes []mockGinRouteInfo
	serve  http.HandlerFunc
}

func (g *mockGinEngine) Routes() []mockGinRouteInfo                  { return g.routes }
func (g *mockGinEngine) ServeHTTP(w http.ResponseWriter, r *http.Request) { g.serve(w, r) }

type mockGinParam struct {
	Key   string
	Value string
}
type mockGinContext struct {
	Request *http.Request
	Writer  http.ResponseWriter
	Params  []mockGinParam
	full    string
	nextFn  func()
	aborted bool
}

func (c *mockGinContext) FullPath() string { return c.full }
func (c *mockGinContext) Next() {
	if c.nextFn != nil {
		c.nextFn()
	}
}
func (c *mockGinContext) Abort() { c.aborted = true }

type mockEchoRoute struct {
	Method string
	Path   string
	Name   string
}
type mockEchoApp struct {
	routes []*mockEchoRoute
	serve  http.HandlerFunc
}

func (e *mockEchoApp) Routes() []*mockEchoRoute                      { return e.routes }
func (e *mockEchoApp) ServeHTTP(w http.ResponseWriter, r *http.Request) { e.serve(w, r) }

type mockChiRoute struct {
	Pattern   string
	Handlers  map[string]http.Handler
	SubRoutes *mockChiRouter
}
type mockChiRouter struct {
	routes []mockChiRoute
	serve  http.HandlerFunc
}

func (c *mockChiRouter) Routes() []mockChiRoute                      { return c.routes }
func (c *mockChiRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) { c.serve(w, r) }

type mockFiberRoute struct {
	Method string
	Path   string
	Name   string
}
type mockFiberApp struct {
	routes []mockFiberRoute
}

func (f *mockFiberApp) GetRoutes(filterUseOption ...bool) []mockFiberRoute { return f.routes }

func TestGinEchoChiFiberIntegrations(t *testing.T) {
	// 1. Gin WrapGin + route discovery + :id param extraction.
	Reset()
	StartWithConfig(Config{Enabled: true, Mode: "block", Output: "/dev/null", Quiet: true})

	var ginRoute, ginParam, ginFW string
	ginEngine := &mockGinEngine{
		routes: []mockGinRouteInfo{
			{Method: "GET", Path: "/users/:id", Handler: "main.getUser"},
			{Method: "GET", Path: "/files/*filepath", Handler: "main.getFile"},
		},
		serve: func(w http.ResponseWriter, r *http.Request) {
			rc := FromContext(r.Context())
			ginFW = rc.GetFramework()
			ginRoute = rc.Path()
			for _, s := range rc.Sources() {
				if s.Origin == "path" && s.Name == "id" {
					ginParam = s.Value
				}
			}
			_, _ = w.Write([]byte("gin-ok"))
		},
	}
	if rs := DiscoverGinRoutes(ginEngine); len(rs) != 2 {
		t.Fatalf("expected 2 Gin routes, got %+v", rs)
	}
	rec := httptest.NewRecorder()
	WrapGin(ginEngine).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/users/77", nil))
	if rec.Code != 200 || ginFW != "gin" || ginRoute != "/users/:id" || ginParam != "77" {
		t.Fatalf("Gin mismatch: code=%d fw=%q route=%q param=%q", rec.Code, ginFW, ginRoute, ginParam)
	}

	// 1b. HandleGinContext middleware with RASP 403 abort.
	recGinCtx := httptest.NewRecorder()
	gctx := &mockGinContext{
		Request: httptest.NewRequest(http.MethodGet, "/items/abc", nil),
		Writer:  recGinCtx,
		Params:  []mockGinParam{{Key: "id", Value: "abc"}},
		full:    "/items/:id",
		nextFn: func() {
			f := Emit(Current(), "sqli", 89, "exploit", "high", "SQLi", "sql", "1 OR 1=1",
				Source{Origin: "path", Name: "id", Value: "abc"}, DefaultEmitOptions())
			panic(NewBlockedError(f))
		},
	}
	HandleGinContext(gctx)
	if !gctx.aborted || recGinCtx.Code != http.StatusForbidden {
		t.Fatalf("expected Gin context aborted with 403, got aborted=%v code=%d", gctx.aborted, recGinCtx.Code)
	}

	// 2. Echo discovery + WrapEcho.
	var echoRoute, echoSlug string
	echoApp := &mockEchoApp{
		routes: []*mockEchoRoute{
			{Method: "GET", Path: "/posts/:slug", Name: "getPost"},
		},
		serve: func(w http.ResponseWriter, r *http.Request) {
			rc := Current()
			echoRoute = rc.Path()
			for _, s := range rc.Sources() {
				if s.Origin == "path" && s.Name == "slug" {
					echoSlug = s.Value
				}
			}
			_, _ = w.Write([]byte("echo-ok"))
		},
	}
	if rs := DiscoverEchoRoutes(echoApp); len(rs) != 1 || rs[0].Path != "/posts/:slug" {
		t.Fatalf("expected 1 Echo route, got %+v", rs)
	}
	recEcho := httptest.NewRecorder()
	WrapEcho(echoApp).ServeHTTP(recEcho, httptest.NewRequest(http.MethodGet, "/posts/hello-go", nil))
	if echoRoute != "/posts/:slug" || echoSlug != "hello-go" {
		t.Fatalf("Echo mismatch: route=%q slug=%q", echoRoute, echoSlug)
	}

	// 3. Chi nested SubRoutes discovery + ChiMiddleware under concurrent requests.
	sub := &mockChiRouter{
		routes: []mockChiRoute{
			{
				Pattern:  "/items/{id:[0-9]+}",
				Handlers: map[string]http.Handler{"GET": http.NotFoundHandler()},
			},
		},
	}
	chiRoot := &mockChiRouter{
		routes: []mockChiRoute{
			{Pattern: "/api/v1/*", SubRoutes: sub},
		},
	}
	chiRoutes := DiscoverChiRoutes(chiRoot)
	if len(chiRoutes) != 1 || chiRoutes[0].Method != "GET" || chiRoutes[0].Path != "/api/v1/items/{id:[0-9]+}" {
		t.Fatalf("expected flattened Chi route, got %+v", chiRoutes)
	}
	chiMW := ChiMiddleware(chiRoot)
	var chiWg sync.WaitGroup
	for i := 0; i < 6; i++ {
		chiWg.Add(1)
		go func() {
			defer chiWg.Done()
			h := chiMW(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				rc := FromContext(r.Context())
				if rc.Path() != "/api/v1/items/{id:[0-9]+}" {
					t.Errorf("unexpected Chi route %q", rc.Path())
				}
				_, _ = w.Write([]byte("ok"))
			}))
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/v1/items/123", nil))
		}()
	}
	chiWg.Wait()

	// 4. Fiber discovery + RunFiberRequest XSS block & HEAD empty body.
	fiberApp := &mockFiberApp{
		routes: []mockFiberRoute{
			{Method: "GET", Path: "/search", Name: "search"},
		},
	}
	if rs := DiscoverFiberRoutes(fiberApp); len(rs) != 1 || rs[0].Path != "/search" {
		t.Fatalf("expected 1 Fiber route, got %+v", rs)
	}
	fResp, err := RunFiberRequest(FiberRequest{
		Method:       "GET",
		Path:         "/search",
		RoutePattern: "/search",
		RawQuery:     "q=%3Cscript%3Ealert(1)%3C/script%3E",
	}, func() (FiberResponse, error) {
		h := make(http.Header)
		h.Set("Content-Type", "text/html")
		return FiberResponse{
			StatusCode: 200,
			Headers:    h,
			Body:       []byte("<div><script>alert(1)</script></div>"),
		}, nil
	})
	if err != nil || !fResp.Blocked || fResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected Fiber reflected XSS blocked with 403, got resp=%+v err=%v", fResp, err)
	}
}

// --- AWS Lambda Go (API Gateway v1, v2/Function URL, ALB, non-HTTP, LambdaHandler) ---

type apiGWv2Request struct {
	Version               string            `json:"version"`
	RouteKey              string            `json:"routeKey"`
	RawPath               string            `json:"rawPath"`
	RawQueryString        string            `json:"rawQueryString"`
	Cookies               []string          `json:"cookies,omitempty"`
	Headers               map[string]string `json:"headers,omitempty"`
	PathParameters        map[string]string `json:"pathParameters,omitempty"`
	Body                  string            `json:"body,omitempty"`
	IsBase64Encoded       bool              `json:"isBase64Encoded,omitempty"`
	RequestContext        map[string]any    `json:"requestContext,omitempty"`
}

type apiGWv2Response struct {
	StatusCode      int               `json:"statusCode"`
	Headers         map[string]string `json:"headers,omitempty"`
	Cookies         []string          `json:"cookies,omitempty"`
	Body            string            `json:"body"`
	IsBase64Encoded bool              `json:"isBase64Encoded,omitempty"`
}

type apiGWv1Request struct {
	HTTPMethod     string            `json:"httpMethod"`
	Path           string            `json:"path"`
	Resource       string            `json:"resource"`
	Headers        map[string]string `json:"headers,omitempty"`
	PathParameters map[string]string `json:"pathParameters,omitempty"`
	QueryParams    map[string]string `json:"queryStringParameters,omitempty"`
}

type apiGWv1Response struct {
	StatusCode int               `json:"statusCode"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body"`
}

type rawInvokeHandler struct{}

func (rawInvokeHandler) Invoke(ctx context.Context, payload []byte) ([]byte, error) {
	rc := FromContext(ctx)
	if rc == nil {
		return nil, io.EOF
	}
	f := Emit(rc, "cmd-injection", 78, "exploit", "high", "Blocked cmd", "os/exec.Command", "sh -c id",
		Source{Origin: "query", Name: "c", Value: "id"}, DefaultEmitOptions())
	return nil, NewBlockedError(f)
}

func TestAWSLambdaGoAPIGWv1V2AndFreezeSafeFlush(t *testing.T) {
	Reset()
	var (
		mu       sync.Mutex
		findings []Finding
		hits     []HitEntry
	)
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/findings":
			var batch []Finding
			if json.Unmarshal(body, &batch) == nil {
				findings = append(findings, batch...)
			}
		case "/api/hits":
			var p struct {
				Hits []HitEntry `json:"hits"`
			}
			if json.Unmarshal(body, &p) == nil {
				hits = append(hits, p.Hits...)
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	StartWithConfig(Config{
		Enabled:        true,
		Mode:           "block",
		Collector:      collector.URL,
		Service:        "orders-lambda-go",
		Output:         "/dev/null",
		Quiet:          true,
		FlushOnRequest: true,
		FlushTimeoutMS: 2000,
	})

	// 1. API Gateway v2 handler reflecting base64-gzipped XSS HTML + insecure cookie.
	v2Handler := WrapLambda(func(ctx context.Context, ev apiGWv2Request) (apiGWv2Response, error) {
		rc := FromContext(ctx)
		if rc == nil || rc.Path() != "/items/{id}" {
			t.Errorf("expected active Lambda RequestContext for /items/{id}, got %v", rc)
		}
		var gzBuf bytes.Buffer
		gz := gzip.NewWriter(&gzBuf)
		_, _ = gz.Write([]byte("<h1><script>alert(1)</script></h1>"))
		_ = gz.Close()
		return apiGWv2Response{
			StatusCode: 200,
			Headers: map[string]string{
				"Content-Type":     "text/html",
				"Content-Encoding": "gzip",
			},
			Cookies:         []string{"session=secretval; Path=/"},
			Body:            base64.StdEncoding.EncodeToString(gzBuf.Bytes()),
			IsBase64Encoded: true,
		}, nil
	}).(func(context.Context, apiGWv2Request) (apiGWv2Response, error))

	resp, err := v2Handler(context.Background(), apiGWv2Request{
		Version:        "2.0",
		RouteKey:       "GET /items/{id}",
		RawPath:        "/items/42",
		RawQueryString: "q=%3Cscript%3Ealert(1)%3C/script%3E",
		Cookies:        []string{"theme=dark"},
		Headers:        map[string]string{"host": "api.example.com"},
		PathParameters: map[string]string{"id": "42"},
		RequestContext: map[string]any{
			"domainName": "api.example.com",
			"http":       map[string]any{"method": "GET", "path": "/items/42"},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error from v2Handler: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(resp.Body, "Kova RASP") {
		t.Fatalf("expected HTTP 403 RASP block on Lambda v2 XSS, got %+v", resp)
	}

	// Deterministic freeze-safe flush must have ALREADY delivered findings and route hit!
	mu.Lock()
	gotFindings := len(findings)
	gotHits := append([]HitEntry(nil), hits...)
	mu.Unlock()
	if gotFindings < 2 {
		t.Fatalf("expected >=2 flushed findings (reflected-xss + insecure-cookie), got %d", gotFindings)
	}
	if len(gotHits) != 1 || gotHits[0].Path != "/items/{id}" {
		t.Fatalf("expected flushed hit for /items/{id}, got %+v", gotHits)
	}

	// 2. API Gateway v1 open redirect blocked with 403.
	v1Handler := WrapLambda(func(ev apiGWv1Request) (apiGWv1Response, error) {
		return apiGWv1Response{
			StatusCode: 302,
			Headers:    map[string]string{"Location": ev.QueryParams["next"]},
		}, nil
	}).(func(apiGWv1Request) (apiGWv1Response, error))

	v1Resp, err := v1Handler(apiGWv1Request{
		HTTPMethod:  "GET",
		Path:        "/redirect",
		Resource:    "/redirect",
		Headers:     map[string]string{"Host": "app.example.com"},
		QueryParams: map[string]string{"next": "https://evil.example/phish"},
	})
	if err != nil || v1Resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on Lambda v1 open redirect, got resp=%+v err=%v", v1Resp, err)
	}

	// 3. LambdaHandler interface (Invoke) returning BlockedError -> JSON 403 response.
	lh := WrapLambdaHandler(rawInvokeHandler{})
	rawPayload, _ := json.Marshal(apiGWv1Request{
		HTTPMethod:  "HEAD",
		Path:        "/run",
		Resource:    "/run",
		QueryParams: map[string]string{"c": "id"},
	})
	rawOut, err := lh.Invoke(context.Background(), rawPayload)
	if err != nil {
		t.Fatalf("LambdaHandler Invoke should convert BlockedError to 403 JSON, got err=%v", err)
	}
	var outMap map[string]any
	if err := json.Unmarshal(rawOut, &outMap); err != nil {
		t.Fatalf("invalid Lambda 403 JSON: %v", err)
	}
	if int(outMap["statusCode"].(float64)) != http.StatusForbidden || outMap["body"].(string) != "" {
		t.Fatalf("expected 403 with empty body for HEAD Lambda invoke, got %+v", outMap)
	}

	// 4. Non-HTTP SQS event passes cleanly with JSON sources extracted.
	var sqsPath string
	var sqsSources []Source
	sqsHandler := WrapLambda(func(ctx context.Context, ev map[string]any) error {
		rc := FromContext(ctx)
		sqsPath = rc.Path()
		sqsSources = rc.Sources()
		return nil
	}).(func(context.Context, map[string]any) error)

	err = sqsHandler(context.Background(), map[string]any{
		"Records": []any{
			map[string]any{"eventSource": "aws:sqs", "body": "order-999"},
		},
	})
	if err != nil || sqsPath != "/event/sqs" || len(sqsSources) == 0 {
		t.Fatalf("unexpected non-HTTP SQS handling: err=%v path=%q sources=%+v", err, sqsPath, sqsSources)
	}
}

func TestToolexecLambdaAndResponseRewrites(t *testing.T) {
	src := `package main

import (
	"context"
	"net/http"

	"github.com/aws/aws-lambda-go/lambda"
)

func handle(ctx context.Context, ev map[string]any) (map[string]any, error) {
	return ev, nil
}

func web(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: "123"})
	http.Redirect(w, r, "/home", http.StatusFound)
}

func main() {
	lambda.Start(handle)
	lambda.StartWithContext(context.Background(), handle)
}
`
	out, changed, err := toolexec.RewriteFile("/app/lambda_main.go", []byte(src), toolexec.RewriteOptions{
		InjectInit: true,
	})
	if err != nil || !changed {
		t.Fatalf("RewriteFile failed: changed=%v err=%v", changed, err)
	}
	got := string(out)
	for _, want := range []string{
		"lambda.Start(_kova.WrapLambda(handle))",
		"lambda.StartWithContext(context.Background(), _kova.WrapLambda(handle))",
		"_kova.HookHTTPSetCookie(",
		"_kova.HookHTTPRedirect(",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing expected rewrite %q in:\n%s", want, got)
		}
	}
}
