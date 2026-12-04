package kova

import (
	"net/http"
	"reflect"
	"strings"
	"sync"
)

// --- Shared route discovery & parameter matching helpers ---

type compiledRoute struct {
	method   string
	pattern  string
	segments []string
}

func compileRoutes(routes []RouteEntry) []compiledRoute {
	out := make([]compiledRoute, 0, len(routes))
	for _, r := range routes {
		if r.Path == "" {
			continue
		}
		out = append(out, compiledRoute{
			method:   strings.ToUpper(strings.TrimSpace(r.Method)),
			pattern:  r.Path,
			segments: splitPathSegments(r.Path),
		})
	}
	return out
}

func splitPathSegments(p string) []string {
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

// matchCompiledRoute matches (method, path) against discovered router patterns supporting
// Gin/Echo/Fiber `:param`, `*wildcard`, and Chi/net/http `{param}` / `{param:regex}` placeholders.
func matchCompiledRoute(routes []compiledRoute, method, reqPath string) (string, map[string]string) {
	if len(routes) == 0 {
		return "", nil
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	reqSegs := splitPathSegments(reqPath)

	var bestPattern string
	var bestParams map[string]string
	bestScore := -1

	for _, r := range routes {
		if r.method != "" && r.method != "ANY" && r.method != "*" && r.method != m {
			continue
		}
		params, score, ok := matchSegments(r.segments, reqSegs)
		if ok && score > bestScore {
			bestScore = score
			bestPattern = r.pattern
			bestParams = params
		}
	}
	return bestPattern, bestParams
}

func matchSegments(patSegs, reqSegs []string) (map[string]string, int, bool) {
	if len(patSegs) == 0 && len(reqSegs) == 0 {
		return nil, 100, true
	}
	var params map[string]string
	score := 0
	for i := 0; i < len(patSegs); i++ {
		ps := patSegs[i]
		// Catch-all wildcard (*filepath, *, {path...})
		if strings.HasPrefix(ps, "*") {
			name := strings.TrimPrefix(ps, "*")
			if name == "" {
				name = "wildcard"
			}
			val := strings.Join(reqSegs[minInt(i, len(reqSegs)):], "/")
			if val != "" {
				if params == nil {
					params = make(map[string]string)
				}
				params[name] = val
			}
			return params, score + 1, true
		}
		if strings.HasPrefix(ps, "{") && strings.HasSuffix(ps, "...}") {
			name := strings.TrimSuffix(strings.TrimPrefix(ps, "{"), "...}")
			val := strings.Join(reqSegs[minInt(i, len(reqSegs)):], "/")
			if val != "" && name != "" {
				if params == nil {
					params = make(map[string]string)
				}
				params[name] = val
			}
			return params, score + 1, true
		}
		if i >= len(reqSegs) {
			return nil, 0, false
		}
		rs := reqSegs[i]
		if strings.HasPrefix(ps, ":") && len(ps) > 1 {
			if params == nil {
				params = make(map[string]string)
			}
			params[ps[1:]] = rs
			score += 2
			continue
		}
		if strings.HasPrefix(ps, "{") && strings.HasSuffix(ps, "}") && len(ps) > 2 {
			inner := ps[1 : len(ps)-1]
			if colon := strings.IndexByte(inner, ':'); colon > 0 {
				inner = inner[:colon]
			}
			if inner != "" && inner != "$" {
				if params == nil {
					params = make(map[string]string)
				}
				params[inner] = rs
			}
			score += 2
			continue
		}
		if ps != rs {
			return nil, 0, false
		}
		score += 10
	}
	if len(patSegs) != len(reqSegs) {
		return nil, 0, false
	}
	return params, score, true
}

func wrapRouterHandler(framework string, next http.Handler, routes []RouteEntry) http.Handler {
	if len(routes) > 0 {
		SendRoutes(framework, routes)
	}
	return wrapRouterHandlerCompiled(framework, next, compileRoutes(routes))
}

func wrapRouterHandlerCompiled(framework string, next http.Handler, compiled []compiledRoute) http.Handler {
	return HTTPMiddleware(framework, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rc := FromContext(r.Context()); rc != nil {
			rc.SetFramework(framework)
			if len(compiled) > 0 && r.URL != nil {
				if pat, params := matchCompiledRoute(compiled, r.Method, r.URL.Path); pat != "" {
					matched := pat
					rc.SetRouteResolver(func() string { return matched })
					if len(params) > 0 {
						rc.AddSources(SourcesFromParams(params))
					}
				}
			}
		}
		next.ServeHTTP(w, r)
	}))
}

// --- Gin integration (zero third-party dependency) ---

// DiscoverGinRoutes extracts registered routes from a *gin.Engine (or any value exposing
// `Routes()` returning a slice of structs with `Method`, `Path`, and optional `Handler` fields).
func DiscoverGinRoutes(engine any) []RouteEntry {
	return discoverMethodPathRoutes(engine, "Routes", "Handler")
}

// WrapGin wraps a *gin.Engine (as http.Handler) with startup route discovery, `:param` / `*wildcard`
// extraction, response inspection, route coverage, and RASP 403 blocking.
func WrapGin(engine http.Handler) http.Handler {
	if engine == nil {
		return nil
	}
	routes := DiscoverGinRoutes(engine)
	return wrapRouterHandler("gin", engine, routes)
}

// HandleGinContext runs Kova instrumentation inside a Gin middleware (`func(c *gin.Context)`).
// Usage: `r.Use(func(c *gin.Context) { kova.HandleGinContext(c) })`.
func HandleGinContext(c any) {
	if c == nil || !ActiveConfig().Enabled {
		invokeZeroArgMethod(c, "Next")
		return
	}
	rv := reflect.ValueOf(c)
	elem := derefValue(rv)
	if !elem.IsValid() || elem.Kind() != reflect.Struct {
		invokeZeroArgMethod(c, "Next")
		return
	}

	req := extractHTTPRequestField(elem, "Request")
	if req == nil {
		invokeZeroArgMethod(c, "Next")
		return
	}

	// If already wrapped by WrapGin, upgrade framework/route/params on the existing RequestContext
	// and also recover BlockedError inside gin.Recovery() so Gin does not turn 403 blocks into 500.
	if existing := FromContext(req.Context()); existing != nil {
		existing.SetFramework("gin")
		if fp := invokeStringMethod(c, "FullPath"); fp != "" {
			existing.SetRouteResolver(func() string { return fp })
		}
		if params := extractGinParams(elem); len(params) > 0 {
			existing.AddSources(SourcesFromParams(params))
		}
		defer func() {
			if rec := recover(); rec != nil {
				if err, ok := rec.(error); ok {
					if _, blocked := IsBlocked(err); blocked {
						abortGinBlocked(c, elem, req.Method)
						return
					}
				}
				panic(rec)
			}
		}()
		invokeZeroArgMethod(c, "Next")
		return
	}

	path := "/"
	if req.URL != nil && req.URL.Path != "" {
		path = req.URL.Path
	}
	if !ActiveConfig().ShouldInspectPath(path) {
		invokeZeroArgMethod(c, "Next")
		return
	}
	var peekedBody []byte
	if req.Body != nil && req.Body != http.NoBody {
		peekedBody = PeekAndRestoreBody(req)
	}
	contentType := req.Header.Get("Content-Type")
	rc := NewRequestContext(
		"gin",
		req.Method,
		path,
		func() []Source {
			srcs := ExtractHTTPRequestSourcesWithBody(req, peekedBody, contentType)
			if params := extractGinParams(elem); len(params) > 0 {
				srcs = append(srcs, SourcesFromParams(params)...)
			}
			return srcs
		},
		func() string {
			return invokeStringMethod(c, "FullPath")
		},
	)
	scope := Enter(rc, true)
	defer scope.Close()

	// Attach RequestContext to c.Request so downstream handlers using c.Request.Context() see it.
	reqField := elem.FieldByName("Request")
	if reqField.IsValid() && reqField.CanSet() {
		updated := req.WithContext(WithRequestContext(req.Context(), rc))
		if updatedVal := reflect.ValueOf(updated); updatedVal.Type().AssignableTo(reqField.Type()) {
			reqField.Set(updatedVal)
		}
	}

	defer func() {
		if rec := recover(); rec != nil {
			if err, ok := rec.(error); ok {
				if _, blocked := IsBlocked(err); blocked {
					abortGinBlocked(c, elem, req.Method)
					return
				}
			}
			panic(rec)
		}
	}()

	invokeZeroArgMethod(c, "Next")
}

func extractGinParams(elem reflect.Value) map[string]string {
	pf := elem.FieldByName("Params")
	if !pf.IsValid() || pf.Kind() != reflect.Slice || pf.Len() == 0 {
		return nil
	}
	out := make(map[string]string, pf.Len())
	for i := 0; i < pf.Len(); i++ {
		item := derefValue(pf.Index(i))
		if !item.IsValid() || item.Kind() != reflect.Struct {
			continue
		}
		k := stringField(item, "Key")
		v := stringField(item, "Value")
		if k != "" && v != "" {
			out[k] = v
		}
	}
	return out
}

func abortGinBlocked(c any, elem reflect.Value, method string) {
	// Prefer c.AbortWithStatus(403) + body write if available.
	rv := reflect.ValueOf(c)
	if w := extractResponseWriterField(elem, "Writer"); w != nil {
		if m := rv.MethodByName("Abort"); m.IsValid() && m.Type().NumIn() == 0 {
			m.Call(nil)
		}
		writeBlockedHTTP(w, method)
		return
	}
	if m := rv.MethodByName("AbortWithStatus"); m.IsValid() && m.Type().NumIn() == 1 {
		m.Call([]reflect.Value{reflect.ValueOf(http.StatusForbidden)})
	}
}

// --- Echo integration (zero third-party dependency) ---

// DiscoverEchoRoutes extracts registered routes from an *echo.Echo instance (`Routes()` returning
// structs with `Method`, `Path`, `Name`).
func DiscoverEchoRoutes(echoApp any) []RouteEntry {
	return discoverMethodPathRoutes(echoApp, "Routes", "Name")
}

// WrapEcho wraps an *echo.Echo (as http.Handler) with startup route discovery, `:param` extraction,
// response inspection, route coverage, and RASP 403 blocking.
func WrapEcho(echoApp http.Handler) http.Handler {
	if echoApp == nil {
		return nil
	}
	routes := DiscoverEchoRoutes(echoApp)
	return wrapRouterHandler("echo", echoApp, routes)
}

// EchoMiddleware returns a standard `func(http.Handler) http.Handler` compatible with
// `e.Use(echo.WrapMiddleware(kova.EchoMiddleware(e)))`.
func EchoMiddleware(echoApp any) func(http.Handler) http.Handler {
	var once sync.Once
	var compiled []compiledRoute
	return func(next http.Handler) http.Handler {
		return HTTPMiddleware("echo", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			once.Do(func() {
				if echoApp != nil {
					routes := DiscoverEchoRoutes(echoApp)
					if len(routes) > 0 {
						SendRoutes("echo", routes)
						compiled = compileRoutes(routes)
					}
				}
			})
			if rc := FromContext(r.Context()); rc != nil {
				rc.SetFramework("echo")
				if len(compiled) > 0 && r.URL != nil {
					if pat, params := matchCompiledRoute(compiled, r.Method, r.URL.Path); pat != "" {
						matched := pat
						rc.SetRouteResolver(func() string { return matched })
						if len(params) > 0 {
							rc.AddSources(SourcesFromParams(params))
						}
					}
				}
			}
			next.ServeHTTP(w, r)
		}))
	}
}

// --- Chi integration (zero third-party dependency) ---

// DiscoverChiRoutes walks a *chi.Mux (or any Chi-compatible router exposing `Routes()` with
// `Pattern`, `Handlers`, and `SubRoutes`) and returns all flattened endpoints.
func DiscoverChiRoutes(router any) []RouteEntry {
	if router == nil {
		return nil
	}
	var out []RouteEntry
	seen := make(map[string]bool)
	var walk func(r any, prefix string)
	walk = func(r any, prefix string) {
		if r == nil {
			return
		}
		rv := reflect.ValueOf(r)
		if !rv.IsValid() || (rv.Kind() == reflect.Pointer && rv.IsNil()) {
			return
		}
		m := rv.MethodByName("Routes")
		if !m.IsValid() || m.Type().NumIn() != 0 || m.Type().NumOut() < 1 {
			return
		}
		res := m.Call(nil)[0]
		if res.Kind() != reflect.Slice {
			return
		}
		for i := 0; i < res.Len(); i++ {
			rt := derefValue(res.Index(i))
			if !rt.IsValid() || rt.Kind() != reflect.Struct {
				continue
			}
			pat := stringField(rt, "Pattern")
			fullPath := joinChiPatterns(prefix, pat)

			handlersField := rt.FieldByName("Handlers")
			if handlersField.IsValid() && handlersField.Kind() == reflect.Map {
				iter := handlersField.MapRange()
				for iter.Next() {
					if iter.Key().Kind() != reflect.String {
						continue
					}
					method := strings.ToUpper(strings.TrimSpace(iter.Key().String()))
					if method == "" || method == "*" {
						method = "ANY"
					}
					key := method + "\x00" + fullPath
					if !seen[key] {
						seen[key] = true
						out = append(out, RouteEntry{Method: method, Path: fullPath})
					}
				}
			}

			sub := rt.FieldByName("SubRoutes")
			if sub.IsValid() && !sub.IsZero() && sub.CanInterface() {
				subPrefix := strings.TrimSuffix(fullPath, "/*")
				walk(sub.Interface(), subPrefix)
			}
		}
	}
	walk(router, "")
	return out
}

func joinChiPatterns(prefix, pat string) string {
	p := strings.TrimSuffix(prefix, "/")
	if pat == "" {
		if p == "" {
			return "/"
		}
		return p
	}
	if !strings.HasPrefix(pat, "/") {
		pat = "/" + pat
	}
	joined := p + pat
	if joined == "" {
		return "/"
	}
	return joined
}

// WrapChi wraps a *chi.Mux (as http.Handler) with startup route discovery, `{param}` extraction,
// response inspection, route coverage, and RASP 403 blocking.
func WrapChi(router http.Handler) http.Handler {
	if router == nil {
		return nil
	}
	routes := DiscoverChiRoutes(router)
	return wrapRouterHandler("chi", router, routes)
}

// ChiMiddleware returns a `func(http.Handler) http.Handler` middleware for `r.Use(kova.ChiMiddleware(r))`.
// Route discovery runs lazily once on the first request after all routes have been registered.
func ChiMiddleware(router any) func(http.Handler) http.Handler {
	var once sync.Once
	var compiled []compiledRoute
	return func(next http.Handler) http.Handler {
		return HTTPMiddleware("chi", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			once.Do(func() {
				if router != nil {
					routes := DiscoverChiRoutes(router)
					if len(routes) > 0 {
						SendRoutes("chi", routes)
						compiled = compileRoutes(routes)
					}
				}
			})
			if rc := FromContext(r.Context()); rc != nil {
				rc.SetFramework("chi")
				if len(compiled) > 0 && r.URL != nil {
					if pat, params := matchCompiledRoute(compiled, r.Method, r.URL.Path); pat != "" {
						matched := pat
						rc.SetRouteResolver(func() string { return matched })
						if len(params) > 0 {
							rc.AddSources(SourcesFromParams(params))
						}
					}
				}
			}
			next.ServeHTTP(w, r)
		}))
	}
}

// --- Fiber (fasthttp) integration (zero third-party dependency) ---

// FiberRequest describes a Fiber/fasthttp HTTP request passed to RunFiberRequest.
type FiberRequest struct {
	Method       string
	Path         string
	RoutePattern string
	RawQuery     string
	Host         string
	IsHTTPS      bool
	Headers      http.Header
	Params       map[string]string
	Body         []byte
	ContentType  string
}

// FiberResponse describes a Fiber/fasthttp HTTP response inspected by RunFiberRequest.
type FiberResponse struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
	Blocked    bool
}

// DiscoverFiberRoutes extracts registered routes from a *fiber.App (`GetRoutes()` returning
// structs with `Method`, `Path`, `Name`).
func DiscoverFiberRoutes(app any) []RouteEntry {
	return discoverMethodPathRoutes(app, "GetRoutes", "Name")
}

// RunFiberRequest wraps a Fiber/fasthttp request handler with Kova context tracking, source
// extraction, response inspection (XSS/redirect/cookies), route coverage, and RASP 403 blocking.
func RunFiberRequest(req FiberRequest, next func() (FiberResponse, error)) (resp FiberResponse, err error) {
	path := req.Path
	if path == "" {
		path = "/"
	}
	if !ActiveConfig().ShouldInspectPath(path) {
		return next()
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	routePattern := req.RoutePattern

	rc := NewRequestContext(
		"fiber",
		method,
		path,
		func() []Source {
			var out []Source
			if req.RawQuery != "" {
				out = append(out, SourcesFromQuery(req.RawQuery)...)
			}
			if len(req.Params) > 0 {
				out = append(out, SourcesFromParams(req.Params)...)
			}
			if len(req.Headers) > 0 {
				out = append(out, SourcesFromHeader(req.Headers)...)
			}
			if len(req.Body) > 0 {
				ct := req.ContentType
				if ct == "" && req.Headers != nil {
					ct = req.Headers.Get("Content-Type")
				}
				out = append(out, SourcesFromBody(req.Body, ct)...)
			}
			return out
		},
		func() string { return routePattern },
	)
	scope := Enter(rc, true)
	defer scope.Close()

	defer func() {
		if rec := recover(); rec != nil {
			if e, ok := rec.(error); ok {
				if _, blocked := IsBlocked(e); blocked {
					resp = blockedFiberResponse(method)
					err = nil
					return
				}
			}
			panic(rec)
		}
	}()

	resp, err = next()
	if err != nil {
		if _, blocked := IsBlocked(err); blocked {
			return blockedFiberResponse(method), nil
		}
		return resp, err
	}
	if resp.StatusCode == 0 {
		resp.StatusCode = http.StatusOK
	}
	if resp.Headers != nil {
		if InspectResponse(rc, resp.StatusCode, resp.Headers, resp.Body, req.Host, req.IsHTTPS, nil, true) {
			return blockedFiberResponse(method), nil
		}
	}
	return resp, nil
}

func blockedFiberResponse(method string) FiberResponse {
	h := make(http.Header)
	h.Set("Content-Type", "text/plain; charset=utf-8")
	var body []byte
	if method != http.MethodHead {
		body = []byte("Request blocked by Kova RASP.\n")
	}
	return FiberResponse{
		StatusCode: http.StatusForbidden,
		Headers:    h,
		Body:       body,
		Blocked:    true,
	}
}

// --- Reflection helpers ---

func discoverMethodPathRoutes(router any, listMethod, handlerField string) []RouteEntry {
	if router == nil {
		return nil
	}
	rv := reflect.ValueOf(router)
	if !rv.IsValid() || (rv.Kind() == reflect.Pointer && rv.IsNil()) {
		return nil
	}
	m := rv.MethodByName(listMethod)
	if !m.IsValid() || m.Type().NumOut() < 1 {
		return nil
	}
	var callArgs []reflect.Value
	if m.Type().NumIn() == 1 && m.Type().In(0).Kind() == reflect.Bool {
		// Fiber's GetRoutes(filterUseOption ...bool) or GetRoutes(bool)
		if !m.Type().IsVariadic() {
			callArgs = []reflect.Value{reflect.ValueOf(true)}
		}
	} else if m.Type().NumIn() != 0 && !m.Type().IsVariadic() {
		return nil
	}
	res := m.Call(callArgs)[0]
	if res.Kind() != reflect.Slice {
		return nil
	}

	seen := make(map[string]bool)
	out := make([]RouteEntry, 0, res.Len())
	for i := 0; i < res.Len(); i++ {
		item := derefValue(res.Index(i))
		if !item.IsValid() || item.Kind() != reflect.Struct {
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(stringField(item, "Method")))
		p := strings.TrimSpace(stringField(item, "Path"))
		if p == "" {
			continue
		}
		if method == "" {
			method = "ANY"
		}
		key := method + "\x00" + p
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, RouteEntry{
			Method:  method,
			Path:    p,
			Handler: stringField(item, handlerField),
		})
	}
	return out
}

func derefValue(v reflect.Value) reflect.Value {
	for v.IsValid() && (v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface) {
		if v.IsNil() {
			return reflect.Value{}
		}
		v = v.Elem()
	}
	return v
}

func stringField(structVal reflect.Value, name string) string {
	f := structVal.FieldByName(name)
	if f.IsValid() && f.Kind() == reflect.String {
		return f.String()
	}
	return ""
}

func invokeZeroArgMethod(target any, name string) {
	if target == nil {
		return
	}
	m := reflect.ValueOf(target).MethodByName(name)
	if m.IsValid() && m.Type().NumIn() == 0 {
		m.Call(nil)
	}
}

func invokeStringMethod(target any, name string) string {
	if target == nil {
		return ""
	}
	m := reflect.ValueOf(target).MethodByName(name)
	if m.IsValid() && m.Type().NumIn() == 0 && m.Type().NumOut() == 1 && m.Type().Out(0).Kind() == reflect.String {
		return m.Call(nil)[0].String()
	}
	return ""
}

func extractHTTPRequestField(elem reflect.Value, name string) *http.Request {
	f := elem.FieldByName(name)
	if !f.IsValid() || !f.CanInterface() {
		return nil
	}
	req, _ := f.Interface().(*http.Request)
	return req
}

func extractResponseWriterField(elem reflect.Value, name string) http.ResponseWriter {
	f := elem.FieldByName(name)
	if !f.IsValid() || !f.CanInterface() {
		return nil
	}
	w, _ := f.Interface().(http.ResponseWriter)
	return w
}
