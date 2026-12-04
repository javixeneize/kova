package kova

import (
	"net/http"
	"strings"
	"sync"
)

var (
	defaultRoutesMu       sync.Mutex
	defaultMuxRoutes      []RouteEntry
	defaultMuxRoutesSent  bool
	defaultMuxRoutesIndex = make(map[string]bool)
)

// recordDefaultMuxRoute records a route registered via http.Handle / http.HandleFunc.
func recordDefaultMuxRoute(pattern string) {
	entry := parseGoServeMuxRoute(pattern)
	if entry.Path == "" {
		return
	}
	key := entry.Method + "\x00" + entry.Path
	defaultRoutesMu.Lock()
	if !defaultMuxRoutesIndex[key] {
		defaultMuxRoutesIndex[key] = true
		defaultMuxRoutes = append(defaultMuxRoutes, entry)
	}
	defaultRoutesMu.Unlock()
}

// FlushDefaultMuxRoutes sends any routes collected from http.Handle / http.HandleFunc registrations.
func FlushDefaultMuxRoutes() {
	defaultRoutesMu.Lock()
	if len(defaultMuxRoutes) == 0 || defaultMuxRoutesSent {
		defaultRoutesMu.Unlock()
		return
	}
	cp := make([]RouteEntry, len(defaultMuxRoutes))
	copy(cp, defaultMuxRoutes)
	defaultMuxRoutesSent = true
	defaultRoutesMu.Unlock()

	SendRoutes("net/http", cp)
}

func resetDefaultMuxRoutes() {
	defaultRoutesMu.Lock()
	defaultMuxRoutes = nil
	defaultMuxRoutesSent = false
	defaultMuxRoutesIndex = make(map[string]bool)
	defaultRoutesMu.Unlock()
}

// parseGoServeMuxRoute extracts (Method, Path) from a Go 1.22+ ServeMux pattern such as
// "GET /users/{id}", "POST example.com/orders", or "/health".
func parseGoServeMuxRoute(pattern string) RouteEntry {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return RouteEntry{}
	}
	method := "ANY"
	rest := p
	if m, after, ok := cutSpace(p); ok {
		up := strings.ToUpper(m)
		switch up {
		case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
			http.MethodPatch, http.MethodDelete, http.MethodConnect,
			http.MethodOptions, http.MethodTrace:
			method = up
			rest = strings.TrimSpace(after)
		}
	}
	if idx := indexSlash(rest); idx > 0 {
		rest = rest[idx:]
	}
	if rest == "" {
		rest = "/"
	}
	return RouteEntry{Method: method, Path: rest}
}

// HTTPMiddleware wraps an http.Handler with Kova request context tracking, source extraction,
// response inspection (reflected XSS including gzipped HTML, open redirect, insecure cookies),
// route coverage, and RASP 403 recovery under the given framework label.
func HTTPMiddleware(framework string, next http.Handler) http.Handler {
	if next == nil {
		next = http.DefaultServeMux
	}
	if framework == "" {
		framework = "net/http"
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := "/"
		if r.URL != nil && r.URL.Path != "" {
			path = r.URL.Path
		}
		if !ActiveConfig().ShouldInspectPath(path) {
			next.ServeHTTP(w, r)
			return
		}
		var peekedBody []byte
		if r.Body != nil && r.Body != http.NoBody {
			peekedBody = PeekAndRestoreBody(r)
		}
		contentType := r.Header.Get("Content-Type")
		var reqWithCtx *http.Request
		rc := NewRequestContext(
			framework,
			r.Method,
			path,
			func() []Source {
				req := reqWithCtx
				if req == nil {
					req = r
				}
				return ExtractHTTPRequestSourcesWithBody(req, peekedBody, contentType)
			},
			func() string {
				if p := requestPattern(reqWithCtx); p != "" {
					return normalizeGoServeMuxPattern(p)
				}
				if p := requestPattern(r); p != "" {
					return normalizeGoServeMuxPattern(p)
				}
				return ""
			},
		)
		scope := Enter(rc, true)
		defer scope.Close()

		reqWithCtx = r.WithContext(WithRequestContext(r.Context(), rc))
		ri := newResponseInspector(w, reqWithCtx, rc)
		defer func() {
			if rec := recover(); rec != nil {
				if err, ok := rec.(error); ok {
					if _, blocked := IsBlocked(err); blocked {
						ri.WriteBlocked()
						return
					}
				}
				panic(rec)
			}
			ri.Finish()
		}()

		next.ServeHTTP(ri, reqWithCtx)
	})
}

// ServeMux wraps standard http.ServeMux with automatic route discovery, Go 1.22+ pattern
// resolution, response inspection, and RASP 403 blocking.
type ServeMux struct {
	mux       *http.ServeMux
	mu        sync.Mutex
	routes    []RouteEntry
	routeSeen map[string]bool
	reported  bool
}

// NewServeMux creates a Kova-instrumented drop-in wrapper around http.NewServeMux().
func NewServeMux() *ServeMux {
	return &ServeMux{
		mux:       http.NewServeMux(),
		routeSeen: make(map[string]bool),
	}
}

// Handle registers a handler for pattern and records the route for startup discovery.
func (m *ServeMux) Handle(pattern string, handler http.Handler) {
	m.addRoute(pattern)
	m.mux.Handle(pattern, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attachPatternContext(pattern, r)
		handler.ServeHTTP(w, r)
	}))
}

// HandleFunc registers a handler function for pattern and records the route for startup discovery.
func (m *ServeMux) HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	m.Handle(pattern, http.HandlerFunc(handler))
}

func (m *ServeMux) addRoute(pattern string) {
	entry := parseGoServeMuxRoute(pattern)
	if entry.Path == "" {
		return
	}
	key := entry.Method + "\x00" + entry.Path
	m.mu.Lock()
	if !m.routeSeen[key] {
		m.routeSeen[key] = true
		m.routes = append(m.routes, entry)
	}
	m.mu.Unlock()
}

// Routes returns a copy of all routes registered on this ServeMux.
func (m *ServeMux) Routes() []RouteEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]RouteEntry, len(m.routes))
	copy(cp, m.routes)
	return cp
}

// ReportRoutes sends all registered routes to the configured collector (idempotent).
func (m *ServeMux) ReportRoutes() {
	m.mu.Lock()
	if m.reported || len(m.routes) == 0 {
		m.mu.Unlock()
		return
	}
	m.reported = true
	cp := make([]RouteEntry, len(m.routes))
	copy(cp, m.routes)
	m.mu.Unlock()
	SendRoutes("net/http", cp)
}

// ServeHTTP dispatches the request through Kova's HTTP middleware and underlying http.ServeMux.
func (m *ServeMux) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.ReportRoutes()
	HTTPMiddleware("net/http", m.mux).ServeHTTP(w, r)
}

// HookHTTPRedirect replaces http.Redirect in -toolexec instrumented packages, checking open-redirect
// before writing the 3xx response (blocking with HTTP 403 in RASP block mode).
func HookHTTPRedirect(w http.ResponseWriter, r *http.Request, targetURL string, code int) {
	if ActiveConfig().Enabled && !Busy() {
		if rc := FromContext(r.Context()); rc != nil {
			ownHost := ""
			if r != nil {
				ownHost = r.Host
			}
			if ri, ok := w.(*responseInspector); ok {
				ri.skipRedirect = true
			}
			var blocked bool
			RunGuarded(func() {
				if f := CheckOpenRedirect(rc, targetURL, ownHost, nil, true); f != nil && f.Blocked {
					blocked = true
				}
			})
			if blocked {
				if ri, ok := w.(*responseInspector); ok {
					ri.WriteBlocked()
					return
				}
				method := http.MethodGet
				if r != nil {
					method = r.Method
				}
				writeBlockedHTTP(w, method)
				return
			}
		}
	}
	http.Redirect(w, r, targetURL, code)
}

// HookHTTPSetCookie replaces http.SetCookie in -toolexec instrumented packages, checking cookie
// security flags (HttpOnly, SameSite, Secure over HTTPS).
func HookHTTPSetCookie(w http.ResponseWriter, cookie *http.Cookie) {
	if cookie != nil && ActiveConfig().Enabled && !Busy() {
		if rc := Current(); rc != nil {
			isHTTPS := false
			if ri, ok := w.(*responseInspector); ok {
				if ri.req != nil {
					isHTTPS = isRequestHTTPS(ri.req)
				}
				if ri.skipCookies == nil {
					ri.skipCookies = make(map[string]bool)
				}
				ri.skipCookies[cookie.Name] = true
			}
			RunGuarded(func() {
				_ = CheckSetCookie(rc, cookie.String(), isHTTPS, nil)
			})
		}
	}
	http.SetCookie(w, cookie)
}
