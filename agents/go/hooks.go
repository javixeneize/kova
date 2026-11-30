package kova

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"sync"
)

// Compile-time instrumentation hooks invoked by code rewritten via `kova-go build` (-toolexec).
// Concrete sink detectors (#14) and framework wrappers (#13) plug directly into these dispatchers
// without changing the AST rewriter's generated call signatures.
var (
	hookMu            sync.RWMutex
	fileSinkHook      func(sink, path string) error
	execSinkHook      func(sink, name string, args []string) error
	httpHandlerWrapFn func(h http.Handler) http.Handler
)

// RegisterFileSinkHook registers the file path-traversal checker invoked by instrumented os.* calls.
func RegisterFileSinkHook(fn func(sink, path string) error) {
	hookMu.Lock()
	fileSinkHook = fn
	hookMu.Unlock()
}

// RegisterExecSinkHook registers the command/argument-injection checker invoked by instrumented exec.Command* calls.
func RegisterExecSinkHook(fn func(sink, name string, args []string) error) {
	hookMu.Lock()
	execSinkHook = fn
	hookMu.Unlock()
}

// RegisterHTTPHandlerWrapper registers the HTTP middleware wrapper used by instrumented net/http entrypoints.
func RegisterHTTPHandlerWrapper(fn func(h http.Handler) http.Handler) {
	hookMu.Lock()
	httpHandlerWrapFn = fn
	hookMu.Unlock()
}

// InitAgent is inserted into instrumented main packages to initialize Kova automatically from
// IAST_* env vars if Start / StartWithConfig has not already been called.
func InitAgent() {
	if started.Load() {
		return
	}
	Start()
}

// WrapHTTPHandler wraps an http.Handler with Kova request tracking and RASP 403 recovery.
func WrapHTTPHandler(h http.Handler) http.Handler {
	if h == nil {
		h = http.DefaultServeMux
	}
	hookMu.RLock()
	custom := httpHandlerWrapFn
	hookMu.RUnlock()
	if custom != nil {
		return custom(h)
	}
	return Middleware(h)
}

// Middleware wraps an http.Handler with Kova per-request context, source extraction, response
// inspection (reflected XSS, open redirect, insecure cookies), coverage, and RASP 403 recovery.
func Middleware(next http.Handler) http.Handler {
	return HTTPMiddleware("net/http", next)
}

func normalizeGoServeMuxPattern(pattern string) string {
	// Go 1.22+ patterns look like "GET /users/{id}" or "example.com/users/{id}"
	if _, rest, ok := cutSpace(pattern); ok {
		pattern = rest
	}
	if idx := indexSlash(pattern); idx > 0 {
		pattern = pattern[idx:]
	}
	return pattern
}

func cutSpace(s string) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' {
			j := i + 1
			for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
				j++
			}
			return s[:i], s[j:], true
		}
	}
	return s, "", false
}

func indexSlash(s string) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			return i
		}
	}
	return -1
}

func writeBlockedHTTP(w http.ResponseWriter, method string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	if method != http.MethodHead {
		_, _ = w.Write([]byte("Request blocked by Kova RASP.\n"))
	}
}

// --- Compile-time rewritten stdlib sink wrappers ---

// HookListenAndServe replaces http.ListenAndServe in instrumented binaries.
func HookListenAndServe(addr string, handler http.Handler) error {
	InitAgent()
	FlushDefaultMuxRoutes()
	return http.ListenAndServe(addr, WrapHTTPHandler(handler))
}

// HookListenAndServeTLS replaces http.ListenAndServeTLS in instrumented binaries.
func HookListenAndServeTLS(addr, certFile, keyFile string, handler http.Handler) error {
	InitAgent()
	FlushDefaultMuxRoutes()
	return http.ListenAndServeTLS(addr, certFile, keyFile, WrapHTTPHandler(handler))
}

func attachPatternContext(pattern string, r *http.Request) {
	rc := Current()
	if rc == nil || pattern == "" {
		return
	}
	norm := normalizeGoServeMuxPattern(pattern)
	if norm != "" {
		rc.SetRouteResolver(func() string { return norm })
	}
	for _, name := range patternWildcardNames(pattern) {
		if val := r.PathValue(name); val != "" {
			rc.AddSource("path", name, val)
		}
	}
}

// HookHandleFunc wraps handlers registered on http.DefaultServeMux.
func HookHandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	InitAgent()
	recordDefaultMuxRoute(pattern)
	http.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		FlushDefaultMuxRoutes()
		if Current() != nil {
			attachPatternContext(pattern, r)
			handler(w, r)
			return
		}
		WrapHTTPHandler(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			attachPatternContext(pattern, req)
			handler(rw, req)
		})).ServeHTTP(w, r)
	})
}

// HookHandle wraps http.Handler registrations on http.DefaultServeMux.
func HookHandle(pattern string, handler http.Handler) {
	InitAgent()
	recordDefaultMuxRoute(pattern)
	http.Handle(pattern, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		FlushDefaultMuxRoutes()
		if Current() != nil {
			attachPatternContext(pattern, r)
			handler.ServeHTTP(w, r)
			return
		}
		WrapHTTPHandler(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			attachPatternContext(pattern, req)
			handler.ServeHTTP(rw, req)
		})).ServeHTTP(w, r)
	}))
}

// HookOpen replaces os.Open in instrumented packages.
func HookOpen(name string) (*os.File, error) {
	hookMu.RLock()
	fn := fileSinkHook
	hookMu.RUnlock()
	if fn != nil {
		if err := fn("os.Open", name); err != nil {
			return nil, err
		}
	}
	return os.Open(name)
}

// HookReadFile replaces os.ReadFile in instrumented packages.
func HookReadFile(name string) ([]byte, error) {
	hookMu.RLock()
	fn := fileSinkHook
	hookMu.RUnlock()
	if fn != nil {
		if err := fn("os.ReadFile", name); err != nil {
			return nil, err
		}
	}
	return os.ReadFile(name)
}

// HookOpenFile replaces os.OpenFile in instrumented packages.
func HookOpenFile(name string, flag int, perm os.FileMode) (*os.File, error) {
	hookMu.RLock()
	fn := fileSinkHook
	hookMu.RUnlock()
	if fn != nil {
		if err := fn("os.OpenFile", name); err != nil {
			return nil, err
		}
	}
	return os.OpenFile(name, flag, perm)
}

// HookWriteFile replaces os.WriteFile in instrumented packages.
func HookWriteFile(name string, data []byte, perm os.FileMode) error {
	hookMu.RLock()
	fn := fileSinkHook
	hookMu.RUnlock()
	if fn != nil {
		if err := fn("os.WriteFile", name); err != nil {
			return err
		}
	}
	return os.WriteFile(name, data, perm)
}

// HookRemove replaces os.Remove in instrumented packages.
func HookRemove(name string) error {
	hookMu.RLock()
	fn := fileSinkHook
	hookMu.RUnlock()
	if fn != nil {
		if err := fn("os.Remove", name); err != nil {
			return err
		}
	}
	return os.Remove(name)
}

// HookExecCommand replaces exec.Command in instrumented packages.
func HookExecCommand(name string, arg ...string) *exec.Cmd {
	hookMu.RLock()
	fn := execSinkHook
	hookMu.RUnlock()
	if fn != nil {
		if err := fn("os/exec.Command", name, arg); err != nil {
			cmd := exec.Command("")
			cmd.Err = err
			return cmd
		}
	}
	return exec.Command(name, arg...)
}

// HookExecCommandContext replaces exec.CommandContext in instrumented packages.
func HookExecCommandContext(ctx context.Context, name string, arg ...string) *exec.Cmd {
	hookMu.RLock()
	fn := execSinkHook
	hookMu.RUnlock()
	if fn != nil {
		if err := fn("os/exec.CommandContext", name, arg); err != nil {
			cmd := exec.CommandContext(ctx, "")
			cmd.Err = err
			return cmd
		}
	}
	return exec.CommandContext(ctx, name, arg...)
}
