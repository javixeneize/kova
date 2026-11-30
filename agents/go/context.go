package kova

import (
	"bytes"
	"context"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// Source represents a single untrusted value extracted from an incoming request.
type Source struct {
	Origin string `json:"origin"`
	Name   string `json:"name"`
	Value  string `json:"value"`
}

// RequestContext holds per-request metadata, lazily extracted sources, route template, and notes.
type RequestContext struct {
	mu           sync.RWMutex
	Framework    string
	Method       string
	RawPath      string
	routeFn      func() string
	loadSources  func() []Source
	sources      []Source
	extraSources []Source
	seenSources  map[string]struct{}
	notes        map[string]any
	ended        atomic.Bool
}

// NewRequestContext creates a new per-request context.
func NewRequestContext(framework, method, rawPath string, loadSources func() []Source, routeFn func() string) *RequestContext {
	if framework == "" {
		framework = "net/http"
	}
	if method == "" {
		method = "GET"
	}
	if rawPath == "" {
		rawPath = "/"
	}
	return &RequestContext{
		Framework:   framework,
		Method:      strings.ToUpper(method),
		RawPath:     rawPath,
		routeFn:     routeFn,
		loadSources: loadSources,
		seenSources: make(map[string]struct{}),
		notes:       make(map[string]any),
	}
}

// Path returns the resolved route template (e.g. "/users/{id}") if available, otherwise RawPath.
func (c *RequestContext) Path() string {
	if c == nil {
		return "/"
	}
	c.mu.RLock()
	fn := c.routeFn
	raw := c.RawPath
	c.mu.RUnlock()
	if fn != nil {
		if resolved := safeCallString(fn); resolved != "" {
			return resolved
		}
	}
	return raw
}

// IsMatchedRoute reports whether a route template resolver is present and resolved non-empty.
func (c *RequestContext) IsMatchedRoute() bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	fn := c.routeFn
	c.mu.RUnlock()
	if fn == nil {
		return true
	}
	return safeCallString(fn) != ""
}

// SetRouteResolver sets or replaces the route template resolver for this request.
func (c *RequestContext) SetRouteResolver(fn func() string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.routeFn = fn
	c.mu.Unlock()
}

// SetFramework updates the framework label (e.g., upgrading "net/http" to "gin" or "chi").
func (c *RequestContext) SetFramework(fw string) {
	if c == nil || fw == "" {
		return
	}
	c.mu.Lock()
	c.Framework = fw
	c.mu.Unlock()
}

// GetFramework returns the framework label safely.
func (c *RequestContext) GetFramework() string {
	if c == nil {
		return "net/http"
	}
	c.mu.RLock()
	fw := c.Framework
	c.mu.RUnlock()
	return fw
}

// Sources returns all lazily loaded and dynamically added sources for this request.
func (c *RequestContext) Sources() []Source {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sources == nil {
		c.sources = make([]Source, 0, 8)
		if c.loadSources != nil {
			for _, s := range safeCallSources(c.loadSources) {
				c.pushUniqueLocked(s)
			}
		}
		for _, s := range c.extraSources {
			c.pushUniqueLocked(s)
		}
		c.extraSources = nil
	}
	cp := make([]Source, len(c.sources))
	copy(cp, c.sources)
	return cp
}

// AddSource adds an additional source discovered mid-request (e.g., after JSON/form body parsing).
func (c *RequestContext) AddSource(origin, name, value string) {
	if c == nil || value == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s := Source{Origin: origin, Name: name, Value: value}
	if c.sources != nil {
		c.pushUniqueLocked(s)
	} else {
		c.extraSources = append(c.extraSources, s)
	}
}

// AddSources appends multiple sources safely.
func (c *RequestContext) AddSources(list []Source) {
	if c == nil || len(list) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range list {
		if s.Value == "" {
			continue
		}
		if c.sources != nil {
			c.pushUniqueLocked(s)
		} else {
			c.extraSources = append(c.extraSources, s)
		}
	}
}

func (c *RequestContext) pushUniqueLocked(s Source) {
	if s.Value == "" {
		return
	}
	key := s.Origin + "\x00" + s.Name + "\x00" + s.Value
	if _, exists := c.seenSources[key]; !exists {
		c.seenSources[key] = struct{}{}
		c.sources = append(c.sources, s)
	}
}

// SetNote stores a key/value note for the duration of the request.
func (c *RequestContext) SetNote(key string, val any) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.notes[key] = val
	c.mu.Unlock()
}

// Note retrieves a request note.
func (c *RequestContext) Note(key string) (any, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.RLock()
	v, ok := c.notes[key]
	c.mu.RUnlock()
	return v, ok
}

// IsBlocked reports whether RASP blocked a sink or response during this request.
func (c *RequestContext) IsBlocked() bool {
	if c == nil {
		return false
	}
	_, ok := c.Note("blocked")
	return ok
}

type ctxKeyType struct{}

var reqCtxKey = ctxKeyType{}

// WithRequestContext attaches a RequestContext to a Go context.Context.
func WithRequestContext(parent context.Context, rc *RequestContext) context.Context {
	if parent == nil {
		parent = context.Background()
	}
	return context.WithValue(parent, reqCtxKey, rc)
}

// FromContext retrieves the active RequestContext from ctx, falling back to the current goroutine's
// bound RequestContext when ctx is nil or does not carry one.
func FromContext(ctx context.Context) *RequestContext {
	if ctx != nil {
		if rc, ok := ctx.Value(reqCtxKey).(*RequestContext); ok && rc != nil {
			return rc
		}
	}
	return Current()
}

// Goroutine-local fallback registry (zero unsafe, Go-version independent).
// Fast-path atomic counters make Current() and Busy() O(1) (~1ns) when idle.
var (
	activeRequests atomic.Int64
	activeGuards   atomic.Int64
	gidContexts    sync.Map // map[uint64]*RequestContext
	gidGuards      sync.Map // map[uint64]int

	endMu        sync.RWMutex
	endListeners []func(*RequestContext)
)

// OnRequestEnd registers a callback invoked once when an outermost request context completes.
func OnRequestEnd(fn func(*RequestContext)) {
	if fn == nil {
		return
	}
	endMu.Lock()
	endListeners = append(endListeners, fn)
	endMu.Unlock()
}

func clearEndListenersForTests() {
	endMu.Lock()
	endListeners = nil
	endMu.Unlock()
}

func notifyRequestEnd(rc *RequestContext) {
	if rc == nil || !rc.ended.CompareAndSwap(false, true) {
		return
	}
	endMu.RLock()
	listeners := make([]func(*RequestContext), len(endListeners))
	copy(listeners, endListeners)
	endMu.RUnlock()
	for _, fn := range listeners {
		func() {
			defer func() { _ = recover() }()
			fn(rc)
		}()
	}
}

// Current returns the RequestContext bound to the current goroutine, or nil.
func Current() *RequestContext {
	if activeRequests.Load() <= 0 {
		return nil
	}
	gid := currentGoroutineID()
	if gid == 0 {
		return nil
	}
	if v, ok := gidContexts.Load(gid); ok {
		if rc, ok := v.(*RequestContext); ok {
			return rc
		}
	}
	return nil
}

// Busy returns true while the agent itself is executing internal I/O on this goroutine.
func Busy() bool {
	if activeGuards.Load() <= 0 {
		return false
	}
	gid := currentGoroutineID()
	if gid == 0 {
		return false
	}
	if v, ok := gidGuards.Load(gid); ok {
		if depth, ok := v.(int); ok && depth > 0 {
			return true
		}
	}
	return false
}

// Scope represents an active goroutine context binding or re-entrancy guard.
type Scope struct {
	closeFn func()
	closed  atomic.Bool
}

// Close releases the scope (idempotent).
func (s *Scope) Close() {
	if s == nil || !s.closed.CompareAndSwap(false, true) {
		return
	}
	if s.closeFn != nil {
		s.closeFn()
	}
}

// Enter binds rc to the current goroutine. Calling Close() restores any previous context and,
// when notifyOnEnd is true and this was the outermost context, triggers OnRequestEnd listeners.
func Enter(rc *RequestContext, notifyOnEnd bool) *Scope {
	gid := currentGoroutineID()
	var prev *RequestContext
	if v, ok := gidContexts.Load(gid); ok {
		prev, _ = v.(*RequestContext)
	}
	isOuter := prev == nil
	if rc != nil {
		gidContexts.Store(gid, rc)
		activeRequests.Add(1)
	}
	return &Scope{
		closeFn: func() {
			if rc != nil {
				if prev != nil {
					gidContexts.Store(gid, prev)
				} else {
					gidContexts.Delete(gid)
				}
				activeRequests.Add(-1)
			}
			if isOuter && notifyOnEnd && rc != nil {
				notifyRequestEnd(rc)
			}
		},
	}
}

// Guard marks the current goroutine as busy so agent telemetry/file I/O never triggers sink hooks.
func Guard() *Scope {
	gid := currentGoroutineID()
	depth := 0
	if v, ok := gidGuards.Load(gid); ok {
		depth, _ = v.(int)
	}
	gidGuards.Store(gid, depth+1)
	activeGuards.Add(1)
	return &Scope{
		closeFn: func() {
			cur := 0
			if v, ok := gidGuards.Load(gid); ok {
				cur, _ = v.(int)
			}
			if cur <= 1 {
				gidGuards.Delete(gid)
			} else {
				gidGuards.Store(gid, cur-1)
			}
			activeGuards.Add(-1)
		},
	}
}

// RunGuarded executes fn inside a re-entrancy Guard() scope.
func RunGuarded(fn func()) {
	s := Guard()
	defer s.Close()
	fn()
}

var goroutinePrefix = []byte("goroutine ")

// currentGoroutineID parses the current goroutine ID from a stack-allocated 64-byte buffer
// (zero heap allocations, portable across every Go version and architecture).
func currentGoroutineID() uint64 {
	var buf [64]byte
	n := runtime.Stack(buf[:], false)
	line := buf[:n]
	if !bytes.HasPrefix(line, goroutinePrefix) {
		return 0
	}
	rest := line[len(goroutinePrefix):]
	end := bytes.IndexByte(rest, ' ')
	if end <= 0 {
		return 0
	}
	id, err := strconv.ParseUint(string(rest[:end]), 10, 64)
	if err != nil {
		return 0
	}
	return id
}

func safeCallString(fn func() string) (res string) {
	defer func() { _ = recover() }()
	return fn()
}

func safeCallSources(fn func() []Source) (res []Source) {
	defer func() { _ = recover() }()
	return fn()
}
