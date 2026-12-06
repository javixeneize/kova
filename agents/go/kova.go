package kova

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	cfgMu     sync.RWMutex
	baseCfg   = ConfigFromEnv(nil)
	activeCfg = baseCfg.clone()
	started   atomic.Bool
)

// ActiveConfig returns a snapshot of the active Kova configuration.
func ActiveConfig() Config {
	cfgMu.RLock()
	c := activeCfg
	cfgMu.RUnlock()
	return c
}

// SetConfig replaces the baseline & active configuration and reconfigures telemetry senders and policy polling.
func SetConfig(cfg Config) Config {
	norm := cfg.Normalize()
	cfgMu.Lock()
	baseCfg = norm
	activeCfg = norm.clone()
	cfgMu.Unlock()

	reqTimeout := defaultTimeout
	if norm.FlushOnRequest {
		t := time.Duration(norm.FlushTimeoutMS) * time.Millisecond
		if t < reqTimeout {
			reqTimeout = t
		}
	}
	defaultSender.ConfigureWithMetadata(norm.Collector, norm.Token, reqTimeout, norm.Environment, norm.Release)
	defaultPolicyPoller.Configure(norm.Collector, norm.Token, ServiceName(), norm.PolicyPollSeconds, func(p *Policy) {
		ApplyPolicy(p)
	})
	return norm
}

// ApplyPolicy overlays a live policy onto the baseline startup configuration atomically.
func ApplyPolicy(p *Policy) Config {
	cfgMu.Lock()
	next := baseCfg.WithPolicy(p)
	activeCfg = next
	cfgMu.Unlock()
	return next
}

// SyncPolicy synchronously polls the collector's live policy endpoint once.
func SyncPolicy(timeout time.Duration) bool {
	return defaultPolicyPoller.SyncOnce(timeout)
}

// Start initializes Kova from IAST_* environment variables (idempotent).
func Start() Config {
	return StartWithConfig(ConfigFromEnv(nil))
}

// StartWithConfig initializes Kova with an explicit Config (idempotent listener registration).
func StartWithConfig(cfg Config) Config {
	norm := SetConfig(cfg)
	if !norm.Enabled {
		return norm
	}
	if started.CompareAndSwap(false, true) {
		OnRequestEnd(onRequestEnded)
		installDefaultSSRFTransport()
	}
	return norm
}

func onRequestEnded(rc *RequestContext) {
	RecordRouteHit(rc)
	cfg := ActiveConfig()
	if cfg.Collector != "" && cfg.FlushOnRequest {
		Flush(time.Duration(cfg.FlushTimeoutMS) * time.Millisecond)
	}
}

// ServiceName returns the configured service name, falling back to the executable basename.
func ServiceName() string {
	cfg := ActiveConfig()
	if cfg.Service != "" {
		return cfg.Service
	}
	if len(os.Args) > 0 && os.Args[0] != "" {
		if base := filepath.Base(os.Args[0]); base != "" && base != "." && base != "/" {
			return base
		}
	}
	return "go-app"
}

// Flush deterministically drains pending routes, findings, and route hits within a strict
// fail-open timeout (defaults to ActiveConfig().FlushTimeoutMS when timeout <= 0).
func Flush(timeout time.Duration) {
	cfg := ActiveConfig()
	if cfg.Collector == "" {
		return
	}
	if timeout <= 0 {
		timeout = time.Duration(cfg.FlushTimeoutMS) * time.Millisecond
	}
	if timeout < 50*time.Millisecond {
		timeout = 50 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)

	defer func() {
		if r := recover(); r != nil {
			logDebug("flush recovered from panic: %v", r)
		}
	}()

	if rem := time.Until(deadline); rem > 0 {
		defaultSender.WaitForRoutes(rem)
	}
	if rem := time.Until(deadline); rem > 0 {
		defaultSender.Flush(rem)
	}
	if rem := time.Until(deadline); rem > 0 {
		ReportCoverage(rem)
	}
	if rem := time.Until(deadline); rem > 0 && cfg.CBOMEnabled {
		ReportCBOM(rem)
	}
}

// Shutdown flushes telemetry and writes SARIF / CycloneDX 1.6 CBOM outputs if configured.
func Shutdown() {
	Flush(3 * time.Second)
	cfg := ActiveConfig()
	if cfg.Sarif != "" && cfg.Output != "" && cfg.Output != "/dev/null" {
		if loaded, err := LoadFindings(cfg.Output); err == nil {
			if err := WriteSARIF(loaded, cfg.Sarif); err != nil {
				logDebug("failed to write SARIF %s: %v", cfg.Sarif, err)
			}
		}
	}
	if cfg.CBOMEnabled && cfg.CBOMOutput != "" && cfg.CBOMOutput != "/dev/null" {
		if err := WriteCBOM(cfg.CBOMOutput); err != nil {
			logDebug("failed to write CBOM %s: %v", cfg.CBOMOutput, err)
		}
	}
}

// SendRoutes reports discovered endpoints to the configured collector.
func SendRoutes(framework string, routes []RouteEntry) {
	defaultSender.SendRoutes(ServiceName(), framework, routes)
}

// EmitOptions customizes finding emission behavior.
type EmitOptions struct {
	Location  *Location
	Blockable bool
	Redact    bool
	Repeat    bool
}

// DefaultEmitOptions returns standard emit options (blockable, repeat enabled).
func DefaultEmitOptions() EmitOptions {
	return EmitOptions{Blockable: true, Repeat: true}
}

// Emit records a finding, scrubs secrets, sends it to the collector, and marks Blocked when
// mode == "block" and kind == "exploit".
func Emit(rc *RequestContext, ruleName string, cwe int, kind, confidence, message, sink, sinkValue string,
	source Source, opts EmitOptions) *Finding {
	cfg := ActiveConfig()
	if !cfg.Enabled || cfg.Disabled[ruleName] {
		return nil
	}
	known, ok := Rules[ruleName]
	severity := "medium"
	resolvedCWE := cwe
	if ok {
		severity = known.Severity
		if resolvedCWE <= 0 {
			resolvedCWE = known.CWE
		}
	}

	safeSinkVal := sinkValue
	safeSrcVal := source.Value
	if safeSrcVal != "" && (opts.Redact || IsSensitiveSource(source)) {
		safeSinkVal = strings.ReplaceAll(safeSinkVal, safeSrcVal, "<redacted>")
		safeSrcVal = "<redacted>"
	}
	safeSinkVal = ScrubSecrets(rc, safeSinkVal)

	cweStr := ""
	if resolvedCWE > 0 {
		cweStr = fmt.Sprintf("CWE-%d", resolvedCWE)
	}
	if confidence == "" {
		confidence = "high"
	}
	if message == "" {
		message = ruleName
	}

	method := "GET"
	path := "/"
	framework := "net/http"
	if rc != nil {
		if rc.Method != "" {
			method = rc.Method
		}
		path = rc.Path()
		framework = rc.GetFramework()
	}

	blocked := cfg.ShouldBlock(ruleName, kind, opts.Blockable)
	f := &Finding{
		Rule:       ruleName,
		CWE:        cweStr,
		Kind:       kind,
		Severity:   severity,
		Confidence: confidence,
		Message:    message,
		Sink:       sink,
		SinkValue:  clipText(safeSinkVal, 500),
		Source: Source{
			Origin: source.Origin,
			Name:   source.Name,
			Value:  clipText(safeSrcVal, 200),
		},
		Request: RequestInfo{
			Method:    method,
			Path:      path,
			Framework: framework,
		},
		Service:      ServiceName(),
		Mode:         cfg.Mode,
		Blocked:      blocked,
		Language:     Language,
		AgentVersion: AgentVersion,
		Runtime:      RuntimeVersion(nil),
		Environment:  cfg.Environment,
		Release:      cfg.Release,
	}
	if blocked && rc != nil {
		rc.SetNote("blocked", f)
	}
	recordFinding(f, cfg.Output, cfg.Quiet, cfg.AppPackages, opts.Location, opts.Repeat)
	return f
}

// Guarded executes analyze fail-open under a re-entrancy Guard() for the active RequestContext.
// Recovers from any internal panic so agent bugs never crash application handlers.
// Returns a *BlockedError if RASP mode blocked an exploit.
func Guarded(analyze func(rc *RequestContext) *Finding) (*Finding, error) {
	cfg := ActiveConfig()
	if !cfg.Enabled || Busy() {
		return nil, nil
	}
	rc := Current()
	if rc == nil {
		return nil, nil
	}
	var finding *Finding
	func() {
		s := Guard()
		defer s.Close()
		defer func() {
			if r := recover(); r != nil {
				logDebug("sink analysis panicked (failing open): %v", r)
				finding = nil
			}
		}()
		finding = analyze(rc)
	}()
	if finding != nil && finding.Blocked {
		return finding, NewBlockedError(finding)
	}
	return finding, nil
}

// Reset clears runtime state (reporter, coverage, sender, policy poller, routes, config) for unit tests.
func Reset() {
	defaultPolicyPoller.Reset()
	resetReporter()
	resetCoverage()
	resetCBOM()
	resetDefaultMuxRoutes()
	defaultSender.Reset()
	clearEndListenersForTests()
	started.Store(false)
	SetConfig(Config{Enabled: true, CBOMEnabled: true, Mode: "report", Output: "/dev/null", Quiet: true})
}

func clipText(s string, limit int) string {
	if len(s) <= limit || limit <= 3 {
		return s
	}
	return s[:limit-3] + "..."
}

func logInfo(msg string) {
	_, _ = fmt.Fprintf(os.Stderr, "[kova] %s\n", msg)
}

func logDebug(format string, args ...any) {
	if ActiveConfig().Debug {
		_, _ = fmt.Fprintf(os.Stderr, "[kova] "+format+"\n", args...)
	}
}
