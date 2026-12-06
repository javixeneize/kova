package kova

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	DefaultFlushTimeoutMS    = 1500
	MinFlushTimeoutMS        = 50
	MaxFlushTimeoutMS        = 10000
	DefaultPolicyPollSeconds = 30
	MaxPolicyPollSeconds     = 3600
)

// Config holds Kova Go agent settings loaded from IAST_* environment variables.
type Config struct {
	Enabled           bool
	Mode              string // "report" or "block"
	Output            string
	Sarif             string
	Service           string
	MinLength         int
	Quiet             bool
	Debug             bool
	Collector         string
	Token             string
	Disabled          map[string]bool
	BlockRules        map[string]bool
	UnblockRules      map[string]bool
	ExcludePaths      []string
	Environment       string
	Release           string
	PolicyPollSeconds int
	AppPackages       []string
	FlushOnRequest    bool
	FlushTimeoutMS    int
	CBOMEnabled       bool
	CBOMOutput        string
}

// ShouldBlock reports whether a finding must be blocked. In block mode, ALL blockable exploit
// rules are blocked by default unless listed in UnblockRules (or narrowed by a non-empty BlockRules).
func (c Config) ShouldBlock(ruleName, kind string, blockable bool) bool {
	if !blockable || kind != "exploit" {
		return false
	}
	if c.Mode != "block" {
		return false
	}
	name := strings.ToLower(strings.TrimSpace(ruleName))
	if name == "" || c.Disabled[name] || c.UnblockRules[name] {
		return false
	}
	if len(c.BlockRules) > 0 {
		return c.BlockRules[name]
	}
	return true
}

// IsPathExcluded reports whether path matches any configured ExcludePaths glob pattern.
func (c Config) IsPathExcluded(reqPath string) bool {
	if len(c.ExcludePaths) == 0 {
		return false
	}
	clean := reqPath
	if idx := strings.IndexByte(clean, '?'); idx >= 0 {
		clean = clean[:idx]
	}
	if clean == "" {
		clean = "/"
	}
	for _, pat := range c.ExcludePaths {
		if GlobMatch(pat, clean) {
			return true
		}
	}
	return false
}

// ShouldInspectPath is the fast gate at request entry: false if disabled or path is excluded.
func (c Config) ShouldInspectPath(reqPath string) bool {
	return c.Enabled && !c.IsPathExcluded(reqPath)
}

// GlobMatch performs a linear-time wildcard ('*') glob match without regex backtracking (ReDoS-safe).
func GlobMatch(pattern, text string) bool {
	p, t := 0, 0
	star, match := -1, 0
	plen, tlen := len(pattern), len(text)
	for t < tlen {
		if p < plen && pattern[p] == text[t] {
			p++
			t++
		} else if p < plen && pattern[p] == '*' {
			star = p
			match = t
			p++
		} else if star != -1 {
			p = star + 1
			match++
			t = match
		} else {
			return false
		}
	}
	for p < plen && pattern[p] == '*' {
		p++
	}
	return p == plen
}

// WithPolicy overlays non-nil fields from a live policy onto this (baseline) Config.
func (c Config) WithPolicy(p *Policy) Config {
	out := c.clone()
	if p == nil {
		return out
	}
	if p.Enabled != nil {
		out.Enabled = *p.Enabled
	}
	if p.Mode != nil {
		m := strings.ToLower(strings.TrimSpace(*p.Mode))
		if m == "block" || m == "report" {
			out.Mode = m
		}
	}
	if p.BlockRules != nil {
		out.BlockRules = sliceToRuleSet(*p.BlockRules)
	}
	if p.UnblockRules != nil {
		out.UnblockRules = sliceToRuleSet(*p.UnblockRules)
	}
	if p.DisabledRules != nil {
		out.Disabled = sliceToRuleSet(*p.DisabledRules)
	}
	if p.ExcludePaths != nil {
		out.ExcludePaths = normalizePathSlice(*p.ExcludePaths)
	}
	return out
}

func (c Config) clone() Config {
	cp := c
	cp.Disabled = cloneBoolMap(c.Disabled)
	cp.BlockRules = cloneBoolMap(c.BlockRules)
	cp.UnblockRules = cloneBoolMap(c.UnblockRules)
	if len(c.ExcludePaths) > 0 {
		cp.ExcludePaths = append([]string(nil), c.ExcludePaths...)
	} else {
		cp.ExcludePaths = nil
	}
	if len(c.AppPackages) > 0 {
		cp.AppPackages = append([]string(nil), c.AppPackages...)
	} else {
		cp.AppPackages = nil
	}
	return cp
}

// DetectServerlessPlatform returns a short platform tag when running inside a FaaS / freeze-on-idle
// runtime (AWS Lambda, Google Cloud Functions, Cloud Run, Azure Functions), or "" otherwise.
func DetectServerlessPlatform(getenv func(string) string) string {
	if getenv == nil {
		getenv = os.Getenv
	}
	if strings.TrimSpace(getenv("AWS_LAMBDA_FUNCTION_NAME")) != "" {
		return "aws-lambda"
	}
	if strings.TrimSpace(getenv("FUNCTION_TARGET")) != "" {
		return "gcp-functions"
	}
	if strings.TrimSpace(getenv("K_SERVICE")) != "" {
		if strings.TrimSpace(getenv("FUNCTION_SIGNATURE_TYPE")) != "" {
			return "gcp-functions"
		}
		return "gcp-cloud-run"
	}
	if strings.TrimSpace(getenv("FUNCTIONS_WORKER_RUNTIME")) != "" {
		return "azure-functions"
	}
	return ""
}

// IsServerless reports whether the current environment is a detected FaaS / serverless runtime.
func IsServerless(getenv func(string) string) bool {
	return DetectServerlessPlatform(getenv) != ""
}

// ServerlessServiceName resolves the default service name from standard FaaS environment variables.
func ServerlessServiceName(getenv func(string) string) string {
	if getenv == nil {
		getenv = os.Getenv
	}
	for _, key := range []string{"AWS_LAMBDA_FUNCTION_NAME", "K_SERVICE", "FUNCTION_TARGET"} {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
	}
	if strings.TrimSpace(getenv("FUNCTIONS_WORKER_RUNTIME")) != "" {
		if site := strings.TrimSpace(getenv("WEBSITE_SITE_NAME")); site != "" {
			return site
		}
	}
	return ""
}

// ConfigFromEnv parses Kova configuration from the given environment lookup function (os.Getenv if nil).
func ConfigFromEnv(getenv func(string) string) Config {
	if getenv == nil {
		getenv = os.Getenv
	}
	serverless := IsServerless(getenv)
	defaultOutput := "iast-findings.jsonl"
	if serverless {
		defaultOutput = filepath.Join(os.TempDir(), "iast-findings.jsonl")
	}

	rawOut := strings.TrimSpace(getenv("IAST_OUTPUT"))
	if rawOut == "" {
		rawOut = defaultOutput
	}
	if rawOut != "/dev/null" {
		if abs, err := filepath.Abs(rawOut); err == nil {
			rawOut = abs
		}
	}

	rawSarif := strings.TrimSpace(getenv("IAST_SARIF"))
	if rawSarif != "" {
		if abs, err := filepath.Abs(rawSarif); err == nil {
			rawSarif = abs
		}
	}

	rawCBOM := strings.TrimSpace(getenv("IAST_CBOM_OUTPUT"))
	if rawCBOM != "" && rawCBOM != "/dev/null" {
		if abs, err := filepath.Abs(rawCBOM); err == nil {
			rawCBOM = abs
		}
	}

	svc := strings.TrimSpace(getenv("IAST_SERVICE"))
	if svc == "" {
		svc = ServerlessServiceName(getenv)
	}

	mode := strings.ToLower(strings.TrimSpace(getenv("IAST_MODE")))
	if mode != "block" && mode != "report" {
		mode = "report"
	}

	minLen := parseIntEnv(getenv("IAST_MIN_LENGTH"), 3)
	if minLen < 1 {
		minLen = 1
	}

	defaultPoll := DefaultPolicyPollSeconds
	if serverless {
		defaultPoll = 0
	}
	pollSecs := clampPollSeconds(parseIntEnv(getenv("IAST_POLICY_POLL_SECONDS"), defaultPoll))
	flushTimeout := clampFlushTimeout(parseIntEnv(getenv("IAST_FLUSH_TIMEOUT_MS"), DefaultFlushTimeoutMS))

	return Config{
		Enabled:           parseFlagEnv(getenv("IAST_ENABLED"), true),
		Mode:              mode,
		Output:            rawOut,
		Sarif:             rawSarif,
		Service:           svc,
		MinLength:         minLen,
		Quiet:             parseFlagEnv(getenv("IAST_QUIET"), false),
		Debug:             parseFlagEnv(getenv("IAST_DEBUG"), false),
		Collector:         strings.TrimSpace(getenv("IAST_COLLECTOR")),
		Token:             strings.TrimSpace(getenv("IAST_TOKEN")),
		Disabled:          parseRuleCSVSet(getenv("IAST_DISABLE")),
		BlockRules:        parseRuleCSVSet(getenv("IAST_BLOCK_RULES")),
		UnblockRules:      parseRuleCSVSet(getenv("IAST_UNBLOCK_RULES")),
		ExcludePaths:      normalizePathSlice(parseCSVList(getenv("IAST_EXCLUDE_PATHS"))),
		Environment:       cleanEnvTag(getenv("IAST_ENV")),
		Release:           cleanReleaseTag(getenv("IAST_RELEASE")),
		PolicyPollSeconds: pollSecs,
		AppPackages:       parseCSVList(getenv("IAST_APP_PACKAGES")),
		FlushOnRequest:    parseFlagEnv(getenv("IAST_FLUSH_ON_REQUEST"), serverless),
		FlushTimeoutMS:    flushTimeout,
		CBOMEnabled:       parseFlagEnv(getenv("IAST_CBOM"), true),
		CBOMOutput:        rawCBOM,
	}
}

// Normalize ensures a programmatically constructed Config has valid defaults and bounds.
func (c Config) Normalize() Config {
	mode := strings.ToLower(strings.TrimSpace(c.Mode))
	if mode != "block" && mode != "report" {
		mode = "report"
	}
	c.Mode = mode
	if c.MinLength < 1 {
		c.MinLength = 3
	}
	c.Collector = strings.TrimSpace(c.Collector)
	c.Token = strings.TrimSpace(c.Token)
	c.Service = strings.TrimSpace(c.Service)
	c.Environment = cleanEnvTag(c.Environment)
	c.Release = cleanReleaseTag(c.Release)
	c.PolicyPollSeconds = clampPollSeconds(c.PolicyPollSeconds)
	c.Output = strings.TrimSpace(c.Output)
	if c.Output == "" {
		c.Output = "iast-findings.jsonl"
	}
	if c.Output != "/dev/null" {
		if abs, err := filepath.Abs(c.Output); err == nil {
			c.Output = abs
		}
	}
	if c.Sarif != "" {
		if abs, err := filepath.Abs(strings.TrimSpace(c.Sarif)); err == nil {
			c.Sarif = abs
		}
	}
	c.CBOMOutput = strings.TrimSpace(c.CBOMOutput)
	if c.CBOMOutput != "" && c.CBOMOutput != "/dev/null" {
		if abs, err := filepath.Abs(c.CBOMOutput); err == nil {
			c.CBOMOutput = abs
		}
	}
	c.Disabled = normalizeRuleMap(c.Disabled)
	c.BlockRules = normalizeRuleMap(c.BlockRules)
	c.UnblockRules = normalizeRuleMap(c.UnblockRules)
	c.ExcludePaths = normalizePathSlice(c.ExcludePaths)
	if len(c.AppPackages) > 0 {
		c.AppPackages = append([]string(nil), c.AppPackages...)
	}
	if c.FlushTimeoutMS <= 0 {
		c.FlushTimeoutMS = DefaultFlushTimeoutMS
	} else {
		c.FlushTimeoutMS = clampFlushTimeout(c.FlushTimeoutMS)
	}
	return c
}

func clampFlushTimeout(ms int) int {
	if ms < MinFlushTimeoutMS {
		return MinFlushTimeoutMS
	}
	if ms > MaxFlushTimeoutMS {
		return MaxFlushTimeoutMS
	}
	return ms
}

func clampPollSeconds(secs int) int {
	if secs <= 0 {
		return 0
	}
	if secs > MaxPolicyPollSeconds {
		return MaxPolicyPollSeconds
	}
	return secs
}

func parseFlagEnv(raw string, def bool) bool {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return def
	}
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

func parseIntEnv(raw string, def int) int {
	v := strings.TrimSpace(raw)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func parseRuleCSVSet(raw string) map[string]bool {
	out := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		if clean := strings.ToLower(strings.TrimSpace(part)); clean != "" {
			out[clean] = true
		}
	}
	return out
}

func normalizeRuleMap(in map[string]bool) map[string]bool {
	out := map[string]bool{}
	for k, v := range in {
		if !v {
			continue
		}
		if clean := strings.ToLower(strings.TrimSpace(k)); clean != "" {
			out[clean] = true
		}
	}
	return out
}

func sliceToRuleSet(items []string) map[string]bool {
	out := map[string]bool{}
	for _, item := range items {
		if clean := strings.ToLower(strings.TrimSpace(item)); clean != "" {
			out[clean] = true
		}
	}
	return out
}

func cloneBoolMap(in map[string]bool) map[string]bool {
	out := make(map[string]bool, len(in))
	for k, v := range in {
		if v {
			out[k] = true
		}
	}
	return out
}

func parseCSVList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if clean := strings.TrimSpace(part); clean != "" {
			out = append(out, clean)
		}
	}
	return out
}

func normalizePathSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		pat := strings.TrimSpace(raw)
		if pat == "" {
			continue
		}
		if !strings.HasPrefix(pat, "/") && !strings.HasPrefix(pat, "*") {
			pat = "/" + pat
		}
		if !seen[pat] {
			seen[pat] = true
			out = append(out, pat)
		}
	}
	return out
}

func cleanEnvTag(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if lower == "" {
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(lower) && b.Len() < 40; i++ {
		c := lower[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func cleanReleaseTag(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(trimmed) && b.Len() < 80; i++ {
		c := trimmed[i]
		if c >= 0x20 && c != 0x7f {
			b.WriteByte(c)
		}
	}
	return b.String()
}
