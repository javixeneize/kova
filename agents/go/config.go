package kova

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	DefaultFlushTimeoutMS = 1500
	MinFlushTimeoutMS     = 50
	MaxFlushTimeoutMS     = 10000
)

// Config holds Kova Go agent settings loaded from IAST_* environment variables.
type Config struct {
	Enabled        bool
	Mode           string // "report" or "block"
	Output         string
	Sarif          string
	Service        string
	MinLength      int
	Quiet          bool
	Debug          bool
	Collector      string
	Token          string
	Disabled       map[string]bool
	AppPackages    []string
	FlushOnRequest bool
	FlushTimeoutMS int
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

	flushTimeout := clampFlushTimeout(parseIntEnv(getenv("IAST_FLUSH_TIMEOUT_MS"), DefaultFlushTimeoutMS))

	return Config{
		Enabled:        parseFlagEnv(getenv("IAST_ENABLED"), true),
		Mode:           mode,
		Output:         rawOut,
		Sarif:          rawSarif,
		Service:        svc,
		MinLength:      minLen,
		Quiet:          parseFlagEnv(getenv("IAST_QUIET"), false),
		Debug:          parseFlagEnv(getenv("IAST_DEBUG"), false),
		Collector:      strings.TrimSpace(getenv("IAST_COLLECTOR")),
		Token:          strings.TrimSpace(getenv("IAST_TOKEN")),
		Disabled:       parseCSVSet(getenv("IAST_DISABLE")),
		AppPackages:    parseCSVList(getenv("IAST_APP_PACKAGES")),
		FlushOnRequest: parseFlagEnv(getenv("IAST_FLUSH_ON_REQUEST"), serverless),
		FlushTimeoutMS: flushTimeout,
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
	if c.Disabled == nil {
		c.Disabled = map[string]bool{}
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

func parseCSVSet(raw string) map[string]bool {
	out := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		if clean := strings.TrimSpace(part); clean != "" {
			out[clean] = true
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
