package kova

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// RequestInfo captures HTTP request metadata attached to a Finding.
type RequestInfo struct {
	Method    string `json:"method"`
	Path      string `json:"path"`
	Framework string `json:"framework"`
}

// Finding matches spec/protocol/finding.schema.json across all Kova agents.
type Finding struct {
	Rule         string      `json:"rule"`
	CWE          string      `json:"cwe,omitempty"`
	Kind         string      `json:"kind"`
	Severity     string      `json:"severity"`
	Confidence   string      `json:"confidence"`
	Message      string      `json:"message"`
	Sink         string      `json:"sink"`
	SinkValue    string      `json:"sink_value"`
	Source       Source      `json:"source"`
	Request      RequestInfo `json:"request"`
	Location     Location    `json:"location"`
	Stack        []string    `json:"stack"`
	Service      string      `json:"service"`
	Mode         string      `json:"mode"`
	Blocked      bool        `json:"blocked"`
	Language     string      `json:"language"`
	AgentVersion string      `json:"agent_version"`
	Runtime      string      `json:"runtime"`
	Environment  string      `json:"environment,omitempty"`
	Release      string      `json:"release,omitempty"`
	Time         string      `json:"time"`
	PID          int         `json:"pid"`
}

type reporterState struct {
	mu    sync.Mutex
	seen  map[string]struct{}
	total int
}

var defaultReporter = &reporterState{
	seen: make(map[string]struct{}),
}

func findingKey(f *Finding) string {
	return strings.Join([]string{
		f.Rule,
		f.Kind,
		f.Location.File,
		f.Location.Function,
		f.Sink,
		f.Source.Origin,
		f.Source.Name,
	}, "\x00")
}

// Describe formats a single-line human summary of a finding for stderr output.
func Describe(f *Finding) string {
	if f == nil {
		return ""
	}
	kindLabel := f.Kind
	if kindLabel == "exploit" {
		kindLabel = "attack"
	}
	rel := f.Location.Relative
	if rel == "" {
		rel = DisplayPath(f.Location.File)
	}
	text := fmt.Sprintf("%-8s %s (%s) at %s:%d: %s '%s' reached %s",
		strings.ToUpper(f.Severity), f.Rule, kindLabel, rel, f.Location.Line,
		f.Source.Origin, f.Source.Name, f.Sink)
	if f.Blocked {
		text += " [blocked]"
	}
	return text
}

func recordFinding(f *Finding, output string, quiet bool, appPackages []string, explicitLoc *Location, repeat bool) bool {
	if explicitLoc != nil {
		f.Location = *explicitLoc
		if f.Location.Relative == "" {
			f.Location.Relative = DisplayPath(f.Location.File)
		}
		f.Stack = []string{}
	} else {
		loc, stack := AppLocation(appPackages, 10)
		f.Location = loc
		f.Stack = stack
	}
	f.Time = time.Now().Format("2006-01-02T15:04:05-0700")
	f.PID = os.Getpid()

	k := findingKey(f)
	defaultReporter.mu.Lock()
	_, exists := defaultReporter.seen[k]
	isNew := !exists
	if isNew {
		defaultReporter.seen[k] = struct{}{}
		defaultReporter.total++
	}
	defaultReporter.mu.Unlock()

	if isNew || repeat {
		defaultSender.Send(f)
	}
	if isNew {
		if output != "" && output != "/dev/null" {
			appendJSONL(output, f)
		}
		if !quiet {
			logInfo(Describe(f))
		}
	}
	return isNew
}

func appendJSONL(path string, f *Finding) {
	line, err := json.Marshal(f)
	if err != nil {
		return
	}
	line = append(line, '\n')
	RunGuarded(func() {
		dir := filepath.Dir(path)
		if dir != "" && dir != "." {
			_ = os.MkdirAll(dir, 0o755)
		}
		defaultReporter.mu.Lock()
		defer defaultReporter.mu.Unlock()
		fh, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			logDebug("could not open findings file %s: %v", path, err)
			return
		}
		_, _ = fh.Write(line)
		_ = fh.Close()
	})
}

// FindingCount returns the count of unique findings recorded in this process.
func FindingCount() int {
	defaultReporter.mu.Lock()
	defer defaultReporter.mu.Unlock()
	return defaultReporter.total
}

func resetReporter() {
	defaultReporter.mu.Lock()
	defaultReporter.seen = make(map[string]struct{})
	defaultReporter.total = 0
	defaultReporter.mu.Unlock()
}
