package kova

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	FrameAgent   = "agent"
	FrameStdlib  = "stdlib"
	FrameLibrary = "library"
	FrameApp     = "app"
)

const agentImportPrefix = "github.com/javixeneize/kova/agents/go"

// Location records where a finding occurred in application code.
type Location struct {
	File     string `json:"file"`
	Relative string `json:"relative"`
	Line     int    `json:"line"`
	Function string `json:"function"`
}

// ClassifyFrame categorizes a Go stack frame by function name and source file path.
func ClassifyFrame(funcName, file string, appPackages []string) string {
	if strings.HasPrefix(funcName, agentImportPrefix) {
		// Allow agent unit tests (*_test.go) to attribute as app frames during testing
		if strings.HasSuffix(file, "_test.go") {
			return FrameApp
		}
		return FrameAgent
	}
	for _, pkg := range appPackages {
		if pkg != "" && strings.HasPrefix(funcName, pkg) {
			return FrameApp
		}
	}
	if file == "" || strings.HasPrefix(file, "<") {
		return FrameStdlib
	}
	normFile := filepath.ToSlash(file)
	if goroot := filepath.ToSlash(runtime.GOROOT()); goroot != "" && strings.HasPrefix(normFile, goroot+"/") {
		return FrameStdlib
	}
	if strings.Contains(normFile, "/pkg/mod/") || strings.Contains(normFile, "/vendor/") {
		return FrameLibrary
	}
	// Stdlib package functions have no dot in their first path segment (except "main.")
	if !strings.HasPrefix(funcName, "main.") {
		firstSlash := strings.IndexByte(funcName, '/')
		prefix := funcName
		if firstSlash > 0 {
			prefix = funcName[:firstSlash]
		}
		if !strings.Contains(prefix, ".") {
			return FrameStdlib
		}
	}
	return FrameApp
}

// DisplayPath returns a clean path relative to cwd when inside cwd, otherwise file unchanged.
func DisplayPath(file string) string {
	if file == "" {
		return "?"
	}
	cwd, err := os.Getwd()
	if err != nil {
		return file
	}
	realCwd, err1 := filepath.EvalSymlinks(cwd)
	realFile, err2 := filepath.EvalSymlinks(file)
	if err1 == nil && err2 == nil {
		if rel, err := filepath.Rel(realCwd, realFile); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return filepath.ToSlash(rel)
		}
	}
	if rel, err := filepath.Rel(cwd, file); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(file)
}

// AppLocation inspects the current call stack via runtime.Callers and returns the first
// application frame along with up to limit stack trace lines.
func AppLocation(appPackages []string, limit int) (Location, []string) {
	if limit <= 0 {
		limit = 10
	}
	pcs := make([]uintptr, 64)
	n := runtime.Callers(2, pcs)
	if n == 0 {
		return Location{File: "?", Relative: "?", Line: 0, Function: "?"}, nil
	}
	frames := runtime.CallersFrames(pcs[:n])

	var appFrames []Location
	var outsideAgent []Location
	for {
		fr, more := frames.Next()
		kind := ClassifyFrame(fr.Function, fr.File, appPackages)
		loc := Location{
			File:     fr.File,
			Relative: DisplayPath(fr.File),
			Line:     fr.Line,
			Function: shortFuncName(fr.Function),
		}
		if kind == FrameApp {
			appFrames = append(appFrames, loc)
		}
		if kind != FrameAgent {
			outsideAgent = append(outsideAgent, loc)
		}
		if !more {
			break
		}
	}

	chosen := appFrames
	if len(chosen) == 0 {
		chosen = outsideAgent
	}
	if len(chosen) == 0 {
		return Location{File: "?", Relative: "?", Line: 0, Function: "?"}, nil
	}
	stack := make([]string, 0, minInt(len(chosen), limit))
	for i := 0; i < len(chosen) && i < limit; i++ {
		f := chosen[i]
		stack = append(stack, fmt.Sprintf("%s:%d in %s", f.Relative, f.Line, f.Function))
	}
	return chosen[0], stack
}

func shortFuncName(full string) string {
	if full == "" {
		return "?"
	}
	if slash := strings.LastIndexByte(full, '/'); slash >= 0 && slash+1 < len(full) {
		return full[slash+1:]
	}
	return full
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
