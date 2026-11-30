package kova

import (
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/javixeneize/kova/agents/go/detection"
)

var subshellNames = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "ash": true, "ksh": true,
	"csh": true, "tcsh": true, "fish": true,
	"cmd": true, "cmd.exe": true, "powershell": true, "powershell.exe": true, "pwsh": true,
}

func init() {
	RegisterFileSinkHook(CheckFilePath)
	RegisterExecSinkHook(CheckExecCommand)
}

// --- File path traversal sinks ---

// AnalyzePath inspects a filesystem path against untrusted request sources (path-traversal, CWE-22).
func AnalyzePath(rc *RequestContext, path, sink string) *Finding {
	if rc == nil || path == "" {
		return nil
	}
	if sink == "" {
		sink = "os.Open"
	}
	minLen := ActiveConfig().MinLength

	var bestVerdict string
	var bestSrc Source
	for _, src := range rc.Sources() {
		v := src.Value
		if len(v) < minLen && !detection.PathHasMeta(v) {
			continue
		}
		verdict := detection.ClassifyPath(path, v)
		if verdict != "" && detection.PathRank(verdict) > detection.PathRank(bestVerdict) {
			bestVerdict = verdict
			bestSrc = src
			if bestVerdict == detection.PathTraversal {
				break
			}
		}
	}
	if bestVerdict == "" {
		return nil
	}

	kind := "vulnerable"
	conf := "medium"
	msg := "Request input chose part of a file path"
	switch bestVerdict {
	case detection.PathTraversal:
		kind = "exploit"
		conf = "high"
		msg = "Request input escaped its directory or targeted a sensitive path"
	case detection.PathAbsolute:
		kind = "vulnerable"
		conf = "high"
		msg = "Request input chose an entire file path"
	}

	return Emit(rc, "path-traversal", 22, kind, conf, msg, sink, path, bestSrc, DefaultEmitOptions())
}

// CheckFilePath is the default file sink hook invoked by instrumented os.* and http.ServeFile calls.
func CheckFilePath(sink, path string) error {
	_, err := Guarded(func(rc *RequestContext) *Finding {
		return AnalyzePath(rc, path, sink)
	})
	return err
}

// HookRemoveAll replaces os.RemoveAll in -toolexec instrumented packages.
func HookRemoveAll(path string) error {
	hookMu.RLock()
	fn := fileSinkHook
	hookMu.RUnlock()
	if fn != nil {
		if err := fn("os.RemoveAll", path); err != nil {
			return err
		}
	}
	return os.RemoveAll(path)
}

// HookDirFS replaces os.DirFS in -toolexec instrumented packages.
func HookDirFS(dir string) fs.FS {
	hookMu.RLock()
	fn := fileSinkHook
	hookMu.RUnlock()
	if fn != nil {
		if err := fn("os.DirFS", dir); err != nil {
			panic(err)
		}
	}
	return os.DirFS(dir)
}

// HookHTTPServeFile replaces http.ServeFile in -toolexec instrumented packages.
func HookHTTPServeFile(w http.ResponseWriter, r *http.Request, name string) {
	hookMu.RLock()
	fn := fileSinkHook
	hookMu.RUnlock()
	if fn != nil {
		if err := fn("net/http.ServeFile", name); err != nil {
			if _, blocked := IsBlocked(err); blocked {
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
	http.ServeFile(w, r, name)
}

// --- Command & argument injection sinks ---

// AnalyzeShellCommand inspects a shell command string for command-injection (CWE-78) and
// argument-injection (CWE-88).
func AnalyzeShellCommand(rc *RequestContext, command, sink string) *Finding {
	if rc == nil || command == "" {
		return nil
	}
	if sink == "" {
		sink = "os/exec.Command"
	}
	broken := detection.ShellIsBroken(command)
	minLen := ActiveConfig().MinLength

	var bestVerdict string
	var bestSrc Source
	for _, src := range rc.Sources() {
		v := src.Value
		if len(v) < minLen && !(detection.ShellHasMeta(v) && (broken || len(v) >= 2)) && !strings.HasPrefix(v, "-") {
			if !(broken && detection.ShellHasMeta(v)) {
				continue
			}
		}
		verdict := detection.ClassifyShell(command, v)
		if verdict != "" && detection.ShellRank(verdict) > detection.ShellRank(bestVerdict) {
			bestVerdict = verdict
			bestSrc = src
			if bestVerdict == detection.ShellStructure {
				break
			}
		}
	}
	if bestVerdict == "" {
		return nil
	}

	switch bestVerdict {
	case detection.ShellStructure:
		return Emit(rc, "command-injection", 78, "exploit", "high",
			"Request input injected shell syntax into a command",
			sink, command, bestSrc, DefaultEmitOptions())
	case detection.ShellOption:
		return Emit(rc, "argument-injection", 88, "exploit", "high",
			"Request input injected a command-line option flag",
			sink, command, bestSrc, DefaultEmitOptions())
	case detection.ShellArgument:
		return Emit(rc, "argument-injection", 88, "vulnerable", "medium",
			"Request input split into multiple shell arguments",
			sink, command, bestSrc, DefaultEmitOptions())
	case detection.ShellWord:
		return Emit(rc, "command-injection", 78, "vulnerable", "high",
			"Request input was concatenated into a shell command",
			sink, command, bestSrc, DefaultEmitOptions())
	default:
		return nil
	}
}

// AnalyzeCommand inspects an exec.Command argv invocation (`name`, `args`).
// Detects `sh -c <cmd>` subshells via shell analysis, `argv[0]` executable control, and `-` option
// injection before `--`.
func AnalyzeCommand(rc *RequestContext, name string, args []string, sink string) *Finding {
	if rc == nil || name == "" {
		return nil
	}
	if sink == "" {
		sink = "os/exec.Command"
	}
	argv := make([]string, 0, len(args)+1)
	argv = append(argv, name)
	argv = append(argv, args...)

	// Subshell invocation: e.g. `sh -c "..."`, `bash -lc "..."`, `cmd /c ...`, `powershell -Command ...`
	if subCmd, ok := extractSubshellCommand(name, args); ok {
		if f := AnalyzeShellCommand(rc, subCmd, sink); f != nil {
			return f
		}
	}

	minLen := ActiveConfig().MinLength
	var bestVerdict string
	var bestSrc Source
	for _, src := range rc.Sources() {
		v := src.Value
		if len(v) < minLen && !strings.HasPrefix(v, "-") {
			continue
		}
		verdict := detection.ClassifyArgv(argv, v)
		if verdict != "" && detection.ShellRank(verdict) > detection.ShellRank(bestVerdict) {
			bestVerdict = verdict
			bestSrc = src
		}
	}
	if bestVerdict == "" {
		return nil
	}

	rendered := strings.Join(argv, " ")
	switch bestVerdict {
	case detection.ShellExecutable:
		return Emit(rc, "command-injection", 78, "vulnerable", "high",
			"Request input chose the executable to run",
			sink, rendered, bestSrc, DefaultEmitOptions())
	case detection.ShellOption:
		return Emit(rc, "argument-injection", 88, "exploit", "high",
			"Request input injected a command-line option flag",
			sink, rendered, bestSrc, DefaultEmitOptions())
	default:
		return nil
	}
}

func extractSubshellCommand(name string, args []string) (string, bool) {
	base := strings.ToLower(filepath.Base(name))
	if !subshellNames[base] || len(args) < 2 {
		return "", false
	}
	for i := 0; i < len(args)-1; i++ {
		flag := strings.ToLower(strings.TrimSpace(args[i]))
		switch base {
		case "cmd", "cmd.exe":
			if flag == "/c" || flag == "/k" {
				return strings.Join(args[i+1:], " "), true
			}
		case "powershell", "powershell.exe", "pwsh":
			if flag == "-c" || flag == "-command" {
				return strings.Join(args[i+1:], " "), true
			}
		default:
			if flag == "-c" || (strings.HasPrefix(flag, "-") && !strings.HasPrefix(flag, "--") && strings.ContainsRune(flag, 'c')) {
				return args[i+1], true
			}
		}
	}
	return "", false
}

// CheckExecCommand is the default exec sink hook invoked by instrumented os/exec.Command* calls.
func CheckExecCommand(sink, name string, args []string) error {
	_, err := Guarded(func(rc *RequestContext) *Finding {
		return AnalyzeCommand(rc, name, args, sink)
	})
	return err
}
