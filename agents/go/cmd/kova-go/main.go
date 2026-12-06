package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	kova "github.com/javixeneize/kova/agents/go"
	"github.com/javixeneize/kova/agents/go/internal/toolexec"
)

const usageText = `kova-go — Kova IAST + RASP compile-time instrumentation CLI for Go

Usage:
  kova-go build [go build flags & packages]   Build with automatic Kova instrumentation
  kova-go run [go run flags & package]        Build and run with Kova instrumentation
  kova-go test [go test flags & packages]     Run tests with Kova instrumentation
  kova-go sarif <input.jsonl> [-o out.sarif]  Convert Kova JSONL findings to SARIF 2.1.0
  kova-go version                             Print version information

Environment:
  KOVA_GO_AGENT_DIR   Override path to the Kova Go agent source module (auto-detected)
  KOVA_INSTRUMENT_ALL Set to 1 to also instrument non-stdlib third-party packages
  KOVA_TOOLEXEC_DEBUG Set to 1 for verbose compile-time rewrite diagnostics
  IAST_CBOM           Enable/disable Runtime CBOM discovery (default: 1)
  IAST_CBOM_OUTPUT    Path to write a CycloneDX 1.6 CBOM JSON file on Shutdown()
`

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usageText)
		return 2
	}

	switch args[0] {
	case "-toolexec":
		return toolexec.Run(args[1:])
	case "build", "run", "test":
		return runGoSubcommand(args[0], args[1:])
	case "sarif":
		return runSarif(args[1:])
	case "version", "-v", "--version":
		fmt.Printf("kova-go %s (%s)\n", kova.AgentVersion, runtime.Version())
		return 0
	case "-h", "--help", "help":
		fmt.Print(usageText)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "kova-go: unknown command %q\n\n%s", args[0], usageText)
		return 2
	}
}

func runGoSubcommand(subcmd string, userArgs []string) int {
	selfBin, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[kova-go] cannot resolve own executable path: %v\n", err)
		return 1
	}
	if resolved, err := filepath.EvalSymlinks(selfBin); err == nil {
		selfBin = resolved
	}

	agentDir, err := locateAgentDir(selfBin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[kova-go] %v\n", err)
		return 1
	}

	// Prepare compiled export map for Kova and its transitive stdlib deps matching target flags/env.
	exportsFile, cleanup, err := prepareKovaExports(agentDir, userArgs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[kova-go] failed to prepare Kova runtime archives: %v\n", err)
		return 1
	}
	defer cleanup()

	targetMod := detectTargetModule()

	// Forward `-toolexec=<self> -toolexec` right after the subcommand.
	toolexecArg := fmt.Sprintf("-toolexec=%s -toolexec", quoteToolexecPath(selfBin))
	goArgs := make([]string, 0, len(userArgs)+2)
	goArgs = append(goArgs, subcmd, toolexecArg)
	goArgs = append(goArgs, userArgs...)

	cmd := exec.Command("go", goArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	env := append(os.Environ(),
		toolexec.EnvExportsFile+"="+exportsFile,
	)
	if targetMod != "" {
		env = append(env, toolexec.EnvTargetModule+"="+targetMod)
	}
	cmd.Env = env

	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "[kova-go] go %s failed: %v\n", subcmd, err)
		return 1
	}
	return 0
}

// prepareKovaExports compiles github.com/javixeneize/kova/agents/go (and its transitive stdlib
// dependencies) under the current GOOS/GOARCH/CGO_ENABLED and compatible build flags (such as
// -race, -tags, -trimpath) and writes `<importPath>=<exportPath>` lines to a temporary file.
func prepareKovaExports(agentDir string, userArgs []string) (string, func(), error) {
	listArgs := []string{"list", "-export", "-deps"}
	listArgs = append(listArgs, extractCompatibleBuildFlags(userArgs)...)
	listArgs = append(listArgs, "-f", "{{.ImportPath}}={{.Export}}", toolexec.KovaImportPath)

	cmd := exec.Command("go", listArgs...)
	cmd.Dir = agentDir
	cmd.Env = os.Environ()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", func() {}, fmt.Errorf("go list -export in %s: %w\n%s", agentDir, err, strings.TrimSpace(stderr.String()))
	}

	tmpFile, err := os.CreateTemp("", "kova-exports-*.txt")
	if err != nil {
		return "", func() {}, err
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.Write(stdout.Bytes()); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return "", func() {}, err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", func() {}, err
	}
	return tmpPath, func() { _ = os.Remove(tmpPath) }, nil
}

// extractCompatibleBuildFlags forwards Go build flags that affect compiled archive compatibility
// (such as -race, -msan, -asan, -tags, -trimpath, -buildmode, -compiler) to the Kova pre-build step.
func extractCompatibleBuildFlags(args []string) []string {
	boolFlags := map[string]bool{
		"-race": true, "-msan": true, "-asan": true, "-trimpath": true, "-a": true,
	}
	valFlags := map[string]bool{
		"-tags": true, "-buildmode": true, "-compiler": true, "-gcflags": true,
	}
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "-") {
			continue
		}
		if boolFlags[a] {
			out = append(out, a)
			continue
		}
		if name, val, hasEq := strings.Cut(a, "="); hasEq {
			if boolFlags[name] || valFlags[name] {
				out = append(out, name+"="+val)
			}
			continue
		}
		if valFlags[a] && i+1 < len(args) {
			out = append(out, a, args[i+1])
			i++
		}
	}
	return out
}

func locateAgentDir(selfBin string) (string, error) {
	if envDir := strings.TrimSpace(os.Getenv("KOVA_GO_AGENT_DIR")); envDir != "" {
		if isKovaAgentModuleDir(envDir) {
			return envDir, nil
		}
		return "", fmt.Errorf("KOVA_GO_AGENT_DIR=%q does not contain module %s", envDir, toolexec.KovaImportPath)
	}

	candidates := []string{}
	// 1. Source tree where kova-go was compiled from (runtime.Caller).
	if _, file, _, ok := runtime.Caller(0); ok {
		// file is .../agents/go/cmd/kova-go/main.go -> go up 2 dirs
		candidates = append(candidates, filepath.Dir(filepath.Dir(filepath.Dir(file))))
	}
	// 2. Relative to the kova-go binary itself (e.g. bin/kova-go inside agents/go or repo root).
	binDir := filepath.Dir(selfBin)
	candidates = append(candidates,
		binDir,
		filepath.Dir(binDir),
		filepath.Join(binDir, "agents", "go"),
		filepath.Join(filepath.Dir(binDir), "agents", "go"),
	)
	// 3. Relative to current working directory.
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates,
			cwd,
			filepath.Join(cwd, "agents", "go"),
		)
	}

	for _, dir := range candidates {
		if isKovaAgentModuleDir(dir) {
			return dir, nil
		}
	}
	return "", fmt.Errorf("could not locate Kova Go agent module (%s); set KOVA_GO_AGENT_DIR", toolexec.KovaImportPath)
}

func isKovaAgentModuleDir(dir string) bool {
	raw, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "module "+toolexec.KovaImportPath {
			return true
		}
	}
	return false
}

func detectTargetModule() string {
	cmd := exec.Command("go", "list", "-m", "-f", "{{.Path}}")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return ""
	}
	mod := strings.TrimSpace(stdout.String())
	if mod == "" || mod == "command-line-arguments" {
		return ""
	}
	return mod
}

func quoteToolexecPath(p string) string {
	if strings.ContainsAny(p, " \t") {
		return `"` + strings.ReplaceAll(p, `"`, `\"`) + `"`
	}
	return p
}

func runSarif(args []string) int {
	var inputPath, outputPath string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-o", "--output":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "kova-go sarif: -o requires a path")
				return 2
			}
			outputPath = args[i+1]
			i++
		default:
			if strings.HasPrefix(args[i], "-o=") {
				outputPath = strings.TrimPrefix(args[i], "-o=")
			} else if strings.HasPrefix(args[i], "--output=") {
				outputPath = strings.TrimPrefix(args[i], "--output=")
			} else if inputPath == "" {
				inputPath = args[i]
			}
		}
	}
	if inputPath == "" {
		fmt.Fprintln(os.Stderr, "Usage: kova-go sarif <input.jsonl> [-o output.sarif]")
		return 2
	}
	findings, err := kova.LoadFindings(inputPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kova-go sarif: read %s: %v\n", inputPath, err)
		return 1
	}
	if outputPath == "" {
		raw, err := kova.MarshalSARIF(findings)
		if err != nil {
			fmt.Fprintf(os.Stderr, "kova-go sarif: marshal: %v\n", err)
			return 1
		}
		_, _ = os.Stdout.Write(raw)
		_, _ = os.Stdout.Write([]byte("\n"))
		return 0
	}
	if err := kova.WriteSARIF(findings, outputPath); err != nil {
		fmt.Fprintf(os.Stderr, "kova-go sarif: write %s: %v\n", outputPath, err)
		return 1
	}
	return 0
}
