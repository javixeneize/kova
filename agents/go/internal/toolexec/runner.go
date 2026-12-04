package toolexec

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	// EnvExportsFile points to a newline-delimited "<importPath>=<exportArchive>" file produced by `kova-go`.
	EnvExportsFile = "KOVA_TOOLEXEC_EXPORTS"
	// EnvTargetModule is the Go module path of the application being built (e.g. "example.com/app").
	EnvTargetModule = "KOVA_TARGET_MODULE"
	// EnvInstrumentAll instruments non-stdlib third-party dependencies when set to "1"/"true".
	EnvInstrumentAll = "KOVA_INSTRUMENT_ALL"
	// EnvDebug prints verbose toolexec diagnostics to stderr when set to "1"/"true".
	EnvDebug = "KOVA_TOOLEXEC_DEBUG"

	// ToolVersionStamp differentiates instrumented build cache entries from standard `go build`.
	ToolVersionStamp = "kova=0.3.0"
)

// Run executes the `-toolexec` wrapper for an underlying Go toolchain command (`args[0]` is the tool path).
// Returns the child tool's exit code.
func Run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "[kova-go] -toolexec requires a Go tool command")
		return 2
	}
	toolPath := args[0]
	toolArgs := args[1:]
	toolName := strings.TrimSuffix(filepath.Base(toolPath), ".exe")

	// Version probe (`-V=full`): stamp output so Go's build cache isolates instrumented artifacts.
	if hasFlag(toolArgs, "-V=full") {
		return runVersionProbe(toolPath, toolArgs)
	}

	exportsFile := os.Getenv(EnvExportsFile)
	if exportsFile == "" {
		return passthrough(toolPath, toolArgs)
	}

	switch toolName {
	case "compile":
		return runCompile(toolPath, toolArgs, exportsFile)
	case "link":
		return runLink(toolPath, toolArgs, exportsFile)
	default:
		return passthrough(toolPath, toolArgs)
	}
}

func runVersionProbe(toolPath string, toolArgs []string) int {
	cmd := exec.Command(toolPath, toolArgs...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if stderr.Len() > 0 {
		_, _ = os.Stderr.Write(stderr.Bytes())
	}
	if err != nil {
		if stdout.Len() > 0 {
			_, _ = os.Stdout.Write(stdout.Bytes())
		}
		return exitCode(err)
	}
	out := strings.TrimRight(stdout.String(), "\r\n")
	if out != "" {
		// If Go includes a buildID= token, keep format valid while still perturbing the action ID.
		if idx := strings.Index(out, "buildID="); idx >= 0 {
			rest := out[idx:]
			if sp := strings.IndexAny(rest, " \t"); sp >= 0 {
				out = out[:idx+sp] + "+" + ToolVersionStamp + rest[sp:]
			} else {
				out = out + "+" + ToolVersionStamp
			}
		} else {
			out = out + " " + ToolVersionStamp
		}
		_, _ = fmt.Fprintln(os.Stdout, out)
	}
	return 0
}

func runCompile(toolPath string, toolArgs []string, exportsFile string) int {
	if hasFlag(toolArgs, "-std") {
		return passthrough(toolPath, toolArgs)
	}

	pkgPath := flagValue(toolArgs, "-p")
	if !shouldInstrumentPackage(pkgPath) {
		return passthrough(toolPath, toolArgs)
	}

	importCfgPath, importCfgIdx, importCfgEq := findFlag(toolArgs, "-importcfg")
	if importCfgPath == "" {
		return passthrough(toolPath, toolArgs)
	}

	goFileIndices := findGoSourceArgIndices(toolArgs)
	if len(goFileIndices) == 0 {
		return passthrough(toolPath, toolArgs)
	}

	isMain := pkgPath == "main" || pkgPath == "command-line-arguments"
	initInjected := false
	rewrittenFiles := make(map[int][]byte)

	for _, idx := range goFileIndices {
		srcPath := toolArgs[idx]
		if shouldSkipSourceFile(srcPath) {
			continue
		}
		injectInit := isMain && !initInjected && !strings.HasSuffix(srcPath, "_test.go")
		rewritten, changed, err := RewriteFile(srcPath, nil, RewriteOptions{
			InjectInit: injectInit,
		})
		if err != nil {
			debugLog("skipping %s due to rewrite error (failing open): %v", srcPath, err)
			continue
		}
		if changed {
			rewrittenFiles[idx] = rewritten
			if injectInit {
				initInjected = true
			}
		}
	}

	if len(rewrittenFiles) == 0 {
		return passthrough(toolPath, toolArgs)
	}

	exports, err := loadExports(exportsFile)
	if err != nil {
		debugLog("failed to load exports %s (failing open): %v", exportsFile, err)
		return passthrough(toolPath, toolArgs)
	}
	if _, ok := exports[KovaImportPath]; !ok {
		debugLog("exports missing %s (failing open)", KovaImportPath)
		return passthrough(toolPath, toolArgs)
	}

	tmpDir, err := os.MkdirTemp("", "kova-compile-*")
	if err != nil {
		debugLog("mkdtemp failed (failing open): %v", err)
		return passthrough(toolPath, toolArgs)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	patchedArgs := make([]string, len(toolArgs))
	copy(patchedArgs, toolArgs)

	for idx, content := range rewrittenFiles {
		base := filepath.Base(toolArgs[idx])
		outPath := filepath.Join(tmpDir, fmt.Sprintf("%d_%s", idx, base))
		if err := os.WriteFile(outPath, content, 0o600); err != nil {
			debugLog("write rewritten file failed (failing open): %v", err)
			return passthrough(toolPath, toolArgs)
		}
		patchedArgs[idx] = outPath
	}

	patchedCfgPath := filepath.Join(tmpDir, "importcfg")
	if err := patchImportCfg(importCfgPath, patchedCfgPath, exports); err != nil {
		debugLog("patch compile importcfg failed (failing open): %v", err)
		return passthrough(toolPath, toolArgs)
	}
	if importCfgEq {
		patchedArgs[importCfgIdx] = "-importcfg=" + patchedCfgPath
	} else {
		patchedArgs[importCfgIdx+1] = patchedCfgPath
	}

	debugLog("instrumented pkg=%s (%d files)", pkgPath, len(rewrittenFiles))
	return passthrough(toolPath, patchedArgs)
}

func runLink(toolPath string, toolArgs []string, exportsFile string) int {
	importCfgPath, importCfgIdx, importCfgEq := findFlag(toolArgs, "-importcfg")
	if importCfgPath == "" {
		return passthrough(toolPath, toolArgs)
	}
	exports, err := loadExports(exportsFile)
	if err != nil || len(exports) == 0 {
		return passthrough(toolPath, toolArgs)
	}

	tmpDir, err := os.MkdirTemp("", "kova-link-*")
	if err != nil {
		return passthrough(toolPath, toolArgs)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	patchedCfgPath := filepath.Join(tmpDir, "importcfg.link")
	if err := patchImportCfg(importCfgPath, patchedCfgPath, exports); err != nil {
		debugLog("patch link importcfg failed (failing open): %v", err)
		return passthrough(toolPath, toolArgs)
	}

	patchedArgs := make([]string, len(toolArgs))
	copy(patchedArgs, toolArgs)
	if importCfgEq {
		patchedArgs[importCfgIdx] = "-importcfg=" + patchedCfgPath
	} else {
		patchedArgs[importCfgIdx+1] = patchedCfgPath
	}
	return passthrough(toolPath, patchedArgs)
}

func shouldInstrumentPackage(pkgPath string) bool {
	if pkgPath == "" {
		return false
	}
	if pkgPath == KovaImportPath || strings.HasPrefix(pkgPath, KovaImportPath+"/") {
		return false
	}
	if pkgPath == "runtime" || strings.HasPrefix(pkgPath, "runtime/") ||
		strings.HasPrefix(pkgPath, "internal/") || strings.HasPrefix(pkgPath, "vendor/") {
		return false
	}
	if pkgPath == "main" || pkgPath == "command-line-arguments" {
		return true
	}
	// Go test binaries compile synthetic test packages with `.test` suffix (skip _testmain package itself;
	// user `_test.go` files inside the target module are handled by target module prefix check).
	if strings.HasSuffix(pkgPath, ".test") {
		return false
	}
	if targetMod := strings.TrimSpace(os.Getenv(EnvTargetModule)); targetMod != "" {
		if pkgPath == targetMod || strings.HasPrefix(pkgPath, targetMod+"/") {
			return true
		}
		if pkgPath == targetMod+"_test" || strings.HasPrefix(pkgPath, targetMod+"/") {
			return true
		}
	}
	all := strings.ToLower(strings.TrimSpace(os.Getenv(EnvInstrumentAll)))
	return all == "1" || all == "true" || all == "yes"
}

func shouldSkipSourceFile(p string) bool {
	base := filepath.Base(p)
	if base == "_testmain.go" || strings.HasPrefix(base, "_cgo") {
		return true
	}
	clean := filepath.ToSlash(p)
	if strings.Contains(clean, "/go-build") && strings.Contains(clean, "/b") {
		return true
	}
	return false
}

// patchImportCfg copies srcCfg to dstCfg and appends missing `packagefile <pkg>=<export>` lines.
func patchImportCfg(srcCfg, dstCfg string, exports map[string]string) error {
	raw, err := os.ReadFile(srcCfg)
	if err != nil {
		return err
	}
	existing := make(map[string]bool)
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "packagefile ") {
			spec := strings.TrimSpace(strings.TrimPrefix(line, "packagefile "))
			if pkg, _, ok := strings.Cut(spec, "="); ok {
				existing[pkg] = true
			}
		}
	}

	var out bytes.Buffer
	out.Write(raw)
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		out.WriteByte('\n')
	}
	for pkg, archive := range exports {
		if pkg == "" || archive == "" || existing[pkg] {
			continue
		}
		_, _ = fmt.Fprintf(&out, "packagefile %s=%s\n", pkg, archive)
	}
	return os.WriteFile(dstCfg, out.Bytes(), 0o600)
}

func loadExports(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	exports := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		pkg, archive, ok := strings.Cut(line, "=")
		if !ok || pkg == "" || archive == "" {
			continue
		}
		exports[pkg] = archive
	}
	return exports, scanner.Err()
}

func hasFlag(args []string, flag string) bool {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == flag {
			return true
		}
	}
	return false
}

func flagValue(args []string, flag string) string {
	val, _, _ := findFlag(args, flag)
	return val
}

func findFlag(args []string, flag string) (value string, idx int, eqForm bool) {
	prefix := flag + "="
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if a == flag && i+1 < len(args) {
			return args[i+1], i, false
		}
		if strings.HasPrefix(a, prefix) {
			return a[len(prefix):], i, true
		}
	}
	return "", -1, false
}

func findGoSourceArgIndices(args []string) []int {
	var indices []int
	// Known compile flags that take a following separate argument value.
	takesVal := map[string]bool{
		"-o": true, "-p": true, "-D": true, "-I": true, "-importcfg": true,
		"-embedcfg": true, "-buildid": true, "-trimpath": true, "-goversion": true,
		"-lang": true, "-linkobj": true, "-symabis": true, "-asmhdr": true,
		"-c": true, "-d": true, "-gcflags": true, "-memprofile": true,
		"-cpuprofile": true, "-traceprofile": true, "-blockprofile": true,
		"-mutexprofile": true, "-pgoprofile": true, "-spectre": true,
	}
	afterDash := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !afterDash {
			if a == "--" {
				afterDash = true
				continue
			}
			if strings.HasPrefix(a, "-") {
				if !strings.Contains(a, "=") && takesVal[a] {
					i++ // skip flag value
				}
				continue
			}
		}
		if strings.HasSuffix(a, ".go") {
			indices = append(indices, i)
		}
	}
	return indices
}

func passthrough(toolPath string, toolArgs []string) int {
	cmd := exec.Command(toolPath, toolArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return exitCode(err)
	}
	return 0
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode()
	}
	return 1
}

func debugLog(format string, args ...any) {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(EnvDebug)))
	if v == "1" || v == "true" || v == "yes" {
		_, _ = fmt.Fprintf(os.Stderr, "[kova-toolexec] "+format+"\n", args...)
	}
}
