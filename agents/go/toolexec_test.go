package kova_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	kova "github.com/javixeneize/kova/agents/go"
	"github.com/javixeneize/kova/agents/go/internal/toolexec"
)

func TestRewriteFileBasicShadowingAndUnusedImport(t *testing.T) {
	src := `package main

import (
	"fmt"
	"net/http"
	myos "os"
	"os/exec"
)

func shadowTest() string {
	myos := struct{ ReadFile func(string) string }{
		ReadFile: func(s string) string { return s },
	}
	return myos.ReadFile("local-shadow")
}

func handler(w http.ResponseWriter, r *http.Request) {
	data, _ := myos.ReadFile(r.URL.Query().Get("f"))
	_ = exec.Command("echo", string(data))
	fmt.Fprintln(w, "ok")
}

func main() {
	http.HandleFunc("/read", handler)
	_ = http.ListenAndServe(":0", nil)
}
`
	out, changed, err := toolexec.RewriteFile("/app/main.go", []byte(src), toolexec.RewriteOptions{
		InjectInit: true,
	})
	if err != nil {
		t.Fatalf("RewriteFile failed: %v", err)
	}
	if !changed {
		t.Fatalf("expected file to be rewritten")
	}
	got := string(out)

	// Rewrites expected stdlib calls.
	for _, want := range []string{
		`_kova "github.com/javixeneize/kova/agents/go"`,
		`_kova.HookReadFile(`,
		`_kova.HookExecCommand(`,
		`_kova.HookHandleFunc(`,
		`_kova.HookListenAndServe(`,
		`_kova.InitAgent()`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("rewritten output missing %q:\n%s", want, got)
		}
	}

	// Shadowed local variable `myos.ReadFile("local-shadow")` must remain untouched.
	if !strings.Contains(got, `return myos.ReadFile("local-shadow")`) {
		t.Errorf("shadowed local variable was incorrectly rewritten:\n%s", got)
	}

	// Unused imports (`os` and `os/exec`) must be converted to blank `_` imports to avoid compile errors,
	// while `net/http` is still referenced via `http.ResponseWriter` and `*http.Request`.
	if !strings.Contains(got, `_ "os"`) {
		t.Errorf("expected unused aliased os import to become blank import:\n%s", got)
	}
	if !strings.Contains(got, `_ "os/exec"`) {
		t.Errorf("expected unused os/exec import to become blank import:\n%s", got)
	}
	if strings.Contains(got, `_ "net/http"`) {
		t.Errorf("net/http is still used in handler signature and must NOT become blank:\n%s", got)
	}

	// Line directives preserve original path for runtime.Callers attribution.
	if !strings.Contains(got, "//line /app/main.go:") {
		t.Errorf("expected //line directive preserving /app/main.go:\n%s", got)
	}
}

func TestToolexecEndToEndZeroCodeInstrumentation(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping end-to-end kova-go build test in -short mode")
	}

	agentDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}

	tmpDir := t.TempDir()
	kovaBin := filepath.Join(tmpDir, "kova-go")

	// 1. Build the kova-go CLI binary.
	buildCLI := exec.Command("go", "build", "-o", kovaBin, "./cmd/kova-go")
	buildCLI.Dir = agentDir
	if out, err := buildCLI.CombinedOutput(); err != nil {
		t.Fatalf("build kova-go failed: %v\n%s", err, string(out))
	}

	// 2. Create a completely standalone Go app with ZERO reference to Kova in go.mod or main.go.
	appDir := filepath.Join(tmpDir, "standalone-app")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	goMod := "module example.com/standalone\n\ngo 1.22\n"
	if err := os.WriteFile(filepath.Join(appDir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}

	mainGo := `package main

import (
	"fmt"
	"net/http"
	"os"
)

func main() {
	http.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		_, _ = os.ReadFile(r.URL.Query().Get("file"))
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintln(w, "pong")
	})
	addr := os.Getenv("APP_ADDR")
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	if err := http.ListenAndServe(addr, nil); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
`
	if err := os.WriteFile(filepath.Join(appDir, "main.go"), []byte(mainGo), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}

	// 3. First build WITHOUT kova-go to warm the Go build cache (tests -V=full cache isolation).
	plainBin := filepath.Join(tmpDir, "app-plain")
	plainCmd := exec.Command("go", "build", "-o", plainBin, ".")
	plainCmd.Dir = appDir
	if out, err := plainCmd.CombinedOutput(); err != nil {
		t.Fatalf("plain go build failed: %v\n%s", err, string(out))
	}

	// 4. Build WITH kova-go build (zero code changes to main.go or go.mod!).
	instBin := filepath.Join(tmpDir, "app-kova")
	kovaBuild := exec.Command(kovaBin, "build", "-o", instBin, ".")
	kovaBuild.Dir = appDir
	kovaBuild.Env = append(os.Environ(), "KOVA_GO_AGENT_DIR="+agentDir)
	if out, err := kovaBuild.CombinedOutput(); err != nil {
		t.Fatalf("kova-go build failed: %v\n%s", err, string(out))
	}

	// 5. Verify cross-compilation for AWS Lambda Linux/amd64 (`provided.al2023`) works cleanly.
	lambdaBin := filepath.Join(tmpDir, "bootstrap")
	lambdaBuild := exec.Command(kovaBin, "build", "-o", lambdaBin, ".")
	lambdaBuild.Dir = appDir
	lambdaBuild.Env = append(os.Environ(),
		"KOVA_GO_AGENT_DIR="+agentDir,
		"GOOS=linux",
		"GOARCH=amd64",
		"CGO_ENABLED=0",
	)
	if out, err := lambdaBuild.CombinedOutput(); err != nil {
		t.Fatalf("kova-go cross-compile for linux/amd64 failed: %v\n%s", err, string(out))
	}
	if st, err := os.Stat(lambdaBin); err != nil || st.Size() == 0 {
		t.Fatalf("expected non-empty cross-compiled bootstrap binary: err=%v", err)
	}

	// 6. Start a mock collector and run the instrumented binary!
	var (
		mu       sync.Mutex
		hitPaths []string
	)
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/api/hits" {
			var p struct {
				Hits []kova.HitEntry `json:"hits"`
			}
			if json.Unmarshal(body, &p) == nil {
				mu.Lock()
				for _, h := range p.Hits {
					hitPaths = append(hitPaths, h.Method+" "+h.Path)
				}
				mu.Unlock()
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	// Find a free port by briefly listening and closing.
	probeSrv := httptest.NewServer(http.NotFoundHandler())
	appAddr := strings.TrimPrefix(probeSrv.URL, "http://")
	probeSrv.Close()

	appCmd := exec.Command(instBin)
	appCmd.Env = append(os.Environ(),
		"APP_ADDR="+appAddr,
		"IAST_COLLECTOR="+collector.URL,
		"IAST_SERVICE=standalone-go-demo",
		"IAST_FLUSH_ON_REQUEST=1",
		"IAST_OUTPUT=/dev/null",
		"IAST_QUIET=1",
	)
	if err := appCmd.Start(); err != nil {
		t.Fatalf("start instrumented app: %v", err)
	}
	defer func() {
		_ = appCmd.Process.Kill()
		_ = appCmd.Wait()
	}()

	// Wait until the instrumented HTTP server responds.
	var resp *http.Response
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err = http.Get("http://" + appAddr + "/ping?file=test.txt")
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("instrumented app did not become reachable: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != "pong" {
		t.Fatalf("unexpected response from instrumented app: status=%d body=%q", resp.StatusCode, string(body))
	}

	// Because IAST_FLUSH_ON_REQUEST=1 was enabled, the collector should already have the route hit!
	mu.Lock()
	gotHits := append([]string(nil), hitPaths...)
	mu.Unlock()
	foundPing := false
	for _, h := range gotHits {
		if h == "GET /ping" {
			foundPing = true
			break
		}
	}
	if !foundPing {
		t.Fatalf("expected collector to receive route hit 'GET /ping' from zero-code instrumented binary; got %v", gotHits)
	}

	// 7. Test `kova-go sarif` subcommand.
	sampleJSONL := filepath.Join(tmpDir, "sample.jsonl")
	sampleSARIF := filepath.Join(tmpDir, "sample.sarif")
	line := `{"rule":"path-traversal","cwe":"CWE-22","kind":"exploit","severity":"high","confidence":"high","message":"Path traversal","sink":"os.ReadFile","sink_value":"../../etc/passwd","source":{"origin":"query","name":"file","value":"../../etc/passwd"},"request":{"method":"GET","path":"/ping","framework":"net/http"},"location":{"file":"main.go","relative":"main.go","line":11,"function":"main.main"},"service":"demo","mode":"report","blocked":false,"language":"go","agent_version":"0.1.0","runtime":"go1.25.3"}` + "\n"
	if err := os.WriteFile(sampleJSONL, []byte(line), 0o644); err != nil {
		t.Fatalf("write jsonl: %v", err)
	}
	sarifCmd := exec.Command(kovaBin, "sarif", sampleJSONL, "-o", sampleSARIF)
	if out, err := sarifCmd.CombinedOutput(); err != nil {
		t.Fatalf("kova-go sarif failed: %v\n%s", err, string(out))
	}
	sarifRaw, err := os.ReadFile(sampleSARIF)
	if err != nil || !strings.Contains(string(sarifRaw), `"version": "2.1.0"`) || !strings.Contains(string(sarifRaw), `"path-traversal"`) {
		t.Fatalf("unexpected SARIF output: err=%v content=%s", err, string(sarifRaw))
	}
}

func TestToolexecPreservesSourceLineNumbers(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping end-to-end line number test in -short mode")
	}

	agentDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	tmpDir := t.TempDir()
	kovaBin := filepath.Join(tmpDir, "kova-go")

	buildCLI := exec.Command("go", "build", "-o", kovaBin, "./cmd/kova-go")
	buildCLI.Dir = agentDir
	if out, err := buildCLI.CombinedOutput(); err != nil {
		t.Fatalf("build kova-go failed: %v\n%s", err, string(out))
	}

	appDir := filepath.Join(tmpDir, "linecheck")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	goMod := "module example.com/linecheck\n\ngo 1.22\n\nrequire github.com/javixeneize/kova/agents/go v0.0.0\n\nreplace github.com/javixeneize/kova/agents/go => " + agentDir + "\n"
	if err := os.WriteFile(filepath.Join(appDir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	// os.ReadFile is intentionally placed on line 25 of main.go.
	mainGo := `package main

import (
	"fmt"
	"os"
	"strings"

	kova "github.com/javixeneize/kova/agents/go"
)

func main() {
	kova.RegisterFileSinkHook(func(sink, path string) error {
		loc, stack := kova.AppLocation(nil, 8)
		fmt.Printf("%s:%d|%s\n", loc.File, loc.Line, strings.Join(stack, ","))
		return nil
	})
	runSink()
}

func runSink() {
	// padding line 21
	// padding line 22
	// padding line 23
	// padding line 24
	// padding line 25
	_, _ = os.ReadFile("/nonexistent/test.txt")
}
`
	if err := os.WriteFile(filepath.Join(appDir, "main.go"), []byte(mainGo), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}

	binPath := filepath.Join(tmpDir, "linecheck-bin")
	buildCmd := exec.Command(kovaBin, "build", "-o", binPath, ".")
	buildCmd.Dir = appDir
	buildCmd.Env = append(os.Environ(), "KOVA_GO_AGENT_DIR="+agentDir)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("kova-go build failed: %v\n%s", err, string(out))
	}

	runOut, err := exec.Command(binPath).CombinedOutput()
	if err != nil {
		t.Fatalf("run linecheck-bin failed: %v\n%s", err, string(runOut))
	}
	got := strings.TrimSpace(string(runOut))
	if strings.Contains(got, "kova-compile-") || !strings.Contains(got, "main.go:26") {
		t.Fatalf("expected original main.go:26 in stack (and no temp dir), got %q", got)
	}
}
