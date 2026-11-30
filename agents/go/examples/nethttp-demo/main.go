// Zero-code Kova Go demo app (pure stdlib net/http — ZERO references to Kova in source or go.mod).
// Build with: kova-go build -o nethttp-demo .
// Run live:   APP_ADDR=127.0.0.1:8080 IAST_COLLECTOR=http://localhost:8800 ./nethttp-demo
// Self-drive: IAST_COLLECTOR=http://localhost:8800 ./nethttp-demo "GET /users?name=alice" "GET /file?name=../../etc/passwd"
package main

import (
	"context"
	"crypto/md5"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"
	"time"
)

// Minimal in-memory database/sql driver so the demo runs anywhere with CGO_ENABLED=0.
type demoDriver struct{}
type demoConn struct{}
type demoStmt struct{ q string }
type demoRows struct {
	query string
	done  bool
}

func (demoDriver) Open(_ string) (driver.Conn, error) { return demoConn{}, nil }
func (demoConn) Prepare(q string) (driver.Stmt, error) {
	return demoStmt{q: q}, nil
}
func (demoConn) Close() error              { return nil }
func (demoConn) Begin() (driver.Tx, error) { return nil, nil }
func (demoConn) QueryContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	return &demoRows{query: q}, nil
}
func (s demoStmt) Close() error                                 { return nil }
func (s demoStmt) NumInput() int                                { return -1 }
func (s demoStmt) Exec(_ []driver.Value) (driver.Result, error) { return driver.RowsAffected(1), nil }
func (s demoStmt) Query(_ []driver.Value) (driver.Rows, error)  { return &demoRows{query: s.q}, nil }
func (r *demoRows) Columns() []string                           { return []string{"result"} }
func (r *demoRows) Close() error                                { return nil }
func (r *demoRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = "ok:" + r.query
	return nil
}

func main() {
	sql.Register("demo-sqlite", demoDriver{})
	db, err := sql.Open("demo-sqlite", ":memory:")
	if err != nil {
		panic(err)
	}
	defer db.Close()

	uploadsDir, err := os.MkdirTemp("", "kova-go-demo-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(uploadsDir)
	_ = os.WriteFile(filepath.Join(uploadsDir, "hello.txt"), []byte("hello from kova go demo\n"), 0o644)

	// Safe parameterized SQL endpoint (must NEVER produce SQLi findings).
	http.HandleFunc("/users/safe", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		rows, err := db.Query("SELECT id, name FROM users WHERE name = ?", name)
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		defer rows.Close()
		_, _ = fmt.Fprintf(w, "safe query ok for %s\n", name)
	})

	// Vulnerable concatenated SQL endpoint.
	http.HandleFunc("/users", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		query := "SELECT id, name FROM users WHERE name = '" + name + "'"
		rows, err := db.Query(query)
		if err != nil {
			if strings.Contains(err.Error(), "blocked") {
				w.WriteHeader(http.StatusForbidden)
				_, _ = fmt.Fprintln(w, err.Error())
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		_, _ = fmt.Fprintf(w, "query ok\n")
	})

	// Path traversal endpoint.
	http.HandleFunc("/file", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		fullPath := uploadsDir + "/" + name
		data, err := os.ReadFile(fullPath)
		if err != nil {
			if strings.Contains(err.Error(), "blocked") {
				w.WriteHeader(http.StatusForbidden)
				_, _ = fmt.Fprintln(w, err.Error())
				return
			}
			http.Error(w, "file not found", http.StatusNotFound)
			return
		}
		_, _ = w.Write(data)
	})

	// OS command injection endpoint.
	http.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		cmd := exec.Command("sh", "-c", "echo ping "+host)
		out, err := cmd.CombinedOutput()
		if err != nil {
			if strings.Contains(err.Error(), "blocked") {
				w.WriteHeader(http.StatusForbidden)
				_, _ = fmt.Fprintln(w, err.Error())
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(out)
	})

	// SSRF endpoint.
	http.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("url")
		resp, err := http.Get(target)
		if err != nil {
			if strings.Contains(err.Error(), "blocked") {
				w.WriteHeader(http.StatusForbidden)
				_, _ = fmt.Fprintln(w, err.Error())
				return
			}
			http.Error(w, "fetch failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		_, _ = fmt.Fprintf(w, "fetched status=%d\n", resp.StatusCode)
	})

	// SSTI endpoint (text/template.New(...).Parse).
	http.HandleFunc("/render", func(w http.ResponseWriter, r *http.Request) {
		tpl := r.URL.Query().Get("tpl")
		t, err := template.New("greet").Parse("Hello " + tpl)
		if err != nil {
			if strings.Contains(err.Error(), "blocked") {
				w.WriteHeader(http.StatusForbidden)
				_, _ = fmt.Fprintln(w, err.Error())
				return
			}
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = t.Execute(w, map[string]string{"Secret": "top-secret"})
	})

	// Reflected XSS endpoint.
	http.HandleFunc("/greet", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, "<html><body><h1>Hello %s</h1></body></html>", name)
	})

	// Open redirect endpoint.
	http.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		http.Redirect(w, r, next, http.StatusFound)
	})

	// Weak cryptographic hash endpoint (MD5).
	http.HandleFunc("/hash", func(w http.ResponseWriter, r *http.Request) {
		pw := r.URL.Query().Get("password")
		sum := md5.Sum([]byte(pw))
		_, _ = fmt.Fprintf(w, "%s\n", hex.EncodeToString(sum[:]))
	})

	// Insecure cookie endpoint.
	http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session_id", Value: "demo-secret-cookie", Path: "/"})
		_, _ = fmt.Fprintln(w, "logged in")
	})

	// Regex injection endpoint (Go RE2 linear-time semantics).
	http.HandleFunc("/regex", func(w http.ResponseWriter, r *http.Request) {
		pat := r.URL.Query().Get("pattern")
		re, err := regexp.Compile(pat)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprintf(w, "matched=%v\n", re.MatchString("sample"))
	})

	// Unexercised / health endpoint for route coverage demo.
	http.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintln(w, "ok")
	})

	// Self-driving CLI mode: `./nethttp-demo "GET /users?name=alice" "GET /file?name=../../etc/passwd"`
	if len(os.Args) > 1 {
		addr := os.Getenv("APP_ADDR")
		if addr == "" {
			addr = "127.0.0.1:18923"
		}
		go func() {
			_ = http.ListenAndServe(addr, nil)
		}()
		waitServer(addr)
		client := &http.Client{
			Timeout: 3 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		for _, spec := range os.Args[1:] {
			method, path, ok := strings.Cut(spec, " ")
			if !ok {
				method = "GET"
				path = spec
			}
			req, err := http.NewRequest(method, "http://"+addr+path, nil)
			if err != nil {
				fmt.Fprintf(os.Stderr, "bad request %q: %v\n", spec, err)
				continue
			}
			resp, err := client.Do(req)
			if err != nil {
				fmt.Printf("%s -> ERR %v\n", spec, err)
				continue
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			fmt.Printf("%s -> %d %s\n", spec, resp.StatusCode, strings.TrimSpace(string(body)))
		}
		return
	}

	addr := os.Getenv("APP_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	fmt.Printf("nethttp-demo listening on http://%s\n", addr)
	if err := http.ListenAndServe(addr, nil); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func waitServer(addr string) {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + addr + "/health")
		if err == nil {
			_ = resp.Body.Close()
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
}
