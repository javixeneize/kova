package kova

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/gob"
	"encoding/json"
	"errors"
	htmltmpl "html/template"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	texttmpl "text/template"
	"testing"

	"github.com/javixeneize/kova/agents/go/detection"
	"github.com/javixeneize/kova/agents/go/internal/toolexec"
)

// --- Full Cross-Language Conformance Suite (spec/vectors/*.json) ---

type specVectorFile struct {
	Rule    string       `json:"rule"`
	CWE     string       `json:"cwe"`
	Vectors []specVector `json:"vectors"`
}

type specVector struct {
	ID        string   `json:"id"`
	Sink      string   `json:"sink"`
	Languages []string `json:"languages"`
	Dialect   string   `json:"dialect"`
	Statement string   `json:"statement"`
	Command   string   `json:"command"`
	Argv      []string `json:"argv"`
	Path      string   `json:"path"`
	URL       string   `json:"url"`
	Redirects []string `json:"redirects"`
	Template  string   `json:"template"`
	Algorithm string   `json:"algorithm"`
	Data      string   `json:"data"`
	Query     []any    `json:"query"`
	Filter    string   `json:"filter"`
	DN        string   `json:"dn"`
	Escaped   string   `json:"escaped"`
	Document  string   `json:"document"`
	Pattern   string   `json:"pattern"`
	Body      string   `json:"body"`
	Location  string   `json:"location"`
	Host      string   `json:"host"`
	SetCookie        string   `json:"set_cookie"`
	HTTPS            bool     `json:"https"`
	Origin           string   `json:"origin"`
	AllowOrigin      string   `json:"allow_origin"`
	AllowCredentials bool     `json:"allow_credentials"`
	Token            string   `json:"token"`
	Status           int      `json:"status"`
	Input            string   `json:"input"`
	Expect           string   `json:"expect"`
}

func vectorAppliesToGo(langs []string) bool {
	if len(langs) == 0 {
		return true
	}
	for _, l := range langs {
		if strings.EqualFold(l, "go") {
			return true
		}
	}
	return false
}

func TestAllSharedSpecVectorsConformance(t *testing.T) {
	vecDir := filepath.Join("..", "..", "spec", "vectors")
	entries, err := os.ReadDir(vecDir)
	if err != nil {
		t.Fatalf("read spec/vectors dir: %v", err)
	}

	executed := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".json") || name == "vectors.schema.json" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(vecDir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		var vf specVectorFile
		if err := json.Unmarshal(raw, &vf); err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, v := range vf.Vectors {
			if !vectorAppliesToGo(v.Languages) {
				continue
			}
			executed++
			v := v
			rule := vf.Rule
			t.Run(rule+"/"+v.ID, func(t *testing.T) {
				Reset()
				StartWithConfig(Config{Enabled: true, Mode: "report", Output: "/dev/null", Quiet: true})
				rc := NewRequestContext("net/http", "GET", "/vector", func() []Source {
					if v.Input == "" {
						return nil
					}
					return []Source{{Origin: "query", Name: "q", Value: v.Input}}
				}, nil)
				if v.Escaped == "filter" {
					MarkLDAPEscaped(rc, "filter", v.Input)
				} else if v.Escaped == "dn" {
					MarkLDAPEscaped(rc, "dn", v.Input)
				}

				var f *Finding
				switch v.Sink {
				case "sql":
					f = AnalyzeSQL(rc, v.Statement, v.Dialect, "database/sql.Query")
				case "shell":
					f = AnalyzeShellCommand(rc, v.Command, "os/exec.Command")
				case "argv":
					if len(v.Argv) > 0 {
						f = AnalyzeCommand(rc, v.Argv[0], v.Argv[1:], "os/exec.Command")
					}
				case "path":
					f = AnalyzePath(rc, v.Path, "os.Open")
				case "fetch":
					f = AnalyzeFetchURL(rc, v.URL, "net/http.Client")
					for _, hop := range v.Redirects {
						if hf := AnalyzeFetchRedirect(rc, v.URL, hop, "net/http.Client"); hf != nil {
							if f == nil || hf.Kind == "exploit" {
								f = hf
							}
						}
					}
				case "template":
					f = AnalyzeTemplate(rc, v.Template, "text/template.Parse")
				case "hash":
					f = AnalyzeHash(rc, v.Algorithm, v.Data, "crypto/"+strings.ToLower(v.Algorithm))
				case "mongo":
					f = AnalyzeNoSQL(rc, v.Query, "mongo.Collection.Find")
				case "ldap-filter":
					f = AnalyzeLDAPFilter(rc, v.Filter, "ldap.Search")
				case "ldap-dn":
					f = AnalyzeLDAPDN(rc, v.DN, "ldap.Bind")
				case "xml":
					f = AnalyzeXML(rc, v.Document, "xml.Parser")
				case "regex":
					// Cross-language ReDoS vector checks generic backtracking semantics.
					f = AnalyzeRegex(rc, v.Pattern, "regexp.Compile", false)
				case "html":
					f = CheckReflectedXSS(rc, v.Body, nil, true)
				case "redirect":
					f = CheckOpenRedirect(rc, v.Location, v.Host, nil, true)
				case "cookie":
					f = CheckSetCookie(rc, v.SetCookie, v.HTTPS, nil)
				case "cors":
					f = CheckCORS(rc, v.AllowOrigin, v.AllowCredentials, v.Host, nil, true, v.Origin)
				case "jwt":
					f = CheckJWT(rc, v.Status, nil, true, v.Token)
				default:
					t.Fatalf("unhandled vector sink %q in %s", v.Sink, v.ID)
				}

				got := "none"
				if f != nil {
					got = f.Kind
					if f.Rule != rule && !(rule == "argument-injection" && f.Rule == "argument-injection") {
						// Shell commands can emit command-injection or argument-injection depending on vector.
						if f.Rule != rule {
							t.Fatalf("vector %s: got rule %q, want %q (finding=%+v)", v.ID, f.Rule, rule, f)
						}
					}
				}
				if got != v.Expect {
					t.Fatalf("vector %s: got kind %q, want %q (finding=%+v)", v.ID, got, v.Expect, f)
				}
			})
		}
	}
	if executed < 100 {
		t.Fatalf("expected >=100 cross-language vectors executed, got %d", executed)
	}
}

// --- In-memory mock database/sql/driver to verify database/sql wrapping ---

type mockSQLDriver struct {
	mu      sync.Mutex
	queries []string
}

func (d *mockSQLDriver) Open(_ string) (driver.Conn, error) {
	return &mockSQLConn{drv: d}, nil
}

type mockSQLConn struct{ drv *mockSQLDriver }

func (c *mockSQLConn) record(q string) {
	c.drv.mu.Lock()
	c.drv.queries = append(c.drv.queries, q)
	c.drv.mu.Unlock()
}

func (c *mockSQLConn) Prepare(q string) (driver.Stmt, error) {
	c.record(q)
	return &mockSQLStmt{query: q}, nil
}
func (c *mockSQLConn) Close() error              { return nil }
func (c *mockSQLConn) Begin() (driver.Tx, error) { return &mockSQLTx{}, nil }
func (c *mockSQLConn) ExecContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
	c.record(q)
	return driver.RowsAffected(1), nil
}
func (c *mockSQLConn) QueryContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	c.record(q)
	return &mockSQLRows{}, nil
}

type mockSQLStmt struct{ query string }

func (s *mockSQLStmt) Close() error  { return nil }
func (s *mockSQLStmt) NumInput() int { return -1 }
func (s *mockSQLStmt) Exec(_ []driver.Value) (driver.Result, error) {
	return driver.RowsAffected(1), nil
}
func (s *mockSQLStmt) Query(_ []driver.Value) (driver.Rows, error) {
	return &mockSQLRows{}, nil
}

type mockSQLTx struct{}

func (t *mockSQLTx) Commit() error   { return nil }
func (t *mockSQLTx) Rollback() error { return nil }

type mockSQLRows struct{}

func (r *mockSQLRows) Columns() []string              { return []string{"id"} }
func (r *mockSQLRows) Close() error                   { return nil }
func (r *mockSQLRows) Next(_ []driver.Value) error    { return io.EOF }

var (
	mockSQLOnce sync.Once
	mockSQLDrv  = &mockSQLDriver{}
)

func ensureMockSQLDriver() *mockSQLDriver {
	mockSQLOnce.Do(func() {
		sql.Register("kova-mock-sqlite", mockSQLDrv)
	})
	mockSQLDrv.mu.Lock()
	mockSQLDrv.queries = nil
	mockSQLDrv.mu.Unlock()
	return mockSQLDrv
}

func TestDatabaseSQLDriverWrapper(t *testing.T) {
	Reset()
	tmpDir := t.TempDir()
	jsonl := filepath.Join(tmpDir, "sql.jsonl")
	StartWithConfig(Config{Enabled: true, Mode: "block", Output: jsonl, Quiet: true})

	drv := ensureMockSQLDriver()
	db, err := HookSQLOpen("kova-mock-sqlite", ":memory:")
	if err != nil {
		t.Fatalf("HookSQLOpen failed: %v", err)
	}
	defer db.Close()

	// 1. Parameterized query with attack payload must NOT trigger and MUST execute.
	rc1 := NewRequestContext("net/http", "GET", "/users", func() []Source {
		return []Source{{Origin: "query", Name: "name", Value: "' OR '1'='1"}}
	}, nil)
	s1 := Enter(rc1, false)
	rows, err := db.Query("SELECT * FROM users WHERE name = ?", "' OR '1'='1")
	if err != nil {
		t.Fatalf("parameterized query should succeed, got %v", err)
	}
	_ = rows.Close()
	if FindingCount() != 0 {
		t.Fatalf("parameterized query must produce 0 findings, got %d", FindingCount())
	}

	// 2. SQL injection exploit in block mode MUST be blocked BEFORE reaching driver!
	_, err = db.Query("SELECT * FROM users WHERE name = '' OR '1'='1'")
	if err == nil {
		t.Fatalf("expected SQLi exploit to be blocked in block mode")
	}
	if _, blocked := IsBlocked(err); !blocked {
		t.Fatalf("expected *BlockedError, got %T: %v", err, err)
	}
	// Also test Exec, Prepare, and Tx.Query!
	if _, err := db.Exec("DELETE FROM users WHERE name = '' OR '1'='1'"); err == nil {
		t.Fatalf("expected Exec SQLi to be blocked")
	}
	if _, err := db.Prepare("SELECT * FROM users WHERE name = '' OR '1'='1'"); err == nil {
		t.Fatalf("expected Prepare SQLi to be blocked")
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatalf("Begin failed: %v", err)
	}
	if _, err := tx.Query("SELECT * FROM users WHERE name = '' OR '1'='1'"); err == nil {
		t.Fatalf("expected Tx.Query SQLi to be blocked")
	}
	_ = tx.Rollback()
	s1.Close()

	// Verify ONLY the safe parameterized query reached the mock SQL driver!
	drv.mu.Lock()
	executed := append([]string(nil), drv.queries...)
	drv.mu.Unlock()
	if len(executed) != 1 || executed[0] != "SELECT * FROM users WHERE name = ?" {
		t.Fatalf("blocked SQLi queries must NOT reach driver; got %v", executed)
	}

	// 3. Direct CheckSQL helper for pgx/GORM/sqlx (PostgreSQL $$ breakout).
	rc2 := NewRequestContext("net/http", "POST", "/notes", func() []Source {
		return []Source{{Origin: "form", Name: "body", Value: "hi$$ OR 1=1--"}}
	}, nil)
	ctx2 := WithRequestContext(context.Background(), rc2)
	if err := CheckSQL(ctx2, "SELECT * FROM notes WHERE body = $$hi$$ OR 1=1--$$", detection.DialectPostgres, "pgx.Query"); err == nil {
		t.Fatalf("expected CheckSQL to block Postgres $$ injection")
	}
}

func TestSSRFRedirectAndDNSRebindingDefense(t *testing.T) {
	Reset()
	StartWithConfig(Config{Enabled: true, Mode: "block", Output: "/dev/null", Quiet: true})

	// 1. CheckRedirect blocks redirect from allowed server to cloud metadata 169.254.169.254.
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer redirector.Close()

	// Test AnalyzeFetchRedirect directly with external URL -> metadata hop.
	rcRedir := NewRequestContext("net/http", "GET", "/fetch", func() []Source {
		return []Source{{Origin: "query", Name: "url", Value: "https://external.example/start"}}
	}, nil)
	f := AnalyzeFetchRedirect(rcRedir, "https://external.example/start", "http://169.254.169.254/latest/meta-data/", "net/http.Client")
	if f == nil || !f.Blocked || f.Rule != "ssrf" {
		t.Fatalf("expected SSRF redirect to metadata to be blocked, got %+v", f)
	}

	// 2. DialContext DNS-rebinding defense: external hostname resolves to 169.254.169.254 -> BLOCKED before dial!
	var dialCalled atomic.Bool
	baseDial := func(_ context.Context, _, _ string) (net.Conn, error) {
		dialCalled.Store(true)
		return nil, errors.New("should not dial")
	}
	rebindLookup := func(_ context.Context, host string) ([]net.IPAddr, error) {
		if host == "rebind.attacker.example" {
			return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
		}
		if host == "nat64.attacker.example" {
			return []net.IPAddr{{IP: net.ParseIP("64:ff9b::169.254.169.254")}}, nil
		}
		return []net.IPAddr{{IP: net.ParseIP("10.0.0.5")}}, nil
	}
	guardedDial := SSRFDialContext(baseDial, rebindLookup)

	// User-controlled host `rebind.attacker.example` resolves to AWS metadata -> BLOCKED!
	rcRebind := NewRequestContext("net/http", "GET", "/proxy", func() []Source {
		return []Source{{Origin: "query", Name: "target", Value: "https://rebind.attacker.example/data"}}
	}, nil)
	_ = AnalyzeFetchURL(rcRebind, "https://rebind.attacker.example/data", "net/http.Client")
	ctxRebind := WithRequestContext(context.Background(), rcRebind)

	_, err := guardedDial(ctxRebind, "tcp", "rebind.attacker.example:80")
	if err == nil {
		t.Fatalf("expected DNS-rebinding SSRF to be blocked")
	}
	if _, blocked := IsBlocked(err); !blocked {
		t.Fatalf("expected *BlockedError from DialContext, got %T: %v", err, err)
	}
	if dialCalled.Load() {
		t.Fatalf("baseDial must NOT be invoked when DNS resolves to internal IP")
	}

	// IPv6 NAT64 resolved by DNS -> also BLOCKED!
	recordSSRFTaintedHost(rcRebind, "nat64.attacker.example", Source{Origin: "query", Name: "target", Value: "nat64.attacker.example"})
	if _, err := guardedDial(ctxRebind, "tcp", "nat64.attacker.example:80"); err == nil {
		t.Fatalf("expected IPv6 NAT64 DNS-rebinding SSRF to be blocked")
	}

	// Hardcoded internal microservice NOT influenced by request input -> ALLOWED (zero false positive!).
	dialCalled.Store(false)
	_, err = guardedDial(ctxRebind, "tcp", "internal-payments.svc.cluster.local:8080")
	if _, blocked := IsBlocked(err); blocked {
		t.Fatalf("hardcoded internal service must NOT be blocked by SSRF guard")
	}
	if !dialCalled.Load() {
		t.Fatalf("expected hardcoded internal service to reach baseDial")
	}

	// Legacy inet_aton IPv4 obfuscation checks.
	for _, host := range []string{"127.1", "0177.0.0.1", "0x7f.0.0.1", "2130706433", "::ffff:127.0.0.1"} {
		if !detection.IsInternalHost(host) {
			t.Errorf("expected IsInternalHost(%q) == true", host)
		}
	}
}

func TestGoSpecificSinksTemplateCryptoGobRegexNoSQLFilesExec(t *testing.T) {
	Reset()
	tmpDir := t.TempDir()
	jsonl := filepath.Join(tmpDir, "sinks.jsonl")
	StartWithConfig(Config{Enabled: true, Mode: "block", Output: jsonl, Quiet: true})

	// 1. text/template & html/template SSTI blocking.
	rc := NewRequestContext("net/http", "POST", "/all", func() []Source {
		return []Source{
			{Origin: "query", Name: "tpl", Value: "{{.Secret}}"},
			{Origin: "form", Name: "password", Value: "hunter2pass"},
			{Origin: "query", Name: "re", Value: "(a+)+$"},
			{Origin: "query", Name: "file", Value: "../../etc/passwd"},
			{Origin: "query", Name: "cmd", Value: "hello; id"},
			{Origin: "query", Name: "flag", Value: "--checkpoint-action=exec=sh"},
			{Origin: "json", Name: "$.filter", Value: `{"$ne":""}`},
			{Origin: "body", Name: "gob", Value: "gob-payload-token"},
		}
	}, nil)
	scope := Enter(rc, false)
	defer scope.Close()

	if _, err := HookTextTemplateParse(texttmpl.New("t"), "Hi {{.Secret}}"); err == nil {
		t.Fatalf("expected text/template SSTI to be blocked")
	}
	if _, err := HookHTMLTemplateParse(htmltmpl.New("h"), "Hi {{.Secret}}"); err == nil {
		t.Fatalf("expected html/template SSTI to be blocked")
	}

	// 2. Weak crypto (MD5 / SHA-1) flags and redacts password.
	_ = HookMD5Sum([]byte("hunter2pass"))
	h := HookSHA1New()
	_, _ = h.Write([]byte("hunter2pass"))
	_ = h.Sum(nil)

	// 3. encoding/gob non-destructive peek preserves full decode while flagging untrusted data.
	var gobBuf bytes.Buffer
	_ = gob.NewEncoder(&gobBuf).Encode("gob-payload-token")
	var decoded string
	if err := HookGobNewDecoder(&gobBuf).Decode(&decoded); err != nil || decoded != "gob-payload-token" {
		t.Fatalf("HookGobNewDecoder corrupted gob stream: decoded=%q err=%v", decoded, err)
	}

	// 4. Go regexp.Compile RE2 semantics: linear-time, so NOT blocked even on (a+)+$, still flags vulnerable.
	re, err := HookRegexpCompile("(a+)+$")
	if err != nil || re == nil {
		t.Fatalf("HookRegexpCompile should compile cleanly under Go RE2 semantics: err=%v", err)
	}

	// 5. File path traversal blocked BEFORE OS call.
	if _, err := HookReadFile("/srv/uploads/../../etc/passwd"); err == nil {
		t.Fatalf("expected HookReadFile traversal to be blocked")
	} else if _, ok := IsBlocked(err); !ok {
		t.Fatalf("expected *BlockedError from HookReadFile, got %v", err)
	}
	if err := HookRemoveAll("/srv/uploads/../../etc/passwd"); err == nil {
		t.Fatalf("expected HookRemoveAll traversal to be blocked")
	}
	recFile := httptest.NewRecorder()
	HookHTTPServeFile(recFile, httptest.NewRequest(http.MethodGet, "/dl", nil), "/srv/uploads/../../etc/passwd")
	if recFile.Code != http.StatusForbidden {
		t.Fatalf("expected 403 from HookHTTPServeFile on traversal, got %d", recFile.Code)
	}

	// 6. os/exec Command & argument injection blocked BEFORE execution.
	cmdSub := HookExecCommand("sh", "-c", "echo hello; id")
	if _, ok := IsBlocked(cmdSub.Err); !ok {
		t.Fatalf("expected BlockedError on sh -c command injection, got %v", cmdSub.Err)
	}
	cmdArg := HookExecCommand("tar", "-czf", "out.tgz", "--checkpoint-action=exec=sh")
	if _, ok := IsBlocked(cmdArg.Err); !ok {
		t.Fatalf("expected BlockedError on tar --checkpoint-action argument injection, got %v", cmdArg.Err)
	}

	// 7. MongoDB bson.D-shaped struct slice (`[]struct{ Key string; Value any }`) blocked!
	type bsonE struct {
		Key   string
		Value any
	}
	bsonDoc := []bsonE{{Key: "password", Value: []bsonE{{Key: "$ne", Value: ""}}}}
	if err := CheckMongoQuery(context.Background(), "mongo.Find", bsonDoc); err == nil {
		t.Fatalf("expected CheckMongoQuery to block bson.D $ne operator injection")
	}

	// Verify recorded findings in JSONL.
	loaded, err := LoadFindings(jsonl)
	if err != nil {
		t.Fatalf("load findings: %v", err)
	}
	rulesSeen := make(map[string]Finding)
	for _, f := range loaded {
		rulesSeen[f.Rule] = f
	}
	for _, wantRule := range []string{
		"ssti", "weak-hash", "insecure-deserialization", "regex-injection",
		"path-traversal", "command-injection", "argument-injection", "nosql-injection",
	} {
		f, ok := rulesSeen[wantRule]
		if !ok {
			t.Errorf("expected finding for rule %q, saw rules: %v", wantRule, rulesSeen)
			continue
		}
		if wantRule == "regex-injection" && (f.Kind != "vulnerable" || f.Blocked || !strings.Contains(f.Message, "RE2")) {
			t.Errorf("regex-injection on Go stdlib RE2 should be non-blocking vulnerable mentioning RE2: %+v", f)
		}
		if wantRule == "weak-hash" && strings.Contains(f.SinkValue, "hunter2pass") {
			t.Errorf("weak-hash finding leaked secret input in SinkValue: %q", f.SinkValue)
		}
	}
}

func TestToolexecSinkRewrites(t *testing.T) {
	src := `package main

import (
	"crypto/md5"
	"crypto/sha1"
	"database/sql"
	"encoding/gob"
	htmltmpl "html/template"
	"io"
	"net/http"
	"os"
	"regexp"
	"text/template"
)

func f(w http.ResponseWriter, r *http.Request, body io.Reader, s string) {
	_, _ = sql.Open("sqlite3", ":memory:")
	_, _ = http.Get(s)
	http.ServeFile(w, r, s)
	_ = os.RemoveAll(s)
	_, _ = template.New("a").Parse(s)
	_, _ = htmltmpl.New("b").Parse(s)
	_ = md5.Sum([]byte(s))
	_ = sha1.New()
	_ = gob.NewDecoder(body)
	_, _ = regexp.Compile(s)
}
`
	out, changed, err := toolexec.RewriteFile("/app/sinks.go", []byte(src), toolexec.RewriteOptions{})
	if err != nil || !changed {
		t.Fatalf("RewriteFile failed: changed=%v err=%v", changed, err)
	}
	got := string(out)
	for _, want := range []string{
		"_kova.HookSQLOpen(",
		"_kova.HookHTTPGet(",
		"_kova.HookHTTPServeFile(",
		"_kova.HookRemoveAll(",
		`_kova.HookTextTemplateParse(template.New("a"), s)`,
		`_kova.HookHTMLTemplateParse(htmltmpl.New("b"), s)`,
		"_kova.HookMD5Sum(",
		"_kova.HookSHA1New()",
		"_kova.HookGobNewDecoder(",
		"_kova.HookRegexpCompile(",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing expected rewrite %q in:\n%s", want, got)
		}
	}
}
