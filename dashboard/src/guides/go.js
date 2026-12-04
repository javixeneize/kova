// How to fix each rule in Go: what to do, the vulnerable code next to its safe version, and a
// checklist. The code is indented with tabs, as gofmt leaves it.
export default {
  'sql-injection': {
    summary: 'Pass request values as query arguments ($1 in pgx and lib/pq, ? in the MySQL and SQLite drivers) instead of building SQL with fmt.Sprintf or +.',
    vulnerable: `rows, err := db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name))`,
    safe: `rows, err := db.Query("SELECT * FROM users WHERE name = $1", name) // ? for MySQL and SQLite`,
    checklist: [
      'Always pass values as arguments to Query, QueryRow and Exec, never inside the query string.',
      'With GORM or sqlx, use their placeholders too: db.Where("name = ?", name), never db.Where(fmt.Sprintf(...)).',
      'For dynamic identifiers (ORDER BY columns, table names), validate against an explicit allowlist.',
    ],
  },
  'nosql-injection': {
    summary: 'Decode request bodies into typed structs before building MongoDB filters, so an operator object cannot stand in for a string, and keep input out of $where.',
    vulnerable: `var body map[string]any
json.NewDecoder(r.Body).Decode(&body)
err := users.FindOne(ctx, bson.M{"user": body["user"], "password": body["password"]}).Decode(&u)`,
    safe: `var body struct {
\tUser     string \`json:"user"\`
\tPassword string \`json:"password"\`
}
if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
\thttp.Error(w, "bad request", http.StatusBadRequest)
\treturn
}
err := users.FindOne(ctx, bson.M{"user": body.User, "password": body.Password}).Decode(&u)`,
    checklist: [
      'Decode into structs with string fields; never put a map[string]any or bson.M from the request into a filter.',
      'Reject keys that start with "$" when a filter must be built from dynamic fields.',
      'Avoid $where and $function; use standard query operators.',
    ],
  },
  'ldap-injection': {
    summary: 'Escape every value with ldap.EscapeFilter before it goes into a search filter, and with ldap.EscapeDN before it goes into a DN.',
    vulnerable: `filter := fmt.Sprintf("(&(uid=%s)(userPassword=%s))", user, pw)
res, err := conn.Search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
\t0, 0, false, filter, []string{"dn"}, nil))`,
    safe: `filter := fmt.Sprintf("(&(uid=%s)(userPassword=%s))", ldap.EscapeFilter(user), ldap.EscapeFilter(pw))
res, err := conn.Search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
\t0, 0, false, filter, []string{"dn"}, nil))`,
    checklist: [
      'Escape filter values with ldap.EscapeFilter and DN values with ldap.EscapeDN: they escape different characters.',
      'Reject wildcards (*) where an exact match is expected.',
      'Validate usernames against a strict character allowlist where possible.',
    ],
  },
  'command-injection': {
    summary: 'Never pass request input to sh -c. Run the program directly with exec.Command and one argument per parameter.',
    vulnerable: `out, err := exec.Command("sh", "-c", "ping -c 1 "+host).Output()`,
    safe: `out, err := exec.Command("/sbin/ping", "-c", "1", "--", host).Output()`,
    checklist: [
      'Prefer Go packages (net, os) over spawning external programs.',
      'Pass arguments separately to exec.Command; never build a command line for sh -c or bash -c.',
      'Validate the input format (an IP or hostname allowlist) before passing it to any program.',
    ],
  },
  'argument-injection': {
    summary: 'Separate options from positional arguments with "--", and reject request values that start with "-", when they become arguments of a program.',
    vulnerable: `err := exec.Command("tar", "-czf", "out.tgz", file).Run()`,
    safe: `if strings.HasPrefix(file, "-") {
\thttp.Error(w, "invalid file name", http.StatusBadRequest)
\treturn
}
err := exec.Command("tar", "-czf", "out.tgz", "--", file).Run()`,
    checklist: [
      'Insert "--" before untrusted positional arguments for POSIX-compliant tools.',
      'Reject a leading "-", or validate against a strict allowlist of permitted values.',
    ],
  },
  'path-traversal': {
    summary: 'Accept only local, relative names (filepath.IsLocal) and join them to a fixed base, or open files through os.Root (Go 1.24+), which cannot leave its directory.',
    vulnerable: `data, err := os.ReadFile(filepath.Join(uploadDir, r.URL.Query().Get("name")))`,
    safe: `name := r.URL.Query().Get("name")
if !filepath.IsLocal(name) {
\thttp.Error(w, "forbidden", http.StatusForbidden)
\treturn
}
data, err := os.ReadFile(filepath.Join(uploadDir, name))`,
    checklist: [
      'Never rely on string filters such as removing "../"; filepath.Join and filepath.Clean do not stop it either.',
      'On Go 1.24 and later, os.OpenRoot(uploadDir) and root.Open(name) also stop symlinks that point outside.',
      'Where possible, map user-supplied IDs to server-controlled file names instead of accepting raw paths.',
    ],
  },
  ssrf: {
    summary: 'Parse the URL and check its scheme and host against an allowlist before fetching it, and do not follow redirects you have not checked.',
    vulnerable: `resp, err := http.Get(r.URL.Query().Get("url"))`,
    safe: `u, err := url.Parse(r.URL.Query().Get("url"))
if err != nil || u.Scheme != "https" || !allowedHosts[u.Hostname()] {
\thttp.Error(w, "url not allowed", http.StatusBadRequest)
\treturn
}
client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
\treturn http.ErrUseLastResponse
}}
resp, err := client.Get(u.String())`,
    checklist: [
      'Allow only https (or http), and a strict host allowlist.',
      'Or resolve DNS and reject private, loopback, link-local and metadata addresses in a net.Dialer Control function, so the check holds for the address actually dialed.',
      'Keep CheckRedirect from following hops you have not checked, so an allowed URL cannot redirect to 169.254.169.254 or 127.0.0.1.',
    ],
  },
  'code-injection': {
    summary: 'Never run request input in an embedded interpreter (goja, otto, yaegi, a Lua VM). Decode data with encoding/json, and evaluate expressions in a language with a fixed environment.',
    vulnerable: `vm := goja.New()
result, err := vm.RunString(r.URL.Query().Get("expr"))`,
    safe: `var result any
err := json.Unmarshal([]byte(r.URL.Query().Get("expr")), &result) // data only, never code`,
    checklist: [
      'Remove RunString, Eval and similar interpreter calls on any user-influenced string.',
      'For structured data, use encoding/json into a typed struct.',
      'For formulas or rules, use an expression language with a fixed environment (cel-go, expr-lang/expr) that reaches only what you pass in.',
    ],
  },
  ssti: {
    summary: 'Never parse request input as template source. Parse a fixed html/template once and pass the values in as data.',
    vulnerable: `t := template.Must(template.New("greet").Parse("<h1>Hello " + name + "</h1>"))
t.Execute(w, nil)`,
    safe: `var greet = template.Must(template.New("greet").Parse("<h1>Hello {{.Name}}</h1>"))

greet.Execute(w, struct{ Name string }{name})`,
    checklist: [
      'Use html/template, not text/template, for HTML: it escapes values for their context.',
      'Parse templates once, from files or constants (template.ParseFS), never from strings built with input.',
      'Keep values with methods out of the template data: templates can call exported methods.',
    ],
  },
  'insecure-deserialization': {
    summary: 'Decode untrusted data with encoding/json into concrete structs, and validate it. encoding/gob is not hardened against adversarial input: keep it for data you produced yourself.',
    vulnerable: `var session any
err := gob.NewDecoder(r.Body).Decode(&session)`,
    safe: `var session Session // a struct with only the fields you expect
err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&session)`,
    checklist: [
      'Decode into concrete structs, and validate the values before using them.',
      'Cap how much you read (http.MaxBytesReader), so a payload cannot exhaust memory.',
      'Sign state that lives on the client (an HMAC, or a JWT checked with a fixed algorithm), and verify it before decoding.',
    ],
  },
  xxe: {
    summary: 'Use encoding/xml, which never loads DTDs or external entities. With libxml2 bindings, leave entity substitution and DTD loading off for untrusted XML.',
    vulnerable: `doc, err := libxml2.ParseString(body, parser.XMLParseNoEnt|parser.XMLParseDTDLoad)`,
    safe: `var order Order
err := xml.Unmarshal([]byte(body), &order) // encoding/xml resolves no external entities`,
    checklist: [
      'Prefer encoding/xml: it does not load DTDs or resolve external entities.',
      'With libxml2 bindings, never set XMLParseNoEnt or XMLParseDTDLoad for untrusted XML, and add XMLParseNoNet.',
      'Cap the size of XML bodies (http.MaxBytesReader).',
    ],
  },
  'weak-hash': {
    summary: 'Replace MD5 and SHA-1 with bcrypt or Argon2id for passwords, or SHA-256 for integrity digests.',
    vulnerable: `sum := md5.Sum([]byte(password))`,
    safe: `hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost) // golang.org/x/crypto/bcrypt`,
    checklist: [
      'For passwords, use bcrypt or Argon2id (golang.org/x/crypto/argon2), with a unique salt per user.',
      'Check passwords with bcrypt.CompareHashAndPassword, and other digests with subtle.ConstantTimeCompare.',
      'For integrity checks, use crypto/sha256 or stronger.',
    ],
  },
  'regex-injection': {
    summary: 'Quote request input with regexp.QuoteMeta before it goes into a pattern, or use strings.Contains. RE2 never backtracks, but input can still change what matches.',
    vulnerable: `re := regexp.MustCompile(r.URL.Query().Get("pattern"))
found := re.MatchString(text)`,
    safe: `re := regexp.MustCompile(regexp.QuoteMeta(r.URL.Query().Get("pattern")))
found := re.MatchString(text) // or strings.Contains(text, needle)`,
    checklist: [
      'Prefer strings.Contains or strings.Index when you do not need pattern syntax.',
      'Compile patterns you must accept with regexp.Compile and handle the error: MustCompile panics on invalid input.',
      'Cap the length of user-supplied patterns: RE2 runs in linear time, but long patterns still cost memory and CPU.',
    ],
  },
  'open-redirect': {
    summary: 'Redirect only to paths on your own site (a single leading "/", no "//" or "/\\"), or check the host against an explicit allowlist.',
    vulnerable: `http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)`,
    safe: `next := r.URL.Query().Get("next")
if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, "/\\\\") {
\tnext = "/"
}
http.Redirect(w, r, next, http.StatusFound)`,
    checklist: [
      'Reject protocol-relative URLs (//evil.com), backslash variants (/\\evil.com) and script schemes (javascript:).',
      'Prefer redirecting to named routes looked up in a server-side map.',
    ],
  },
  'reflected-xss': {
    summary: 'Render HTML with html/template, which escapes values for their context; never write request input into HTML with fmt.Fprintf or text/template.',
    vulnerable: `fmt.Fprintf(w, "<h1>Hello %s</h1>", r.URL.Query().Get("name"))`,
    safe: `var hello = template.Must(template.New("hello").Parse("<h1>Hello {{.}}</h1>")) // html/template

hello.Execute(w, r.URL.Query().Get("name"))`,
    checklist: [
      'Import html/template, not text/template, for anything that ends up in a browser.',
      'Never convert input to template.HTML, template.JS or template.URL: those skip escaping.',
      'Send a strict Content-Security-Policy header as defense in depth.',
    ],
  },
  'insecure-cookie': {
    summary: 'Set HttpOnly, SameSite (Lax or Strict) and Secure (over HTTPS) on session and authentication cookies.',
    vulnerable: `http.SetCookie(w, &http.Cookie{Name: "session_id", Value: token})`,
    safe: `http.SetCookie(w, &http.Cookie{
\tName:     "session_id",
\tValue:    token,
\tPath:     "/",
\tHttpOnly: true,
\tSecure:   true,
\tSameSite: http.SameSiteLaxMode,
})`,
    checklist: [
      'Turn on HttpOnly for session and auth cookies, so document.cookie cannot read them.',
      'Set SameSite to http.SameSiteLaxMode or http.SameSiteStrictMode against CSRF.',
      'Set Secure whenever the site is served over HTTPS.',
    ],
  },
  'cors-misconfiguration': {
    summary: 'Never echo r.Header.Get("Origin") or allow "null" when Access-Control-Allow-Credentials is true. Check origins against an exact allowlist.',
    vulnerable: `w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
w.Header().Set("Access-Control-Allow-Credentials", "true")`,
    safe: `allowed := map[string]bool{"https://app.example.com": true}
if origin := r.Header.Get("Origin"); allowed[origin] {
\tw.Header().Set("Access-Control-Allow-Origin", origin)
\tw.Header().Set("Access-Control-Allow-Credentials", "true")
\tw.Header().Add("Vary", "Origin")
}`,
    checklist: [
      'Match r.Header.Get("Origin") against an exact map of trusted origins (avoid strings.HasPrefix checks).',
      'Never reflect "null" or pair "*" with Access-Control-Allow-Credentials: true.',
      'Set Vary: Origin whenever Access-Control-Allow-Origin is dynamic.',
    ],
  },
  'insecure-jwt': {
    summary: 'Always enforce the expected signing method inside jwt.Parse (WithValidMethods) and sign with a high-entropy key; never use ParseUnverified for auth.',
    vulnerable: `token, _, _ := jwt.NewParser().ParseUnverified(raw, claims) // no signature check!`,
    safe: `token, err := jwt.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
\treturn []byte(os.Getenv("JWT_SECRET")), nil
}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}))`,
    checklist: [
      'Pass jwt.WithValidMethods(...) so alg: "none" and algorithm-confusion tokens are always rejected.',
      'Use a cryptographically random 32+ byte secret or asymmetric RS256/ES256 public key.',
      'Never fetch keys from untrusted jwk/jku/x5u headers or use raw kid values as file paths or SQL fragments.',
    ],
  },
}
