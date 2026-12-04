// How to fix each rule in Python: what to do, the vulnerable code next to its safe version, and a
// checklist. The reference set: a language with no guide of its own for a rule gets this one.
export default {
  'sql-injection': {
    summary: 'Use parameterized queries (bind placeholders) instead of concatenating or formatting request values into SQL strings.',
    vulnerable: `cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")`,
    safe: `cursor.execute("SELECT * FROM users WHERE name = %s", (name,))  # '?' for sqlite3`,
    checklist: [
      'Pass user values exclusively through DB-API parameter tuples or ORM query builders.',
      'For dynamic table/column names (e.g. ORDER BY), validate against an explicit allowlist of known identifiers.',
      'Avoid string formatting (f-strings, %, .format) when constructing SQL.',
    ],
  },
  'nosql-injection': {
    summary: 'Coerce untrusted values to expected primitives (e.g. str/int) before querying MongoDB, and never let request input choose query operator keys or JavaScript in $where/$function.',
    vulnerable: `users.find_one({"user": body["user"], "password": body["password"]})`,
    safe: `users.find_one({"user": str(body["user"]), "password": str(body["password"])})`,
    checklist: [
      'Validate JSON payloads with a schema (Pydantic, Marshmallow) so strings cannot be replaced with {"$ne": null} dicts.',
      'Reject user-supplied keys starting with "$" or containing ".".',
      'Avoid $where and $function; use standard MongoDB aggregation operators instead.',
    ],
  },
  'ldap-injection': {
    summary: 'Escape user input with ldap3.utils.conv.escape_filter_chars for search filters and ldap3.utils.dn.escape_rdn for distinguished names.',
    vulnerable: `conn.search(base, f"(&(uid={user})(userPassword={pw}))")`,
    safe: `from ldap3.utils.conv import escape_filter_chars\nconn.search(base, f"(&(uid={escape_filter_chars(user)})(userPassword={escape_filter_chars(pw)}))")`,
    checklist: [
      'Use escape_filter_chars() for LDAP filters and escape_rdn() for DNs — they escape different metacharacters.',
      'Reject wildcards (*) if exact matching is expected.',
      'Validate usernames against a strict character allowlist where possible.',
    ],
  },
  'command-injection': {
    summary: 'Avoid os.system and shell=True completely. Pass commands as an argv list with a fixed executable path.',
    vulnerable: `subprocess.run(f"ping -c 1 {host}", shell=True)`,
    safe: `subprocess.run(["/sbin/ping", "-c", "1", "--", host], shell=False, check=True)`,
    checklist: [
      'Prefer Python standard-library APIs over spawning external OS processes.',
      'Always pass shell=False and a list of arguments.',
      'Validate input format (e.g. IP/hostname allowlist) before passing it to any external binary.',
    ],
  },
  'argument-injection': {
    summary: 'Separate flags from positional arguments with "--" and reject user values starting with "-" when calling external binaries.',
    vulnerable: `subprocess.run(["tar", "-czf", "out.tgz", user_file])`,
    safe: `if user_file.startswith("-"):\n    raise ValueError("invalid filename")\nsubprocess.run(["tar", "-czf", "out.tgz", "--", user_file])`,
    checklist: [
      'Insert "--" before untrusted positional arguments for POSIX-compliant tools.',
      'Reject leading "-" or validate against a strict allowlist of permitted filenames/values.',
    ],
  },
  'path-traversal': {
    summary: 'Resolve the target path with Path.resolve() and verify it stays strictly inside the intended base directory before opening or sending it.',
    vulnerable: `open(os.path.join(UPLOAD_DIR, filename))`,
    safe: `base = Path(UPLOAD_DIR).resolve()\ntarget = (base / filename).resolve()\nif not target.is_relative_to(base):\n    abort(403)\nopen(target)`,
    checklist: [
      'Never rely solely on string checks like replacing "../".',
      'Use Path.resolve() + is_relative_to(base) or Flask send_from_directory().',
      'Where possible, map user-supplied IDs to server-controlled filenames instead of accepting raw paths.',
    ],
  },
  ssrf: {
    summary: 'Validate outgoing URLs against an allowlist of permitted schemes (https) and hostnames, and block private/loopback/link-local IPs after DNS resolution.',
    vulnerable: `urllib.request.urlopen(request.args["url"])`,
    safe: `parsed = urlparse(url)\nif parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:\n    abort(400)\nurllib.request.urlopen(url)`,
    checklist: [
      'Restrict schemes to http/https (never file://, gopher://, ftp://).',
      'Use a strict domain allowlist or resolve DNS and reject private/loopback/link-local/metadata IPs.',
      'Disable or re-validate HTTP redirects so external URLs cannot redirect to 169.254.169.254 or 127.0.0.1.',
    ],
  },
  'code-injection': {
    summary: 'Never pass untrusted input to eval() or exec(). Use ast.literal_eval() for literals or a dedicated expression parser.',
    vulnerable: `result = eval(request.args["expr"])`,
    safe: `import ast\nresult = ast.literal_eval(request.args["expr"])`,
    checklist: [
      'Remove eval() and exec() on any user-influenced string.',
      'For structured data use json.loads() or ast.literal_eval().',
      'For formulas/rules, use a sandboxed AST evaluator limited to explicit operators.',
    ],
  },
  ssti: {
    summary: 'Never concatenate request input into template source strings. Pass user values as template context variables to a static template.',
    vulnerable: `render_template_string("Hello " + name)`,
    safe: `render_template_string("Hello {{ name }}", name=name)  # or render_template("hello.html", name=name)`,
    checklist: [
      'Keep templates in static files loaded via render_template() with autoescaping enabled.',
      'Always pass dynamic values as keyword context arguments, never inside the template string itself.',
    ],
  },
  'insecure-deserialization': {
    summary: 'Never unpickle untrusted bytes. Replace pickle with a safe data format such as JSON or signed/verified structured payloads.',
    vulnerable: `data = pickle.loads(base64.b64decode(token))`,
    safe: `data = json.loads(base64.b64decode(token).decode("utf-8"))`,
    checklist: [
      'Use JSON, MessagePack or Protobuf instead of pickle for any client-supplied or network data.',
      'If state lives on the client (e.g. session cookie), sign it with HMAC/itsdangerous and serialize as JSON.',
    ],
  },
  xxe: {
    summary: 'Disable external entity resolution and DTD loading in XML parsers, or use defusedxml.',
    vulnerable: `etree.fromstring(body, etree.XMLParser(resolve_entities=True))`,
    safe: `parser = etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)\netree.fromstring(body, parser=parser)`,
    checklist: [
      'In lxml, always keep resolve_entities=False, load_dtd=False, dtd_validation=False and no_network=True.',
      'In xml.sax, never enable feature_external_ges or feature_external_pes.',
      'Consider defusedxml for defense-in-depth against entity expansion (billion laughs) as well.',
    ],
  },
  'weak-hash': {
    summary: 'Replace MD5 and SHA-1 with Argon2id/scrypt/bcrypt for passwords, or SHA-256/SHA-3 for integrity digests.',
    vulnerable: `digest = hashlib.md5(password.encode()).hexdigest()`,
    safe: `import hashlib, os\nsalt = os.urandom(16)\ndigest = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)`,
    checklist: [
      'For passwords, use Argon2id, scrypt or bcrypt with a unique per-user random salt.',
      'For non-security checksums/ETags, pass usedforsecurity=False explicitly.',
    ],
  },
  'regex-injection': {
    summary: 'Escape user input with re.escape() if searching for literal text, or use plain substring matching instead of compiling untrusted regex patterns.',
    vulnerable: `re.search(request.args["pattern"], text)`,
    safe: `re.search(re.escape(request.args["pattern"]), text)  # or plain: needle in text`,
    checklist: [
      'Prefer str.__contains__ / str.find when regex syntax is not actually required.',
      'If regex patterns must be user-supplied, enforce length limits and use a linear-time engine like google-re2.',
    ],
  },
  'open-redirect': {
    summary: 'Allow only relative paths on your own site (starting with a single "/" and no netloc or backslash) or validate against an explicit host allowlist.',
    vulnerable: `return redirect(request.args.get("next", "/"))`,
    safe: `target = request.args.get("next", "/")\nparsed = urlsplit(target)\nif parsed.scheme or parsed.netloc or target.startswith(("//", "/\\\\")):\n    target = "/"\nreturn redirect(target)`,
    checklist: [
      'Reject protocol-relative URLs (//evil.com), backslash variants (/\\evil.com) and script schemes (javascript:).',
      'Prefer redirecting to named route keys looked up in a server-side map.',
    ],
  },
  'reflected-xss': {
    summary: 'Escape all untrusted values before embedding them in HTML using your template engine auto-escaping or markupsafe.escape().',
    vulnerable: `return f"<h1>Hello {request.args['name']}</h1>"`,
    safe: `from markupsafe import escape\nreturn f"<h1>Hello {escape(request.args['name'])}</h1>"`,
    checklist: [
      'Render HTML through Jinja2/Django templates with autoescape enabled rather than string concatenation.',
      'Quote all HTML attributes and avoid inserting untrusted values into inline <script> or event handlers.',
      'Deploy a strict Content-Security-Policy header as defense-in-depth.',
    ],
  },
  'insecure-cookie': {
    summary: 'Set HttpOnly, SameSite (Lax or Strict) and Secure (over HTTPS) on session and authentication cookies.',
    vulnerable: `response.set_cookie("session_id", token)`,
    safe: `response.set_cookie("session_id", token, httponly=True, secure=True, samesite="Lax")`,
    checklist: [
      'Enable HttpOnly on session/auth cookies so JavaScript cannot read them via document.cookie.',
      'Set SameSite="Lax" or "Strict" to defend against CSRF.',
      'Set Secure=True whenever traffic is served over HTTPS.',
    ],
  },
  'cors-misconfiguration': {
    summary: 'Never reflect arbitrary Origin headers or trust "null" alongside Access-Control-Allow-Credentials: true. Match origins against an explicit server-side allowlist.',
    vulnerable: `origin = request.headers.get("Origin", "")
resp.headers["Access-Control-Allow-Origin"] = origin
resp.headers["Access-Control-Allow-Credentials"] = "true"`,
    safe: `ALLOWED_ORIGINS = {"https://app.example.com"}
origin = request.headers.get("Origin", "")
if origin in ALLOWED_ORIGINS:
    resp.headers["Access-Control-Allow-Origin"] = origin
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    resp.headers["Vary"] = "Origin"`,
    checklist: [
      'Validate the request Origin against an exact allowlist of trusted origins (never prefix/substring checks).',
      'Never reflect Origin: null or pair wildcard "*" with Access-Control-Allow-Credentials: true.',
      'Always include Vary: Origin whenever Access-Control-Allow-Origin varies per request.',
    ],
  },
  'insecure-jwt': {
    summary: 'Always verify JWT signatures using an explicit algorithm allowlist and a high-entropy secret or asymmetric public key. Reject alg: "none", unsigned tokens, and untrusted jwk/jku/kid headers.',
    vulnerable: `payload = jwt.decode(token, options={"verify_signature": False})
# or: jwt.decode(token, "secret", algorithms=["HS256"])`,
    safe: `import os, jwt
payload = jwt.decode(
    token,
    os.environ["JWT_PUBLIC_KEY"],
    algorithms=["RS256"],  # explicit allowlist, never "none"
    options={"require": ["exp", "sub"]},
)`,
    checklist: [
      'Always pass an explicit algorithms=[...] allowlist (e.g. ["RS256"] or ["HS256"]) and never disable signature verification.',
      'Use at least 256 bits of cryptographic randomness for HMAC secrets (rotate out defaults like "secret" or "your-256-bit-secret").',
      'Never load verification keys dynamically from untrusted jwk, jku, x5u, or unvalidated kid headers.',
    ],
  },
}
