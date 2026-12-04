// How to fix each rule in Node.js (JavaScript and TypeScript): what to do, the vulnerable code next
// to its safe version, and a checklist. Prototype pollution is a rule of its own here.
export default {
  'sql-injection': {
    summary: 'Use parameterized queries: pass request values as bind parameters ($1 in pg, ? in mysql2 and sqlite3) instead of building SQL with template literals or +.',
    vulnerable: "const { rows } = await pool.query(`SELECT * FROM users WHERE name = '${req.query.name}'`)",
    safe: "const { rows } = await pool.query('SELECT * FROM users WHERE name = $1', [req.query.name])  // ? in mysql2 and sqlite3",
    checklist: [
      'Pass user values only as bind parameters, or through a query builder or ORM (Knex, Prisma, Sequelize).',
      'For dynamic identifiers (ORDER BY columns, table names), validate against an explicit allowlist.',
      'Never interpolate into raw queries (sequelize.query, knex.raw, Prisma $queryRawUnsafe); the tagged Prisma $queryRaw binds for you.',
    ],
  },
  'nosql-injection': {
    summary: 'Coerce request values to the types you expect before they reach a MongoDB query, so an object like {"$ne": null} cannot stand in for a string, and never let input reach $where or $function.',
    vulnerable: 'const user = await users.findOne({ user: req.body.user, password: req.body.password })',
    safe: 'const user = await users.findOne({ user: String(req.body.user), password: String(req.body.password) })',
    checklist: [
      'Validate request bodies with a schema (zod, Joi, express-validator), so a string field cannot arrive as an object.',
      'Strip keys that start with "$" or contain "." (express-mongo-sanitize), or turn on Mongoose sanitizeFilter.',
      'Avoid $where and $function; use standard query and aggregation operators.',
    ],
  },
  'ldap-injection': {
    summary: 'Escape every value that goes into an LDAP filter (RFC 4515) or a DN (RFC 4514), so input cannot add wildcards, operators or clauses.',
    vulnerable: "client.search(base, { filter: `(&(uid=${user})(userPassword=${pw}))` }, onResult)",
    safe: `const escapeFilter = (value) =>  // RFC 4515: \\ * ( ) NUL become \\5c \\2a \\28 \\29 \\00
  String(value).replace(/[\\\\*()\\0]/g, (c) => '\\\\' + c.charCodeAt(0).toString(16).padStart(2, '0'))
client.search(base, { filter: \`(&(uid=\${escapeFilter(user)})(userPassword=\${escapeFilter(pw)}))\` }, onResult)`,
    checklist: [
      'Escape filter values and DN values each with their own rules: they escape different characters.',
      'Reject wildcards (*) where an exact match is expected.',
      'Validate usernames against a strict character allowlist where possible.',
    ],
  },
  'command-injection': {
    summary: 'Never pass request input to child_process.exec or a shell. Run the program with execFile or spawn, a fixed executable and an array of arguments, without shell: true.',
    vulnerable: `const { exec } = require('node:child_process')
exec(\`ping -c 1 \${req.query.host}\`, onDone)`,
    safe: `const { execFile } = require('node:child_process')
execFile('/sbin/ping', ['-c', '1', '--', String(req.query.host)], onDone)`,
    checklist: [
      'Prefer Node.js APIs (fs, dns, net) over spawning external programs.',
      'Use execFile or spawn with an array of arguments; never exec, execSync or shell: true with request input.',
      'Validate the input format (an IP or hostname allowlist) before passing it to any program.',
    ],
  },
  'argument-injection': {
    summary: 'Separate options from positional arguments with "--", and reject request values that start with "-", when they become arguments of a program.',
    vulnerable: "execFile('tar', ['-czf', 'out.tgz', req.query.file], onDone)",
    safe: `const file = String(req.query.file)
if (file.startsWith('-')) return res.status(400).send('invalid file name')
execFile('tar', ['-czf', 'out.tgz', '--', file], onDone)`,
    checklist: [
      'Insert "--" before untrusted positional arguments for POSIX-compliant tools.',
      'Reject a leading "-", or validate against a strict allowlist of permitted values.',
    ],
  },
  'path-traversal': {
    summary: 'Resolve the path against a fixed base directory and check it stays inside before reading or sending the file. In Express, res.sendFile with a root option does it for you.',
    vulnerable: 'const data = await fs.promises.readFile(path.join(UPLOAD_DIR, req.query.name))',
    safe: `const base = path.resolve(UPLOAD_DIR)
const target = path.resolve(base, String(req.query.name))
if (!target.startsWith(base + path.sep)) return res.sendStatus(403)
const data = await fs.promises.readFile(target)`,
    checklist: [
      'Never rely on string filters such as removing "../".',
      'Use res.sendFile(name, { root: UPLOAD_DIR }), or path.resolve and a startsWith(base + path.sep) check; fs.realpath also follows symlinks.',
      'Where possible, map user-supplied IDs to server-controlled file names instead of accepting raw paths.',
    ],
  },
  ssrf: {
    summary: 'Parse the URL and check its scheme and host against an allowlist before fetching it, and do not follow redirects you have not checked.',
    vulnerable: 'const response = await fetch(req.query.url)',
    safe: `const url = new URL(String(req.query.url))
if (url.protocol !== 'https:' || !ALLOWED_HOSTS.has(url.hostname)) return res.sendStatus(400)
const response = await fetch(url, { redirect: 'error' })`,
    checklist: [
      'Allow only https (or http); never file:, gopher: or ftp:.',
      'Use a strict host allowlist, or resolve DNS and reject private, loopback, link-local and metadata addresses before connecting.',
      'Set redirect: "error" (or "manual", and check each hop), so an allowed URL cannot redirect to 169.254.169.254 or 127.0.0.1.',
    ],
  },
  'code-injection': {
    summary: 'Never pass request input to eval, new Function, vm.runInNewContext or a string setTimeout. Parse data with JSON.parse, and expressions with a dedicated parser.',
    vulnerable: 'const result = eval(req.query.expr)',
    safe: 'const result = JSON.parse(req.query.expr)  // data only, never code',
    checklist: [
      'Remove eval, new Function and string arguments to setTimeout or setInterval on any user-influenced value.',
      'Do not use the vm module as a sandbox: it is not a security boundary.',
      'For formulas or rules, use a parser limited to explicit operators.',
    ],
  },
  ssti: {
    summary: 'Never build template source from request input. Render a fixed template and pass the values in as data, with escaping on.',
    vulnerable: "const html = ejs.render('<h1>Hello ' + req.query.name + '</h1>')",
    safe: "const html = ejs.render('<h1>Hello <%= name %></h1>', { name: req.query.name })  // or res.render('hello', { name })",
    checklist: [
      'Keep templates in files rendered with res.render, with escaping on (<%= %> in EJS, {{ }} in Handlebars and Nunjucks).',
      'Always pass dynamic values in the data object, never inside the template source.',
    ],
  },
  'insecure-deserialization': {
    summary: 'Never deserialize untrusted data with libraries that can revive functions or classes (node-serialize, serialize-to-js). Parse it with JSON.parse and validate the result.',
    vulnerable: `const serialize = require('node-serialize')
const session = serialize.unserialize(Buffer.from(req.cookies.session, 'base64').toString())`,
    safe: `const session = JSON.parse(Buffer.from(req.cookies.session, 'base64').toString())
// then check its shape with a schema (zod, Joi) before using it`,
    checklist: [
      'Use JSON for client-supplied data, and validate its shape with a schema.',
      'Sign state that lives on the client (a signed cookie, or a JWT checked with a fixed algorithm).',
      'Watch for prototype pollution when merging parsed objects into existing ones.',
    ],
  },
  xxe: {
    summary: 'Parse XML with entity substitution, DTD loading and network access off. Most pure-JavaScript parsers (fast-xml-parser, sax) never resolve external entities.',
    vulnerable: 'const doc = libxmljs.parseXml(req.body, { noent: true })',
    safe: 'const doc = libxmljs.parseXml(req.body, { noent: false, dtdload: false, nonet: true })',
    checklist: [
      'In libxmljs, keep noent and dtdload off for untrusted XML, and turn nonet on.',
      'Prefer parsers that never resolve external entities, such as fast-xml-parser or sax.',
      'Limit the size of XML bodies, against entity expansion (billion laughs).',
    ],
  },
  'weak-hash': {
    summary: 'Replace MD5 and SHA-1 with scrypt, Argon2id or bcrypt for passwords, or SHA-256 for integrity digests.',
    vulnerable: "const digest = crypto.createHash('md5').update(password).digest('hex')",
    safe: `const salt = crypto.randomBytes(16)
const digest = crypto.scryptSync(password, salt, 64)  // store the salt with it; or argon2 / bcrypt`,
    checklist: [
      'For passwords, use scrypt (built into node:crypto), Argon2id or bcrypt, with a unique random salt per user.',
      'Compare digests with crypto.timingSafeEqual, not ===.',
      'For integrity checks, use SHA-256 or stronger.',
    ],
  },
  'regex-injection': {
    summary: 'Escape request input before it goes into a RegExp when you search for literal text, or use includes instead of a pattern.',
    vulnerable: 'const found = new RegExp(req.query.pattern).test(text)',
    safe: `const escapeRegExp = (s) => s.replace(/[.*+?^\${}()|[\\]\\\\]/g, '\\\\$&')  // RegExp.escape on Node.js 24+
const found = new RegExp(escapeRegExp(String(req.query.pattern))).test(text)  // or text.includes(needle)`,
    checklist: [
      'Prefer includes or indexOf when you do not need pattern syntax.',
      'If users must supply patterns, cap their length and run them with a linear-time engine such as re2.',
    ],
  },
  'open-redirect': {
    summary: 'Redirect only to paths on your own site (a single leading "/", no "//" or "/\\"), or check the host against an explicit allowlist.',
    vulnerable: "res.redirect(req.query.next || '/')",
    safe: `const next = String(req.query.next || '/')
const local = next.startsWith('/') && !next.startsWith('//') && !next.startsWith('/\\\\')
res.redirect(local ? next : '/')`,
    checklist: [
      'Reject protocol-relative URLs (//evil.com), backslash variants (/\\evil.com) and script schemes (javascript:).',
      'Prefer redirecting to named routes looked up in a server-side map.',
    ],
  },
  'reflected-xss': {
    summary: 'Escape untrusted values before they go into HTML: render through a template engine with escaping on, or escape them yourself.',
    vulnerable: "res.send(`<h1>Hello ${req.query.name}</h1>`)",
    safe: `const escapeHtml = require('escape-html')
res.send(\`<h1>Hello \${escapeHtml(req.query.name)}</h1>\`)  // or res.render('hello', { name })`,
    checklist: [
      'Render HTML through templates that escape (EJS <%= %>, Handlebars {{ }}, Pug #{}); in React, avoid dangerouslySetInnerHTML.',
      'Quote every HTML attribute, and never put untrusted values in inline <script> or event handlers.',
      'Send a strict Content-Security-Policy header (helmet) as defense in depth.',
    ],
  },
  'insecure-cookie': {
    summary: 'Set HttpOnly, SameSite (Lax or Strict) and Secure (over HTTPS) on session and authentication cookies.',
    vulnerable: "res.cookie('session_id', token)",
    safe: "res.cookie('session_id', token, { httpOnly: true, secure: true, sameSite: 'lax' })",
    checklist: [
      'Turn on httpOnly for session and auth cookies, so document.cookie cannot read them.',
      'Set sameSite to "lax" or "strict" against CSRF.',
      'Set secure whenever the site is served over HTTPS; behind a proxy, express-session also needs app.set("trust proxy", 1).',
    ],
  },
  'prototype-pollution': {
    summary: 'Never copy request input into objects key by key without filtering: a key like __proto__ or constructor changes every object in the app. Copy only the fields you expect.',
    vulnerable: `function merge(target, source) {  // copies every key, __proto__ included
  for (const key of Object.keys(source)) {
    const value = source[key]
    target[key] = value && typeof value === 'object' ? merge(target[key] ?? {}, value) : value
  }
  return target
}
merge(settings, req.body)`,
    safe: `const { theme, language } = req.body  // only the fields you expect
settings.theme = String(theme ?? settings.theme)
settings.language = String(language ?? settings.language)`,
    checklist: [
      'Validate request bodies with a schema (zod, Joi) that drops unknown keys before any merge.',
      'In merge, set and clone helpers, skip __proto__, constructor and prototype; key dictionaries with a Map or Object.create(null).',
      'Run Node.js with --disable-proto=delete, and keep lodash and other merge libraries up to date.',
    ],
  },
  'cors-misconfiguration': {
    summary: 'Never reflect untrusted Origin headers or trust "null" with credentials: true. Restrict CORS to an explicit allowlist of trusted origins.',
    vulnerable: `app.use(cors({ origin: true, credentials: true })) // reflects any Origin!`,
    safe: `const ALLOWED = new Set(['https://app.example.com'])
app.use(cors({
  origin: (origin, cb) => cb(null, Boolean(origin && ALLOWED.has(origin))),
  credentials: true,
}))`,
    checklist: [
      'Use an exact Set/allowlist of trusted origins instead of origin: true or regex prefix matching.',
      'Never allow Origin: null or pair Access-Control-Allow-Origin: * with credentials: true.',
      'Always send Vary: Origin when returning dynamic Access-Control-Allow-Origin headers.',
    ],
  },
  'insecure-jwt': {
    summary: 'Always verify JWT signatures with jwt.verify() and an explicit algorithms allowlist; never trust jwt.decode() for authentication or weak HMAC secrets.',
    vulnerable: `const claims = jwt.decode(token) // skips signature verification!
// or: jwt.verify(token, 'secret')`,
    safe: `const claims = jwt.verify(token, process.env.JWT_SECRET, {
  algorithms: ['HS256'], // explicit allowlist; rejects alg: "none"
})`,
    checklist: [
      'Use jwt.verify() with an explicit algorithms array (never jwt.decode() for auth decisions).',
      'Store a high-entropy 32+ byte secret (or RS256/ES256 keypair) in environment secrets.',
      'Ignore untrusted jwk, jku, x5u headers and map kid only through an in-memory allowlist.',
    ],
  },
}
