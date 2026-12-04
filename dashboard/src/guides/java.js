// How to fix each rule in Java (and the other JVM languages): what to do, the vulnerable code next
// to its safe version, and a checklist.
export default {
  'sql-injection': {
    summary: 'Use a PreparedStatement with ? placeholders (or bound parameters in JdbcTemplate and JPA) instead of concatenating request values into SQL.',
    vulnerable: `Statement st = conn.createStatement();
ResultSet rs = st.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");`,
    safe: `PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
ps.setString(1, name);
ResultSet rs = ps.executeQuery();`,
    checklist: [
      'Bind every user value: setString and the other setters, JdbcTemplate arguments, or JPA setParameter.',
      'Never concatenate into JPQL, HQL or native queries (createQuery, createNativeQuery) either.',
      'For dynamic identifiers (ORDER BY columns, table names), validate against an explicit allowlist.',
    ],
  },
  'nosql-injection': {
    summary: 'Build MongoDB queries with Filters (or Spring Data Criteria) and typed values, never by parsing JSON put together from request input, and keep input out of $where.',
    vulnerable: `Document query = Document.parse("{user: '" + user + "', password: '" + password + "'}");
Document found = users.find(query).first();`,
    safe: `Document found = users.find(Filters.and(
    Filters.eq("user", user),
    Filters.eq("password", password))).first();`,
    checklist: [
      'Bind request bodies to DTOs with String fields, so a JSON object cannot stand in for a value.',
      'Never pass concatenated input to Document.parse, BasicQuery or a string @Query; use Filters, Criteria or ?0 parameters.',
      'Avoid $where and $function; use standard query operators.',
    ],
  },
  'ldap-injection': {
    summary: 'Pass values as filter arguments ({0}, {1}) to DirContext.search, which escapes them, or build the query with Spring LDAP; never concatenate input into a filter or a DN.',
    vulnerable: `NamingEnumeration<SearchResult> results = ctx.search(base,
    "(&(uid=" + user + ")(userPassword=" + pw + "))", controls);`,
    safe: `NamingEnumeration<SearchResult> results = ctx.search(base,
    "(&(uid={0})(userPassword={1}))", new Object[] { user, pw }, controls);`,
    checklist: [
      'Use filter arguments, or Spring LDAP query().where("uid").is(user), which escape for you.',
      'Build DNs with LdapNameBuilder or Rdn.escapeValue, not string concatenation.',
      'Reject wildcards (*) where an exact match is expected.',
    ],
  },
  'command-injection': {
    summary: 'Never run request input through a shell (sh -c, cmd /c). Start the program with ProcessBuilder, a fixed executable and one argument per element.',
    vulnerable: 'Process p = Runtime.getRuntime().exec(new String[] { "sh", "-c", "ping -c 1 " + host });',
    safe: 'Process p = new ProcessBuilder("/sbin/ping", "-c", "1", "--", host).start();',
    checklist: [
      'Prefer Java APIs (java.net, java.nio.file) over spawning external programs.',
      'Pass each argument as its own element; never build a command line for sh -c or cmd.exe /c.',
      'Validate the input format (an IP or hostname allowlist) before passing it to any program.',
    ],
  },
  'argument-injection': {
    summary: 'Separate options from positional arguments with "--", and reject request values that start with "-", when they become arguments of a program.',
    vulnerable: 'new ProcessBuilder("tar", "-czf", "out.tgz", file).start();',
    safe: `if (file.startsWith("-")) {
    throw new IllegalArgumentException("invalid file name");
}
new ProcessBuilder("tar", "-czf", "out.tgz", "--", file).start();`,
    checklist: [
      'Insert "--" before untrusted positional arguments for POSIX-compliant tools.',
      'Reject a leading "-", or validate against a strict allowlist of permitted values.',
    ],
  },
  'path-traversal': {
    summary: 'Resolve the path against a fixed base directory, normalize it, and check it still starts with the base before opening the file.',
    vulnerable: 'byte[] data = Files.readAllBytes(Path.of(UPLOAD_DIR, name));',
    safe: `Path base = Path.of(UPLOAD_DIR).toRealPath();
Path target = base.resolve(name).normalize();
if (!target.startsWith(base)) {
    throw new AccessDeniedException(name);
}
byte[] data = Files.readAllBytes(target);`,
    checklist: [
      'Never rely on string filters such as removing "../".',
      'Compare Path objects with startsWith after normalize() (toRealPath() also follows symlinks), not strings.',
      'Where possible, map user-supplied IDs to server-controlled file names instead of accepting raw paths.',
    ],
  },
  ssrf: {
    summary: 'Parse the URL and check its scheme and host against an allowlist before fetching it, and do not follow redirects you have not checked.',
    vulnerable: 'HttpResponse<String> res = client.send(HttpRequest.newBuilder(URI.create(url)).build(), BodyHandlers.ofString());',
    safe: `URI uri = URI.create(url);
if (!"https".equals(uri.getScheme()) || !ALLOWED_HOSTS.contains(uri.getHost())) {
    throw new IllegalArgumentException("host not allowed");
}
HttpClient client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
HttpResponse<String> res = client.send(HttpRequest.newBuilder(uri).build(), BodyHandlers.ofString());`,
    checklist: [
      'Allow only https (or http); java.net.URL also opens file: and jar: URLs.',
      'Use a strict host allowlist, or resolve DNS and reject private, loopback, link-local and metadata addresses (InetAddress.isSiteLocalAddress, isLoopbackAddress, isLinkLocalAddress).',
      'Keep redirects off (HttpClient.Redirect.NEVER, or check each hop), so an allowed URL cannot redirect to 169.254.169.254 or 127.0.0.1.',
    ],
  },
  'code-injection': {
    summary: 'Never evaluate request input as code or as an expression (ScriptEngine.eval, GroovyShell, SpEL, OGNL, MVEL). Evaluate fixed expressions, or limit what they can reach.',
    vulnerable: `ExpressionParser parser = new SpelExpressionParser();
Object result = parser.parseExpression(expr).getValue();`,
    safe: `ExpressionParser parser = new SpelExpressionParser();
EvaluationContext context = SimpleEvaluationContext.forReadOnlyDataBinding().build();
Object result = parser.parseExpression(expr).getValue(context);  // no T(), no new, no beans`,
    checklist: [
      'Remove ScriptEngine.eval, GroovyShell and expression parsing on any user-influenced string.',
      'If SpEL must read input, evaluate it with SimpleEvaluationContext, never StandardEvaluationContext.',
      'For formulas or rules, use a parser limited to explicit operators.',
    ],
  },
  ssti: {
    summary: 'Never build template source from request input. Load a fixed template and pass the values in through the data model, with auto-escaping on.',
    vulnerable: `Template t = new Template("greeting", "Hello " + name, cfg);
t.process(Map.of(), out);`,
    safe: `Template t = cfg.getTemplate("greeting.ftlh");  // Hello \${name}
t.process(Map.of("name", name), out);`,
    checklist: [
      'Load templates from files (Thymeleaf, FreeMarker .ftlh, Pebble) with auto-escaping on, never from strings built with input.',
      'Always pass dynamic values in the data model, never inside the template source.',
      'In FreeMarker, set new_builtin_class_resolver to TemplateClassResolver.ALLOWS_NOTHING_RESOLVER, so ?new cannot create classes.',
    ],
  },
  'insecure-deserialization': {
    summary: 'Never read untrusted bytes with ObjectInputStream (or XMLDecoder, or XStream without an allowlist). Map the data onto a fixed class with a JSON library instead.',
    vulnerable: `ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(token)));
Session session = (Session) in.readObject();`,
    safe: 'Session session = new ObjectMapper().readValue(Base64.getDecoder().decode(token), Session.class);',
    checklist: [
      'Use JSON (Jackson, Gson) onto concrete classes; never turn on Jackson default typing (activateDefaultTyping, @JsonTypeInfo with Id.CLASS) for untrusted data.',
      'If ObjectInputStream cannot go, set an ObjectInputFilter (JEP 290) that allows only the expected classes.',
      'Sign state that lives on the client, and verify the signature before reading it.',
    ],
  },
  xxe: {
    summary: 'Disallow DOCTYPE declarations (or at least external entities) on every XML parser factory before it parses untrusted XML.',
    vulnerable: `DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
Document doc = dbf.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));`,
    safe: `DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setXIncludeAware(false);
dbf.setExpandEntityReferences(false);
Document doc = dbf.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));`,
    checklist: [
      'Set disallow-doctype-decl on DocumentBuilderFactory, SAXParserFactory and XMLReader; for StAX, set XMLInputFactory.SUPPORT_DTD to false.',
      'For TransformerFactory and SchemaFactory, set XMLConstants.ACCESS_EXTERNAL_DTD, and ACCESS_EXTERNAL_STYLESHEET or ACCESS_EXTERNAL_SCHEMA, to "".',
      'With JAXB, Jackson XML or another library, configure the parser underneath it the same way.',
    ],
  },
  'weak-hash': {
    summary: 'Replace MD5 and SHA-1 with bcrypt, scrypt or Argon2id for passwords, or SHA-256 for integrity digests.',
    vulnerable: 'byte[] digest = MessageDigest.getInstance("MD5").digest(password.getBytes(StandardCharsets.UTF_8));',
    safe: `PasswordEncoder encoder = new BCryptPasswordEncoder();  // or Argon2PasswordEncoder
String hash = encoder.encode(password);`,
    checklist: [
      'For passwords, use bcrypt, scrypt or Argon2id (a Spring Security PasswordEncoder), with a unique salt per user.',
      'Compare digests with MessageDigest.isEqual, not Arrays.equals.',
      'For integrity checks, use SHA-256 or stronger.',
    ],
  },
  'regex-injection': {
    summary: 'Quote request input with Pattern.quote before it goes into a regular expression, or use contains instead of a pattern.',
    vulnerable: 'boolean found = Pattern.compile(pattern).matcher(text).find();',
    safe: 'boolean found = Pattern.compile(Pattern.quote(pattern)).matcher(text).find();  // or text.contains(pattern)',
    checklist: [
      'Prefer String.contains or indexOf when you do not need pattern syntax.',
      'String.matches, replaceAll and split take a regular expression too: quote input there, or use replace for literal text.',
      'If users must supply patterns, cap their length and use a linear-time engine such as RE2/J.',
    ],
  },
  'open-redirect': {
    summary: 'Redirect only to paths on your own site (a single leading "/", no "//" or "/\\"), or check the host against an explicit allowlist.',
    vulnerable: 'response.sendRedirect(request.getParameter("next"));',
    safe: `String next = request.getParameter("next");
boolean local = next != null && next.startsWith("/") && !next.startsWith("//") && !next.startsWith("/\\\\");
response.sendRedirect(local ? next : "/");`,
    checklist: [
      'Reject protocol-relative URLs (//evil.com), backslash variants (/\\evil.com) and script schemes (javascript:).',
      'Prefer redirecting to named routes looked up in a server-side map.',
    ],
  },
  'reflected-xss': {
    summary: 'Escape untrusted values before they go into HTML: render through templates that escape by default, or encode them yourself.',
    vulnerable: 'response.getWriter().write("<h1>Hello " + request.getParameter("name") + "</h1>");',
    safe: `String name = Encode.forHtml(request.getParameter("name"));  // OWASP Java Encoder
response.getWriter().write("<h1>Hello " + name + "</h1>");`,
    checklist: [
      'Render HTML through templates that escape by default (Thymeleaf th:text, JSP <c:out>, FreeMarker .ftlh), not string concatenation.',
      'Quote every HTML attribute, and never put untrusted values in inline <script> or event handlers.',
      'Send a strict Content-Security-Policy header as defense in depth.',
    ],
  },
  'insecure-cookie': {
    summary: 'Set HttpOnly, SameSite (Lax or Strict) and Secure (over HTTPS) on session and authentication cookies.',
    vulnerable: 'response.addCookie(new Cookie("session_id", token));',
    safe: `ResponseCookie cookie = ResponseCookie.from("session_id", token)
    .httpOnly(true).secure(true).sameSite("Lax").path("/").build();
response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());`,
    checklist: [
      'Turn on HttpOnly for session and auth cookies, so document.cookie cannot read them.',
      'Set SameSite to Lax or Strict against CSRF; on Servlet 6, cookie.setAttribute("SameSite", "Lax").',
      'Set Secure whenever the site is served over HTTPS; in Spring Boot, server.servlet.session.cookie.* sets all three on the session cookie.',
    ],
  },
  'cors-misconfiguration': {
    summary: 'Never echo the request Origin header or allow "null" alongside Access-Control-Allow-Credentials: true. Configure an explicit allowlist of trusted origins.',
    vulnerable: `response.setHeader("Access-Control-Allow-Origin", request.getHeader("Origin"));
response.setHeader("Access-Control-Allow-Credentials", "true");`,
    safe: `CorsConfiguration config = new CorsConfiguration();
config.setAllowedOrigins(List.of("https://app.example.com"));
config.setAllowCredentials(true);`,
    checklist: [
      'Use setAllowedOrigins(...) with exact origins instead of reflecting Origin or matching arbitrary patterns.',
      'Never trust "null" or combine "*" with allowCredentials(true).',
      'Include Vary: Origin whenever Access-Control-Allow-Origin depends on the request.',
    ],
  },
  'insecure-jwt': {
    summary: 'Always parse JWTs with parseSignedClaims() using a pinned verification key and algorithm; reject unsigned tokens, weak secrets, and attacker-controlled key headers.',
    vulnerable: `// Vulnerable: parseUnsecuredClaims() or weak hardcoded secret
Claims claims = Jwts.parser().build().parseUnsecuredClaims(token).getPayload();`,
    safe: `SecretKey key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(System.getenv("JWT_SECRET_B64")));
Claims claims = Jwts.parser().verifyWith(key).build().parseSignedClaims(token).getPayload();`,
    checklist: [
      'Always call parseSignedClaims() / JWTVerifier.verify() with an explicit algorithm and trusted key.',
      'Generate at least a 256-bit random HMAC key (or asymmetric RS256/ES256 keypair) via a secret manager.',
      'Reject tokens with jwk/jku/x5u headers and validate kid against a fixed key registry.',
    ],
  },
}
