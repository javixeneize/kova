package io.kova.agent.sinks;

import io.kova.agent.RuntimeEngine;
import io.kova.agent.context.RequestContext;
import io.kova.agent.context.Source;
import io.kova.agent.detection.DeserializeDetector;
import io.kova.agent.detection.LdapDetector;
import io.kova.agent.detection.NoSqlDetector;
import io.kova.agent.detection.PathDetector;
import io.kova.agent.detection.RegexDetector;
import io.kova.agent.detection.ShellDetector;
import io.kova.agent.detection.SqlDetector;
import io.kova.agent.detection.TemplateDetector;
import io.kova.agent.detection.UrlDetector;
import io.kova.agent.detection.XmlDetector;
import io.kova.agent.frames.FrameAttribution;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.function.Predicate;
import java.util.function.ToIntFunction;

/**
 * Core sink analysis functions matching iast_agent/sinks/__init__.py across all 16 OWASP rules.
 */
public final class SinkAnalyzer {
    public static final String LDAP_FILTER_ESCAPED = "ldap filter escaped values";
    public static final String LDAP_DN_ESCAPED = "ldap dn escaped values";
    public static final String ACTIVE_FETCH_SOURCE = "_activeFetchSource";

    private static final Set<String> SHELL_NAMES = Set.of(
            "sh", "bash", "dash", "zsh", "ash", "ksh", "csh", "tcsh",
            "cmd", "cmd.exe", "powershell", "pwsh"
    );
    private static final Set<String> SHELL_FLAGS = Set.of("-c", "/c", "-command");
    private static final Map<String, String> WEAK_HASHES = Map.of("md5", "MD5", "sha1", "SHA-1");

    private SinkAnalyzer() {}

    private static final class RuleSpec {
        final String rule;
        final int cwe;
        final String kind;
        final String confidence;
        final String message;

        RuleSpec(String rule, int cwe, String kind, String confidence, String message) {
            this.rule = rule;
            this.cwe = cwe;
            this.kind = kind;
            this.confidence = confidence;
            this.message = message;
        }
    }

    private static final Map<String, RuleSpec> SQL_TABLE = Map.of(
            SqlDetector.STRUCTURE, new RuleSpec("sql-injection", 89, "exploit", "high", "Request input changed the structure of an SQL query"),
            SqlDetector.LITERAL, new RuleSpec("sql-injection", 89, "vulnerable", "medium", "Request input was concatenated into an SQL query"),
            SqlDetector.NUMBER, new RuleSpec("sql-injection", 89, "vulnerable", "medium", "Request input was concatenated into an SQL query as a number"),
            SqlDetector.IDENTIFIER, new RuleSpec("sql-injection", 89, "vulnerable", "low", "Request input was used as an SQL name or keyword")
    );

    private static final Map<String, RuleSpec> SHELL_TABLE = Map.of(
            ShellDetector.STRUCTURE, new RuleSpec("command-injection", 78, "exploit", "high", "Request input changed the structure of a shell command"),
            ShellDetector.EXECUTABLE, new RuleSpec("command-injection", 78, "vulnerable", "high", "Request input chose the program to run"),
            ShellDetector.WORD, new RuleSpec("command-injection", 78, "vulnerable", "medium", "Request input was concatenated into a shell command"),
            ShellDetector.ARGUMENT, new RuleSpec("argument-injection", 88, "vulnerable", "medium", "Request input with spaces was concatenated into a shell command, so it can add arguments"),
            ShellDetector.OPTION, new RuleSpec("argument-injection", 88, "exploit", "medium", "Request input starting with '-' reached a command as an option")
    );

    private static final Map<String, RuleSpec> PATH_TABLE = Map.of(
            PathDetector.TRAVERSAL, new RuleSpec("path-traversal", 22, "exploit", "high", "Request input climbed out of its folder in a file path"),
            PathDetector.ABSOLUTE, new RuleSpec("path-traversal", 22, "vulnerable", "high", "Request input chose the whole file path"),
            PathDetector.COMPONENT, new RuleSpec("path-traversal", 22, "vulnerable", "medium", "Request input chose a file or folder name")
    );

    private static final Map<String, RuleSpec> FETCH_TABLE = Map.of(
            UrlDetector.INTERNAL, new RuleSpec("ssrf", 918, "exploit", "high", "Request input pointed a server-side request at an internal address or an unsafe scheme"),
            UrlDetector.DESTINATION, new RuleSpec("ssrf", 918, "vulnerable", "medium", "Request input chose the host of a server-side request")
    );

    private static final Map<String, RuleSpec> TEMPLATE_TABLE = Map.of(
            TemplateDetector.SYNTAX, new RuleSpec("ssti", 1336, "exploit", "high", "Request input added syntax to a template or expression"),
            TemplateDetector.TEXT, new RuleSpec("ssti", 1336, "vulnerable", "medium", "Request input was concatenated into a template or expression")
    );

    private static final Map<String, RuleSpec> REGEX_TABLE = Map.of(
            RegexDetector.NESTED, new RuleSpec("regex-injection", 1333, "exploit", "high", "Request input with nested quantifiers was used as a regular expression"),
            RegexDetector.PATTERN, new RuleSpec("regex-injection", 1333, "vulnerable", "medium", "Request input was used as a regular expression")
    );

    private static final Map<String, RuleSpec> NOSQL_JS_TABLE = Map.of(
            SqlDetector.STRUCTURE, new RuleSpec("nosql-injection", 943, "exploit", "high", "Request input changed the JavaScript a MongoDB query runs"),
            SqlDetector.LITERAL, new RuleSpec("nosql-injection", 943, "vulnerable", "high", "Request input was put into the JavaScript a MongoDB query runs"),
            SqlDetector.NUMBER, new RuleSpec("nosql-injection", 943, "vulnerable", "medium", "Request input was put into the JavaScript a MongoDB query runs"),
            SqlDetector.IDENTIFIER, new RuleSpec("nosql-injection", 943, "vulnerable", "medium", "Request input chose a name in the JavaScript a MongoDB query runs")
    );

    private static final Map<String, RuleSpec> LDAP_FILTER_TABLE = Map.of(
            LdapDetector.STRUCTURE, new RuleSpec("ldap-injection", 90, "exploit", "high", "Request input changed the structure of an LDAP filter"),
            LdapDetector.WILDCARD, new RuleSpec("ldap-injection", 90, "exploit", "medium", "Request input added a wildcard to an LDAP filter"),
            LdapDetector.VALUE, new RuleSpec("ldap-injection", 90, "vulnerable", "high", "Request input was put into an LDAP filter without escaping"),
            LdapDetector.ATTRIBUTE, new RuleSpec("ldap-injection", 90, "vulnerable", "medium", "Request input chose an attribute of an LDAP filter")
    );

    private static final Map<String, RuleSpec> LDAP_DN_TABLE = Map.of(
            LdapDetector.STRUCTURE, new RuleSpec("ldap-injection", 90, "exploit", "high", "Request input changed the structure of an LDAP DN"),
            LdapDetector.VALUE, new RuleSpec("ldap-injection", 90, "vulnerable", "high", "Request input was put into an LDAP DN without escaping"),
            LdapDetector.ATTRIBUTE, new RuleSpec("ldap-injection", 90, "vulnerable", "medium", "Request input chose an attribute of an LDAP DN")
    );

    private static Map<String, Object> emitSpec(RequestContext ctx, RuleSpec spec, String sink, String sinkValue, Source source) {
        return RuntimeEngine.emit(ctx, spec.rule, spec.cwe, spec.kind, spec.confidence, spec.message, sink, sinkValue, source);
    }

    private static Map<String, Object> analyzeGeneric(RequestContext ctx, String text, String sink,
                                                      Map<String, RuleSpec> table,
                                                      BiFunction<String, String, String> classifyFn,
                                                      ToIntFunction<String> rankFn,
                                                      Predicate<String> hasMetaFn,
                                                      boolean requireApp) {
        if (ctx == null || text == null || text.isEmpty()) return null;
        int min = RuntimeEngine.config().minLength;
        String worstVerdict = null;
        Source worstSource = null;
        for (Source s : ctx.getSources()) {
            if (s.value == null || s.value.isEmpty() || !text.contains(s.value)) continue;
            if (s.value.length() < min && (hasMetaFn == null || !hasMetaFn.test(s.value))) continue;
            String v = classifyFn.apply(text, s.value);
            if (v != null && (worstVerdict == null || rankFn.applyAsInt(v) > rankFn.applyAsInt(worstVerdict))) {
                worstVerdict = v;
                worstSource = s;
            }
        }
        if (worstVerdict == null) return null;
        RuleSpec spec = table.get(worstVerdict);
        if (spec == null) return null;
        if (requireApp && !"exploit".equals(spec.kind)
                && !FrameAttribution.callerIsApp(RuntimeEngine.config().appPackages)) {
            return null;
        }
        return emitSpec(ctx, spec, sink, text, worstSource);
    }

    public static Map<String, Object> analyzeSql(RequestContext ctx, String statement, String sink, String dialect) {
        String d = (dialect == null || dialect.isEmpty()) ? SqlDetector.SQLITE : dialect;
        List<SqlDetector.Token> tokens = SqlDetector.tokenize(statement, d);
        int min = RuntimeEngine.config().minLength;
        return analyzeGeneric(ctx, statement, sink, SQL_TABLE,
                (text, val) -> (val.length() < min && !SqlDetector.isBroken(text, tokens))
                        ? null : SqlDetector.classify(text, val, tokens, d),
                SqlDetector::rank,
                val -> SqlDetector.hasMeta(val, d),
                false);
    }

    public static Map<String, Object> analyzeShell(RequestContext ctx, String command, String sink) {
        int min = RuntimeEngine.config().minLength;
        return analyzeGeneric(ctx, command, sink, SHELL_TABLE,
                (text, val) -> (val.length() < min && !ShellDetector.isBroken(text))
                        ? null : ShellDetector.classifyShell(text, val),
                ShellDetector::rank,
                ShellDetector::hasMeta,
                false);
    }

    public static Map<String, Object> analyzeArgv(RequestContext ctx, List<String> argv, String sink) {
        if (ctx == null || argv == null || argv.isEmpty()) return null;
        int min = RuntimeEngine.config().minLength;
        String worstVerdict = null;
        Source worstSource = null;
        for (Source s : ctx.getSources()) {
            if (s.value == null || s.value.isEmpty()) continue;
            if (s.value.length() < min && !s.value.startsWith("-")) continue;
            boolean present = false;
            for (String a : argv) {
                if (a != null && a.contains(s.value)) { present = true; break; }
            }
            if (!present) continue;
            String v = ShellDetector.classifyArgv(argv, s.value, Collections.emptySet());
            if (v != null && (worstVerdict == null || ShellDetector.rank(v) > ShellDetector.rank(worstVerdict))) {
                worstVerdict = v;
                worstSource = s;
            }
        }
        if (worstVerdict == null) return null;
        return emitSpec(ctx, SHELL_TABLE.get(worstVerdict), sink, String.join(" ", argv), worstSource);
    }

    public static Map<String, Object> checkArgvOrSubshell(RequestContext ctx, List<String> argv, String sink) {
        if (ctx == null || argv == null || argv.isEmpty() || argv.get(0) == null || argv.get(0).isEmpty()) return null;
        String exe = argv.get(0);
        int slash = Math.max(exe.lastIndexOf('/'), exe.lastIndexOf('\\'));
        String base = (slash >= 0 ? exe.substring(slash + 1) : exe).toLowerCase(Locale.ROOT);
        if (SHELL_NAMES.contains(base) && argv.size() >= 3) {
            for (int i = 1; i < argv.size() - 1; i++) {
                String flag = argv.get(i);
                if (flag != null && SHELL_FLAGS.contains(flag.toLowerCase(Locale.ROOT))) {
                    String cmd = argv.get(i + 1);
                    if (cmd != null && !cmd.isEmpty()) {
                        Map<String, Object> found = analyzeShell(ctx, cmd, sink + "(" + base + " " + flag + ")");
                        if (found != null) return found;
                        break;
                    }
                }
            }
        }
        return analyzeArgv(ctx, argv, sink);
    }

    public static Map<String, Object> analyzePath(RequestContext ctx, String filePath, String sink) {
        if (ctx == null || filePath == null || filePath.isEmpty()) return null;
        int min = RuntimeEngine.config().minLength;
        String worstVerdict = null;
        Source worstSource = null;
        for (Source s : ctx.getSources()) {
            if (s.value == null || s.value.isEmpty()) continue;
            boolean direct = filePath.contains(s.value) && (s.value.length() >= min || PathDetector.hasMeta(s.value));
            if (!direct && !PathDetector.hasDotdot(s.value)) continue;
            String v = PathDetector.classify(filePath, s.value);
            if (v != null && (worstVerdict == null || PathDetector.rank(v) > PathDetector.rank(worstVerdict))) {
                worstVerdict = v;
                worstSource = s;
            }
        }
        if (worstVerdict == null) return null;
        RuleSpec spec = PATH_TABLE.get(worstVerdict);
        if (!"exploit".equals(spec.kind) && !FrameAttribution.callerIsApp(RuntimeEngine.config().appPackages)) {
            return null;
        }
        return emitSpec(ctx, spec, sink, filePath, worstSource);
    }

    public static Map<String, Object> analyzeFetch(RequestContext ctx, String target, String sink) {
        return analyzeGeneric(ctx, target, sink, FETCH_TABLE,
                UrlDetector::classifyFetch, UrlDetector::rank, UrlDetector::hasMeta, false);
    }

    public static Source sourceForFetch(RequestContext ctx, String target) {
        if (ctx == null || target == null) return null;
        for (Source s : ctx.getSources()) {
            if (s.value != null && !s.value.isEmpty() && target.contains(s.value)
                    && UrlDetector.classifyFetch(target, s.value) != null) {
                return s;
            }
        }
        return null;
    }

    public static Map<String, Object> checkRedirectTarget(RequestContext ctx, String target, String sink) {
        if (ctx == null || target == null || target.isEmpty()) return null;
        Object raw = ctx.getNotes().get(ACTIVE_FETCH_SOURCE);
        if (!(raw instanceof Source)) return null;
        UrlDetector.Parts parts = UrlDetector.safeUrlSplit(target);
        if (parts == null) return null;
        if (!UrlDetector.WEB_SCHEMES.contains(parts.scheme) || UrlDetector.isInternal(parts.hostname)) {
            return emitSpec(ctx, FETCH_TABLE.get(UrlDetector.INTERNAL), sink, target, (Source) raw);
        }
        return null;
    }

    public static Map<String, Object> analyzeTemplate(RequestContext ctx, String source, String sink) {
        return analyzeGeneric(ctx, source, sink, TEMPLATE_TABLE,
                TemplateDetector::classify, TemplateDetector::rank, TemplateDetector::hasMeta, false);
    }

    public static Map<String, Object> analyzeSpel(RequestContext ctx, String expression, String sink) {
        return analyzeGeneric(ctx, expression, sink, TEMPLATE_TABLE,
                TemplateDetector::classifySpel, TemplateDetector::rank, TemplateDetector::hasSpelSyntax, false);
    }

    public static Map<String, Object> analyzeRegex(RequestContext ctx, String pattern, String sink) {
        return analyzeGeneric(ctx, pattern, sink, REGEX_TABLE,
                RegexDetector::classify, RegexDetector::rank, null, true);
    }

    public static Map<String, Object> analyzeMongo(RequestContext ctx, List<?> documents, String sink) {
        if (ctx == null || documents == null || documents.isEmpty()) return null;
        Map<String, Source> injected = new HashMap<>();
        Map<String, Source> injectedKeys = new HashMap<>();
        Map<String, Source> chosen = new HashMap<>();

        for (Source s : ctx.getSources()) {
            if (s.value == null || s.value.isEmpty()) continue;
            if (s.value.startsWith("$")) chosen.putIfAbsent(s.value, s);
            Object parsed = NoSqlDetector.parseOperators(s.value);
            if (parsed != null) {
                injected.putIfAbsent(NoSqlDetector.canonical(parsed), s);
                for (String opKey : NoSqlDetector.operatorKeys(parsed)) {
                    injectedKeys.putIfAbsent(opKey, s);
                }
            }
        }

        for (Object doc : documents) {
            if (doc == null) continue;
            String shown = NoSqlDetector.canonical(doc);
            if (!injected.isEmpty()) {
                for (Object node : NoSqlDetector.nodes(doc)) {
                    Source src = injected.get(NoSqlDetector.canonical(node));
                    if (src != null) {
                        return RuntimeEngine.emit(ctx, "nosql-injection", 943, "exploit", "high",
                                "Request input added query operators to a MongoDB query", sink, shown, src);
                    }
                }
            }
            for (String opKey : NoSqlDetector.operatorKeys(doc)) {
                if (chosen.containsKey(opKey)) {
                    return RuntimeEngine.emit(ctx, "nosql-injection", 943, "exploit", "high",
                            "Request input chose an operator of a MongoDB query", sink, shown, chosen.get(opKey));
                }
                if (injectedKeys.containsKey(opKey)) {
                    return RuntimeEngine.emit(ctx, "nosql-injection", 943, "exploit", "high",
                            "Request input added query operators to a MongoDB query", sink, shown, injectedKeys.get(opKey));
                }
            }
            for (String code : NoSqlDetector.javascript(doc)) {
                List<SqlDetector.Token> toks = SqlDetector.tokenize(code, SqlDetector.JAVASCRIPT);
                int min = RuntimeEngine.config().minLength;
                Map<String, Object> found = analyzeGeneric(ctx, code, sink, NOSQL_JS_TABLE,
                        (text, val) -> (val.length() < min && !SqlDetector.isBroken(text, toks))
                                ? null : SqlDetector.classify(text, val, toks, SqlDetector.JAVASCRIPT),
                        SqlDetector::rank,
                        val -> SqlDetector.hasMeta(val, SqlDetector.JAVASCRIPT),
                        false);
                if (found != null) return found;
            }
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> analyzeLdapFilter(RequestContext ctx, String filter, String sink) {
        if (ctx == null || filter == null || filter.isEmpty()) return null;
        List<LdapDetector.Token> tokens = LdapDetector.tokenizeFilter(filter);
        int min = RuntimeEngine.config().minLength;
        Set<String> escaped = ctx.getNotes().get(LDAP_FILTER_ESCAPED) instanceof Set<?>
                ? (Set<String>) ctx.getNotes().get(LDAP_FILTER_ESCAPED)
                : Collections.emptySet();
        return analyzeGeneric(ctx, filter, sink, LDAP_FILTER_TABLE,
                (text, val) -> {
                    if (escaped.contains(val)) return null;
                    if (val.length() < min && !val.contains("*") && !LdapDetector.isBrokenFilter(text)) return null;
                    return LdapDetector.classifyFilter(text, val, tokens);
                },
                LdapDetector::rank,
                LdapDetector::hasMeta,
                false);
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> analyzeLdapDn(RequestContext ctx, String dn, String sink) {
        if (ctx == null || dn == null || dn.isEmpty()) return null;
        List<LdapDetector.Token> tokens = LdapDetector.tokenizeDn(dn);
        int min = RuntimeEngine.config().minLength;
        Set<String> escaped = ctx.getNotes().get(LDAP_DN_ESCAPED) instanceof Set<?>
                ? (Set<String>) ctx.getNotes().get(LDAP_DN_ESCAPED)
                : Collections.emptySet();
        return analyzeGeneric(ctx, dn, sink, LDAP_DN_TABLE,
                (text, val) -> (escaped.contains(val) || val.length() < min)
                        ? null : LdapDetector.classifyDn(text, val, tokens),
                LdapDetector::rank,
                LdapDetector::hasMeta,
                false);
    }

    public static Map<String, Object> analyzeJndiLookup(RequestContext ctx, String name, String sink) {
        if (ctx == null || name == null || name.isEmpty()) return null;
        int min = RuntimeEngine.config().minLength;
        for (Source s : ctx.getSources()) {
            if (s.value == null || s.value.length() < min || !name.contains(s.value)) continue;
            if (LdapDetector.isRemoteJndiUri(name)) {
                return RuntimeEngine.emit(ctx, "ldap-injection", 90, "exploit", "high",
                        "Request input reached a JNDI lookup with a remote directory URI", sink, name, s);
            }
            return RuntimeEngine.emit(ctx, "ldap-injection", 90, "vulnerable", "high",
                    "Request input reached a JNDI lookup", sink, name, s);
        }
        return null;
    }

    public static Map<String, Object> analyzeXml(RequestContext ctx, String document, String sink) {
        if (ctx == null || document == null || !document.contains("<")) return null;
        String head = XmlDetector.stripProlog(document);
        if (!head.startsWith("<")) return null;
        boolean docExternal = XmlDetector.externalEntities(document);
        for (Source s : ctx.getSources()) {
            String mine = XmlDetector.stripProlog(s.value);
            if (mine.length() < 5 || !mine.startsWith("<") || !mine.contains(">")) continue;
            String minePrefix = mine.substring(0, Math.min(128, mine.length()));
            String headPrefix = head.substring(0, Math.min(128, head.length()));
            boolean matched = head.equals(mine)
                    || (mine.length() >= 12 && (head.startsWith(minePrefix) || mine.startsWith(headPrefix) || document.contains(minePrefix)));
            if (matched) {
                boolean isExploit = docExternal && XmlDetector.externalEntities(s.value);
                return RuntimeEngine.emit(ctx, "xxe", 611, isExploit ? "exploit" : "vulnerable", "high",
                        isExploit
                                ? "Request XML declared external entities, and the parser resolves them"
                                : "Request XML was parsed with external entities turned on",
                        sink, document, s);
            }
        }
        return null;
    }

    public static Map<String, Object> analyzeJavaDeserClass(RequestContext ctx, String className, String sink) {
        if (ctx == null || className == null || className.isEmpty()) return null;
        if (!DeserializeDetector.isGadgetClass(className)) return null;
        Source src = ctx.getSources().isEmpty()
                ? new Source("body", "objectStream", className)
                : ctx.getSources().get(0);
        return RuntimeEngine.emit(ctx, "insecure-deserialization", 502, "exploit", "high",
                "ObjectInputStream resolved a dangerous deserialization gadget class", sink, className, src);
    }

    public static Map<String, Object> analyzeYaml(RequestContext ctx, String text, String sink) {
        if (ctx == null || text == null || text.isEmpty()) return null;
        int min = RuntimeEngine.config().minLength;
        for (Source s : ctx.getSources()) {
            if (s.value == null || s.value.length() < min || !text.contains(s.value)) continue;
            String verdict = DeserializeDetector.classifyYaml(text, s.value);
            if (verdict != null) {
                boolean isExploit = DeserializeDetector.GADGET.equals(verdict);
                return RuntimeEngine.emit(ctx, "insecure-deserialization", 502,
                        isExploit ? "exploit" : "vulnerable", "high",
                        isExploit
                                ? "Request YAML contained executable constructor tags"
                                : "Request YAML was passed to an unsafe SnakeYAML loader",
                        sink, text.substring(0, Math.min(300, text.length())), s);
            }
        }
        return null;
    }

    public static Map<String, Object> analyzeHash(RequestContext ctx, byte[] data, String algorithm, String sink) {
        if (ctx == null || data == null || data.length == 0 || algorithm == null) return null;
        String norm = algorithm.toLowerCase(Locale.ROOT).replace("-", "").replace("_", "");
        String label = WEAK_HASHES.get(norm);
        if (label == null) return null;
        String utf8 = new String(data, StandardCharsets.UTF_8);
        int min = Math.max(RuntimeEngine.config().minLength, 4);
        for (Source s : ctx.getSources()) {
            if (s.value != null && s.value.length() >= min && utf8.contains(s.value)) {
                if (!FrameAttribution.callerIsApp(RuntimeEngine.config().appPackages)) return null;
                return RuntimeEngine.emit(ctx, "weak-hash", 328, "vulnerable", "medium",
                        "Request input was hashed with " + label,
                        sink, sink + "(<" + data.length + " bytes>)", s,
                        null, false, true, true);
            }
        }
        return null;
    }
}
