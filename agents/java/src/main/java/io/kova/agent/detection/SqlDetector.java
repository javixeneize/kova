package io.kova.agent.detection;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Dialect-aware SQL & JavaScript ($where) tokenizer and injection classifier.
 * Mirrors iast_agent/detection/sql.py across sqlite, postgres, mysql, and javascript dialects.
 */
public final class SqlDetector {
    public static final String STRUCTURE = "structure";
    public static final String LITERAL = "literal";
    public static final String NUMBER = "number";
    public static final String IDENTIFIER = "identifier";

    public static final String SQLITE = "sqlite";
    public static final String MYSQL = "mysql";
    public static final String POSTGRES = "postgres";
    public static final String JAVASCRIPT = "javascript";

    private static final Map<String, Integer> RANK = Map.of(
            IDENTIFIER, 1,
            NUMBER, 2,
            LITERAL, 3,
            STRUCTURE, 4
    );

    private static final Map<String, String> META = Map.of(
            SQLITE, "'\"`;#-/*",
            MYSQL, "'\"`;#-/*\\",
            POSTGRES, "'\";-/*$\\",
            JAVASCRIPT, "'\"`;\\/(){}|&+"
    );

    private static final String NUM = "0[xX][0-9a-fA-F]+|(?:\\d+\\.?\\d*|\\.\\d+)(?:[eE][+-]?\\d+)?";

    private static final String[] GROUP_NAMES = {
            "ws", "comment", "string", "quoted", "open", "number", "param", "word", "op", "punct", "other"
    };

    private static final Pattern SQLITE_LEXER = Pattern.compile(
            "(?<ws>\\s+)"
                    + "|(?<comment>--[^\\n]*|#[^\\n]*|/\\*.*?(?:\\*/|\\z))"
                    + "|(?<string>[nNeEbBxX]?'(?:[^']|'')*')"
                    + "|(?<quoted>\"(?:[^\"]|\"\")*\"|`[^`]*`)"
                    + "|(?<open>[nNeEbBxX]?'.*|\".*|`.*)"
                    + "|(?<number>" + NUM + ")"
                    + "|(?<param>\\?\\d*|%\\([^)\\s]+\\)s|%s|\\$\\d+|[:@][A-Za-z_]\\w*)"
                    + "|(?<word>[\\p{L}_][\\p{L}\\p{N}_]*)"
                    + "|(?<op><>|<=|>=|!=|==|\\|\\||::|<<|>>|[-+*/%=<>!~&|^])"
                    + "|(?<punct>[(),;.\\[\\]{}])"
                    + "|(?<other>.)",
            Pattern.DOTALL
    );

    private static final Pattern MYSQL_LEXER = Pattern.compile(
            "(?<ws>\\s+)"
                    + "|(?<comment>--(?=\\s|\\z)[^\\n]*|#[^\\n]*|/\\*.*?(?:\\*/|\\z))"
                    + "|(?<string>(?:_[A-Za-z0-9]+|[nNbBxX])?'(?:[^'\\\\]|\\\\.|'')*'|\"(?:[^\"\\\\]|\\\\.|\"\")*\")"
                    + "|(?<quoted>`(?:[^`]|``)*`)"
                    + "|(?<open>(?:_[A-Za-z0-9]+|[nNbBxX])?'.*|\".*|`.*)"
                    + "|(?<number>" + NUM + ")"
                    + "|(?<param>\\?|%\\([^)\\s]+\\)s|%s|(?<!@)@[A-Za-z_][\\w.$]*)"
                    + "|(?<word>[\\p{L}_][\\p{L}\\p{N}_]*)"
                    + "|(?<op><=>|->>|->|:=|&&|<>|<=|>=|!=|\\|\\||<<|>>|[-+*/%=<>!~&|^])"
                    + "|(?<punct>[(),;.\\[\\]{}])"
                    + "|(?<other>.)",
            Pattern.DOTALL
    );

    private static final Pattern POSTGRES_LEXER = Pattern.compile(
            "(?<ws>\\s+)"
                    + "|(?<comment>--[^\\n]*|/\\*.*?(?:\\*/|\\z))"
                    + "|(?<string>[eE]'(?:[^'\\\\]|\\\\.|'')*'|(?:[uU]&|[nNbBxX])?'(?:[^']|'')*'|\\$(?<tag>(?:[\\p{L}_][\\p{L}\\p{N}_]*)?)\\$.*?\\$\\k<tag>\\$)"
                    + "|(?<quoted>(?:[uU]&)?\"(?:[^\"]|\"\")*\")"
                    + "|(?<open>(?:[eE]|[uU]&|[nNbBxX])?'.*|(?:[uU]&)?\".*|\\$(?:[\\p{L}_][\\p{L}\\p{N}_]*)?\\$.*)"
                    + "|(?<number>" + NUM + ")"
                    + "|(?<param>%\\([^)\\s]+\\)[sbt]|%[sbt]|\\$\\d+)"
                    + "|(?<word>[\\p{L}_][\\p{L}\\p{N}_$]*)"
                    + "|(?<op>::|->>|->|#>>|#>|@>|<@|<>|<=|>=|!=|\\|\\||<<|>>|[-+*/%=<>!~&|^#@?])"
                    + "|(?<punct>[(),;.\\[\\]{}])"
                    + "|(?<other>.)",
            Pattern.DOTALL
    );

    private static final Pattern JAVASCRIPT_LEXER = Pattern.compile(
            "(?<ws>\\s+)"
                    + "|(?<comment>//[^\\n]*|/\\*.*?(?:\\*/|\\z))"
                    + "|(?<string>'(?:[^'\\\\\\n]|\\\\.)*'|\"(?:[^\"\\\\\\n]|\\\\.)*\"|`(?:[^`\\\\]|\\\\.)*`)"
                    + "|(?<open>['\"`].*)"
                    + "|(?<number>" + NUM + ")"
                    + "|(?<word>[\\p{L}_$][\\p{L}\\p{N}_$]*)"
                    + "|(?<op>===|!==|==|!=|<=|>=|&&|\\|\\||=>|\\+\\+|--|[-+*/%=<>!~&|^?:])"
                    + "|(?<punct>[(),;.\\[\\]{}])"
                    + "|(?<other>.)",
            Pattern.DOTALL
    );

    private SqlDetector() {}

    public static final class Token {
        public final String kind;
        public final int start;
        public final int end;

        public Token(String kind, int start, int end) {
            this.kind = kind;
            this.start = start;
            this.end = end;
        }
    }

    private static Pattern lexerFor(String dialect) {
        if (MYSQL.equals(dialect)) return MYSQL_LEXER;
        if (POSTGRES.equals(dialect)) return POSTGRES_LEXER;
        if (JAVASCRIPT.equals(dialect)) return JAVASCRIPT_LEXER;
        return SQLITE_LEXER;
    }

    public static List<Token> tokenize(String statement, String dialect) {
        List<Token> tokens = new ArrayList<>();
        if (statement == null || statement.isEmpty()) return tokens;
        Matcher m = lexerFor(dialect).matcher(statement);
        while (m.find()) {
            String kind = "other";
            for (String g : GROUP_NAMES) {
                try {
                    if (m.group(g) != null) {
                        kind = g;
                        break;
                    }
                } catch (IllegalArgumentException ignored) {
                    // group not present in this dialect (e.g. param in JS)
                }
            }
            if (!"ws".equals(kind)) {
                tokens.add(new Token(kind, m.start(), m.end()));
            }
        }
        return tokens;
    }

    public static boolean hasMeta(String value, String dialect) {
        if (value == null || value.isEmpty()) return false;
        String meta = META.getOrDefault(dialect, META.get(SQLITE));
        for (int i = 0; i < value.length(); i++) {
            if (meta.indexOf(value.charAt(i)) >= 0) return true;
        }
        return false;
    }

    public static boolean isBroken(String statement, List<Token> tokens) {
        for (Token tok : tokens) {
            if ("open".equals(tok.kind)) return true;
            if ("comment".equals(tok.kind) && statement.startsWith("/*", tok.start)) {
                String text = statement.substring(tok.start, tok.end);
                if (text.length() < 4 || !text.endsWith("*/")) return true;
            }
        }
        return false;
    }

    public static int rank(String verdict) {
        return verdict == null ? 0 : RANK.getOrDefault(verdict, 0);
    }

    public static String classify(String statement, String value, List<Token> tokens, String dialect) {
        if (value == null || value.isEmpty() || statement == null || !statement.contains(value)) return null;
        List<Token> toks = tokens != null ? tokens : tokenize(statement, dialect);
        String worst = null;
        int start = statement.indexOf(value);
        while (start != -1) {
            String verdict = classifySpan(statement, toks, start, start + value.length(), dialect);
            if (rank(verdict) > rank(worst)) {
                worst = verdict;
                if (STRUCTURE.equals(worst)) break;
            }
            start = statement.indexOf(value, start + 1);
        }
        return worst;
    }

    private static int[] contentSpan(String statement, Token tok) {
        String text = statement.substring(tok.start, tok.end);
        if (text.startsWith("$")) {
            int n = text.indexOf('$', 1) + 1;
            return new int[]{tok.start + n, tok.end - n};
        }
        int q = 0;
        while (q < text.length() && "'\"`".indexOf(text.charAt(q)) < 0) q++;
        return new int[]{tok.start + q + 1, tok.end - 1};
    }

    private static boolean takesBackslashes(String text, String dialect) {
        if (JAVASCRIPT.equals(dialect)) return true;
        if (MYSQL.equals(dialect)) return !text.startsWith("`");
        if (POSTGRES.equals(dialect)) return text.startsWith("e") || text.startsWith("E");
        return false;
    }

    private static boolean escapesTheQuote(String statement, Token tok, int s, int e, String dialect) {
        if (!takesBackslashes(statement.substring(tok.start, tok.end), dialect)) return false;
        int trailing = 0;
        for (int i = e - 1; i >= s && statement.charAt(i) == '\\'; i--) trailing++;
        return (trailing % 2 == 1) && e < statement.length() && (statement.charAt(e) == '\'' || statement.charAt(e) == '"');
    }

    private static boolean isAlnum(String s, int i) {
        return i >= 0 && i < s.length() && Character.isLetterOrDigit(s.charAt(i));
    }

    private static boolean isQualifiedIdentifier(String statement, List<Token> hit) {
        if (hit.size() < 3 || hit.size() % 2 == 0) return false;
        for (int i = 0; i < hit.size(); i++) {
            Token tok = hit.get(i);
            if (i % 2 == 0) {
                if (!"word".equals(tok.kind) && !"quoted".equals(tok.kind)) return false;
            } else if (!"punct".equals(tok.kind) || !".".equals(statement.substring(tok.start, tok.end))) {
                return false;
            }
        }
        return true;
    }

    private static String classifySpan(String statement, List<Token> tokens, int s, int e, String dialect) {
        List<Token> hit = new ArrayList<>();
        for (Token t : tokens) {
            if (t.start < e && t.end > s) hit.add(t);
        }
        if (hit.isEmpty()) return null;
        if (hit.size() == 1) {
            Token tok = hit.get(0);
            if ("open".equals(tok.kind)) return STRUCTURE;
            if ("string".equals(tok.kind) || "quoted".equals(tok.kind)) {
                int[] span = contentSpan(statement, tok);
                if (!(span[0] <= s && e <= span[1])) return STRUCTURE;
                if (escapesTheQuote(statement, tok, s, e, dialect)) return STRUCTURE;
                if (isAlnum(statement, s - 1) || isAlnum(statement, e)) return null;
                return LITERAL;
            }
            if ("comment".equals(tok.kind)) return s <= tok.start ? STRUCTURE : null;
            if (s != tok.start || e != tok.end) return null;
            if ("number".equals(tok.kind)) return NUMBER;
            if ("word".equals(tok.kind)) return IDENTIFIER;
            if ("param".equals(tok.kind)) return null;
            return STRUCTURE;
        }

        Token first = hit.get(0);
        Token last = hit.get(hit.size() - 1);
        boolean cutStart = ("word".equals(first.kind) || "number".equals(first.kind)) && first.start < s;
        boolean cutEnd = ("word".equals(last.kind) || "number".equals(last.kind)) && last.end > e;
        if (cutStart || cutEnd) {
            boolean hasSyntax = false;
            boolean hasOpenOrComment = false;
            for (Token t : hit) {
                if ("op".equals(t.kind) || "punct".equals(t.kind) || "comment".equals(t.kind)
                        || "open".equals(t.kind) || "string".equals(t.kind) || "quoted".equals(t.kind)) {
                    hasSyntax = true;
                }
                if ("open".equals(t.kind) || "comment".equals(t.kind)) {
                    hasOpenOrComment = true;
                }
            }
            boolean underscoreStart = cutStart && s > 0 && statement.charAt(s - 1) == '_';
            boolean underscoreEnd = cutEnd && e < statement.length() && statement.charAt(e) == '_';
            if (cutStart && cutEnd) {
                if (!(hasOpenOrComment || (hasSyntax && underscoreStart && underscoreEnd))) return null;
            } else if (!(hasSyntax || underscoreStart || underscoreEnd)) {
                return null;
            }
        }
        if (isQualifiedIdentifier(statement, hit)) return IDENTIFIER;
        return STRUCTURE;
    }
}
