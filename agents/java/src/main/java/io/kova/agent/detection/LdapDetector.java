package io.kova.agent.detection;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * LDAP RFC 4515 filter, RFC 4514 DN, and JNDI lookup injection classifier.
 */
public final class LdapDetector {
    public static final String STRUCTURE = "structure";
    public static final String WILDCARD = "wildcard";
    public static final String VALUE = "value";
    public static final String ATTRIBUTE = "attribute";

    private static final Map<String, Integer> RANK = Map.of(
            ATTRIBUTE, 1,
            VALUE, 2,
            WILDCARD, 3,
            STRUCTURE, 4
    );

    private static final Pattern COMPARISON_RE = Pattern.compile("~=|>=|<=|:=|=");
    private static final String DN_SPECIAL = ",+;\"<>\0";
    private static final String META_CHARS = "()*\\&|!=,+;\"<>\0";
    private static final Pattern JNDI_REMOTE_RE = Pattern.compile("(?i)^(?:ldap|ldaps|rmi|iiop|corba|dns|nis|nds)://");

    private LdapDetector() {}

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

    public static int rank(String verdict) {
        return verdict == null ? 0 : RANK.getOrDefault(verdict, 0);
    }

    public static boolean hasMeta(String value) {
        if (value == null || value.isEmpty()) return false;
        for (int i = 0; i < value.length(); i++) {
            if (META_CHARS.indexOf(value.charAt(i)) >= 0) return true;
        }
        return false;
    }

    public static boolean isRemoteJndiUri(String name) {
        return name != null && JNDI_REMOTE_RE.matcher(name.trim()).find();
    }

    private static boolean isEscaped(String text, int i) {
        int backslashes = 0;
        while (i - 1 - backslashes >= 0 && text.charAt(i - 1 - backslashes) == '\\') {
            backslashes++;
        }
        return backslashes % 2 == 1;
    }

    public static boolean isBrokenFilter(String text) {
        int depth = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if ((c == '(' || c == ')') && !isEscaped(text, i)) {
                depth += (c == '(') ? 1 : -1;
                if (depth < 0) return true;
            }
        }
        return depth != 0;
    }

    public static List<Token> tokenizeFilter(String text) {
        List<Token> tokens = new ArrayList<>();
        int i = 0;
        int n = text.length();
        while (i < n) {
            char c = text.charAt(i);
            if (c == '(') {
                tokens.add(new Token("open", i, i + 1));
                i++;
            } else if (c == ')') {
                tokens.add(new Token("close", i, i + 1));
                i++;
            } else if ("&|!".indexOf(c) >= 0 && !tokens.isEmpty() && "open".equals(tokens.get(tokens.size() - 1).kind)) {
                tokens.add(new Token("op", i, i + 1));
                i++;
            } else if (Character.isWhitespace(c)) {
                i++;
            } else {
                int j = i;
                while (j < n && text.charAt(j) != '(' && text.charAt(j) != ')') j++;
                Matcher m = COMPARISON_RE.matcher(text.substring(i, j));
                if (!m.find()) {
                    tokens.add(new Token("other", i, j));
                } else {
                    int cs = i + m.start();
                    int ce = i + m.end();
                    tokens.add(new Token("attr", i, cs));
                    tokens.add(new Token("cmp", cs, ce));
                    if (ce < j) tokens.add(new Token("value", ce, j));
                }
                i = j;
            }
        }
        return tokens;
    }

    public static List<Token> tokenizeDn(String dn) {
        List<Token> tokens = new ArrayList<>();
        int start = 0;
        int n = dn.length();
        for (int i = 0; i <= n; i++) {
            if (i == n || (",+;".indexOf(dn.charAt(i)) >= 0 && !isEscaped(dn, i))) {
                int eq = dn.indexOf('=', start);
                if (eq == -1 || eq >= i) {
                    tokens.add(new Token("value", start, i));
                } else {
                    tokens.add(new Token("type", start, eq));
                    tokens.add(new Token("value", eq + 1, i));
                }
                start = i + 1;
            }
        }
        return tokens;
    }

    private static boolean wordGoesOn(String text, Token tok, int i) {
        return i >= tok.start && i < tok.end && Character.isLetterOrDigit(text.charAt(i));
    }

    private static String filterSpan(String text, List<Token> tokens, int s, int e) {
        List<Token> hit = new ArrayList<>();
        for (Token t : tokens) if (t.start < e && t.end > s) hit.add(t);
        if (hit.isEmpty()) return null;
        if (hit.size() == 1) {
            Token tok = hit.get(0);
            if ("value".equals(tok.kind)) {
                if (wordGoesOn(text, tok, s - 1) || wordGoesOn(text, tok, e)) return null;
                return text.substring(s, e).contains("*") ? WILDCARD : VALUE;
            }
            if ("attr".equals(tok.kind)) {
                return text.substring(tok.start, tok.end).trim().equals(text.substring(s, e).trim()) ? ATTRIBUTE : null;
            }
        }
        return STRUCTURE;
    }

    private static String dnSpan(String dn, List<Token> tokens, int s, int e) {
        for (int i = s; i < e; i++) {
            if (DN_SPECIAL.indexOf(dn.charAt(i)) >= 0 && !isEscaped(dn, i)) return STRUCTURE;
        }
        int trailing = 0;
        for (int i = e - 1; i >= s && dn.charAt(i) == '\\'; i--) trailing++;
        if (trailing % 2 == 1 && e < dn.length() && ",+;".indexOf(dn.charAt(e)) >= 0) {
            return STRUCTURE;
        }
        List<Token> hit = new ArrayList<>();
        for (Token t : tokens) if (t.start < e && t.end > s) hit.add(t);
        if (hit.size() != 1) return STRUCTURE;
        Token tok = hit.get(0);
        if ("type".equals(tok.kind)) {
            return (s == tok.start && e == tok.end) ? ATTRIBUTE : null;
        }
        if (wordGoesOn(dn, tok, s - 1) || wordGoesOn(dn, tok, e)) return null;
        return VALUE;
    }

    public static String classifyFilter(String text, String value, List<Token> tokens) {
        if (value == null || value.isEmpty() || text == null || !text.contains(value)) return null;
        List<Token> toks = tokens != null ? tokens : tokenizeFilter(text);
        String worst = null;
        int start = text.indexOf(value);
        while (start != -1) {
            String v = filterSpan(text, toks, start, start + value.length());
            if (rank(v) > rank(worst)) {
                worst = v;
                if (STRUCTURE.equals(worst)) break;
            }
            start = text.indexOf(value, start + 1);
        }
        return worst;
    }

    public static String classifyDn(String dn, String value, List<Token> tokens) {
        if (value == null || value.isEmpty() || dn == null || !dn.contains(value)) return null;
        List<Token> toks = tokens != null ? tokens : tokenizeDn(dn);
        String worst = null;
        int start = dn.indexOf(value);
        while (start != -1) {
            String v = dnSpan(dn, toks, start, start + value.length());
            if (rank(v) > rank(worst)) {
                worst = v;
                if (STRUCTURE.equals(worst)) break;
            }
            start = dn.indexOf(value, start + 1);
        }
        return worst;
    }
}
