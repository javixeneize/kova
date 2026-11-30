package io.kova.agent.detection;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Linear-time O(N) ReDoS detector matching iast_agent/detection/regex.py (nested quantifiers,
 * repeated brace quantifiers, and overlapping alternations).
 */
public final class RegexDetector {
    public static final String NESTED = "nested";
    public static final String PATTERN = "pattern";

    private static final Map<String, Integer> RANK = Map.of(
            PATTERN, 1,
            NESTED, 2
    );

    private static final Set<String> ALL_CATS = Set.of("alpha", "digit", "under", "space", "other");
    private static final Map<Character, Set<String>> ESCAPE_CATS = Map.of(
            'w', Set.of("alpha", "digit", "under"),
            'W', Set.of("space", "other"),
            'd', Set.of("digit"),
            'D', Set.of("alpha", "under", "space", "other"),
            's', Set.of("space"),
            'S', Set.of("alpha", "digit", "under", "other")
    );

    private RegexDetector() {}

    public static int rank(String verdict) {
        return verdict == null ? 0 : RANK.getOrDefault(verdict, 0);
    }

    private static boolean isDigits(String s) {
        if (s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++) {
            if (!Character.isDigit(s.charAt(i))) return false;
        }
        return true;
    }

    private static int[] readBraceQuantifier(String text, int pos) {
        int end = text.indexOf('}', pos + 1);
        if (end == -1) return new int[]{0, pos + 1};
        String body = text.substring(pos + 1, end);
        int comma = body.indexOf(',');
        if (comma == -1) {
            if (isDigits(body)) {
                try {
                    return new int[]{Integer.parseInt(body) > 1 ? 1 : 0, end + 1};
                } catch (NumberFormatException ignored) {
                    return new int[]{1, end + 1};
                }
            }
            return new int[]{0, pos + 1};
        }
        String low = body.substring(0, comma);
        String high = body.substring(comma + 1);
        if ((!low.isEmpty() && !isDigits(low)) || (!high.isEmpty() && !isDigits(high))) {
            return new int[]{0, pos + 1};
        }
        if (low.isEmpty() && high.isEmpty()) return new int[]{0, pos + 1};
        boolean repeating = high.isEmpty();
        if (!repeating) {
            try {
                repeating = Integer.parseInt(high) > 1;
            } catch (NumberFormatException ignored) {
                repeating = true;
            }
        }
        return new int[]{repeating ? 1 : 0, end + 1};
    }

    private static String charCat(char ch) {
        if (Character.isDigit(ch)) return "digit";
        if (Character.isLetter(ch)) return "alpha";
        if (ch == '_') return "under";
        if (Character.isWhitespace(ch)) return "space";
        return "other";
    }

    private static final class BranchHead {
        final Set<Character> exact;
        final Set<String> broad;
        BranchHead(Set<Character> exact, Set<String> broad) {
            this.exact = exact;
            this.broad = broad;
        }
    }

    private static BranchHead branchHead(String branch) {
        if (branch.startsWith(".")) return new BranchHead(Set.of(), ALL_CATS);
        if (branch.startsWith("\\") && branch.length() >= 2) {
            char code = branch.charAt(1);
            Set<String> esc = ESCAPE_CATS.get(code);
            if (esc != null) return new BranchHead(Set.of(), esc);
            return new BranchHead(Set.of(code), Set.of());
        }
        if (branch.startsWith("[")) {
            int end = branch.indexOf(']', 1);
            if (end != -1) {
                String inner = branch.substring(1, end);
                boolean negated = inner.startsWith("^");
                if (negated) inner = inner.substring(1);
                Set<String> cats = new HashSet<>();
                int i = 0;
                while (i < inner.length()) {
                    if (inner.charAt(i) == '\\' && i + 1 < inner.length()) {
                        char code = inner.charAt(i + 1);
                        Set<String> esc = ESCAPE_CATS.get(code);
                        if (esc != null) cats.addAll(esc);
                        else cats.add(charCat(code));
                        i += 2;
                    } else if (i + 2 < inner.length() && inner.charAt(i + 1) == '-') {
                        char lo = inner.charAt(i);
                        char hi = inner.charAt(i + 2);
                        if (Character.isDigit(lo) || Character.isDigit(hi)) cats.add("digit");
                        if (Character.isLetter(lo) || Character.isLetter(hi)) cats.add("alpha");
                        if (lo == '_' || hi == '_' || (lo <= '_' && '_' <= hi)) cats.add("under");
                        if (!(Character.isLetterOrDigit(lo) && Character.isLetterOrDigit(hi))) cats.add("other");
                        i += 3;
                    } else {
                        cats.add(charCat(inner.charAt(i)));
                        i++;
                    }
                }
                if (negated) {
                    if (!cats.isEmpty()) {
                        Set<String> comp = new HashSet<>(ALL_CATS);
                        comp.removeAll(cats);
                        cats = comp;
                    } else {
                        cats = new HashSet<>(ALL_CATS);
                    }
                }
                return new BranchHead(Set.of(), cats.isEmpty() ? ALL_CATS : cats);
            }
        }
        return new BranchHead(Set.of(branch.charAt(0)), Set.of());
    }

    private static <T> boolean overlaps(Set<T> a, Set<T> b) {
        for (T x : a) if (b.contains(x)) return true;
        return false;
    }

    private static boolean alternationOverlaps(String groupBody) {
        String body = groupBody;
        if (body.startsWith("?:") || body.startsWith("?>")) {
            body = body.substring(2);
        } else if (body.startsWith("?P<") && body.contains(">")) {
            body = body.substring(body.indexOf('>') + 1);
        } else if (body.startsWith("?<") && !body.startsWith("?<=") && !body.startsWith("?<!") && body.contains(">")) {
            body = body.substring(body.indexOf('>') + 1);
        }
        List<String> branches = new ArrayList<>();
        int depth = 0;
        boolean inClass = false;
        int start = 0;
        int i = 0;
        int n = body.length();
        while (i < n) {
            char c = body.charAt(i);
            if (c == '\\') { i += 2; continue; }
            if (inClass) {
                if (c == ']') inClass = false;
            } else if (c == '[') {
                inClass = true;
            } else if (c == '(') {
                depth++;
            } else if (c == ')') {
                depth = Math.max(0, depth - 1);
            } else if (c == '|' && depth == 0) {
                branches.add(body.substring(start, i));
                start = i + 1;
            }
            i++;
        }
        if (branches.isEmpty()) return false;
        branches.add(body.substring(start));

        Set<Character> seenExact = new HashSet<>();
        Set<String> seenExactCats = new HashSet<>();
        Set<String> seenBroad = new HashSet<>();
        for (String b : branches) {
            if (b.isEmpty()) return true;
            BranchHead head = branchHead(b);
            if (!head.broad.isEmpty()) {
                if (overlaps(head.broad, seenBroad) || overlaps(head.broad, seenExactCats)) return true;
                seenBroad.addAll(head.broad);
            } else {
                Set<String> cats = new HashSet<>();
                for (char ch : head.exact) cats.add(charCat(ch));
                if (overlaps(head.exact, seenExact) || overlaps(cats, seenBroad)) return true;
                seenExact.addAll(head.exact);
                seenExactCats.addAll(cats);
            }
        }
        return false;
    }

    public static boolean hasNestedQuantifier(String pattern) {
        Deque<int[]> stack = new ArrayDeque<>(); // [hasInner (0/1), bodyStart]
        int i = 0;
        int n = pattern.length();
        boolean inClass = false;
        while (i < n) {
            char c = pattern.charAt(i);
            if (c == '\\') { i += 2; continue; }
            if (inClass) {
                if (c == ']') inClass = false;
                i++;
                continue;
            }
            if (c == '[') {
                inClass = true;
                i++;
                if (i < n && pattern.charAt(i) == '^') i++;
                if (i < n && pattern.charAt(i) == ']') i++;
                continue;
            }
            if (c == '(') {
                if (i + 2 < n && pattern.charAt(i + 1) == '?' && pattern.charAt(i + 2) == '#') {
                    int close = pattern.indexOf(')', i + 3);
                    i = close == -1 ? n : close + 1;
                    continue;
                }
                stack.push(new int[]{0, i + 1});
                i++;
                continue;
            }
            if (c == ')') {
                int[] frame = stack.isEmpty() ? new int[]{0, i} : stack.pop();
                boolean inner = frame[0] == 1;
                int bodyStart = frame[1];
                int bodyEnd = i;
                i++;
                int j = i;
                while (j < n && Character.isWhitespace(pattern.charAt(j))) j++;
                boolean repeating = false;
                if (j < n) {
                    char next = pattern.charAt(j);
                    if (next == '+' || next == '*') {
                        repeating = true;
                        i = j + 1;
                    } else if (next == '{') {
                        int[] br = readBraceQuantifier(pattern, j);
                        if (br[0] == 1) {
                            repeating = true;
                            i = br[1];
                        }
                    }
                }
                if (repeating) {
                    if (inner || alternationOverlaps(pattern.substring(bodyStart, bodyEnd))) return true;
                    if (!stack.isEmpty()) stack.peek()[0] = 1;
                } else if (inner && !stack.isEmpty()) {
                    stack.peek()[0] = 1;
                }
                continue;
            }
            if (c == '+' || c == '*') {
                if (!stack.isEmpty()) stack.peek()[0] = 1;
                i++;
                continue;
            }
            if (c == '{') {
                int[] br = readBraceQuantifier(pattern, i);
                if (br[0] == 1 && !stack.isEmpty()) stack.peek()[0] = 1;
                i = br[1];
                continue;
            }
            i++;
        }
        return false;
    }

    public static String classify(String pattern, String value) {
        if (value == null || value.isEmpty() || pattern == null || !pattern.contains(value)) return null;
        return hasNestedQuantifier(value) ? NESTED : PATTERN;
    }
}
