package io.kova.agent.detection;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Shell command and argv classifier matching iast_agent/detection/shell.py (including `--` end-of-options).
 */
public final class ShellDetector {
    public static final String STRUCTURE = "structure";
    public static final String EXECUTABLE = "executable";
    public static final String WORD = "word";
    public static final String ARGUMENT = "argument";
    public static final String OPTION = "option";

    private static final Map<String, Integer> RANK = Map.of(
            ARGUMENT, 1,
            WORD, 2,
            EXECUTABLE, 3,
            OPTION, 4,
            STRUCTURE, 5
    );

    private static final String ACTIVE_UNQUOTED = ";&|<>()$`\\\"'\n\r";
    private static final String ACTIVE_IN_DOUBLE = "\"$`\\";
    private static final String COMMAND_BREAKS = ";&|\n(`";

    private ShellDetector() {}

    public static int rank(String verdict) {
        return verdict == null ? 0 : RANK.getOrDefault(verdict, 0);
    }

    public static boolean hasMeta(String value) {
        if (value == null || value.isEmpty()) return false;
        for (int i = 0; i < value.length(); i++) {
            if (ACTIVE_UNQUOTED.indexOf(value.charAt(i)) >= 0) return true;
        }
        return false;
    }

    public static Character quoteState(String command, int pos) {
        Character state = null;
        int i = 0;
        while (i < pos && i < command.length()) {
            char c = command.charAt(i);
            if (state == null) {
                if (c == '\\') { i += 2; continue; }
                if (c == '\'' || c == '"') state = c;
            } else if (state == '\'') {
                if (c == '\'') state = null;
            } else {
                if (c == '\\') { i += 2; continue; }
                if (c == '"') state = null;
            }
            i++;
        }
        return state;
    }

    public static boolean isBroken(String command) {
        return command != null && quoteState(command, command.length()) != null;
    }

    private static boolean afterEndOfOptions(String command, int start) {
        int begin = 0;
        for (int k = 0; k < COMMAND_BREAKS.length(); k++) {
            int idx = command.lastIndexOf(COMMAND_BREAKS.charAt(k), start - 1);
            if (idx + 1 > begin) begin = idx + 1;
        }
        int i = command.indexOf("--", begin);
        while (i != -1 && i < start) {
            boolean leftOk = (i == begin || Character.isWhitespace(command.charAt(i - 1)));
            boolean rightOk = (i + 2 < command.length() && Character.isWhitespace(command.charAt(i + 2)));
            if (leftOk && rightOk && quoteState(command, i) == null) return true;
            i = command.indexOf("--", i + 1);
        }
        return false;
    }

    private static String classifyAt(String command, String value, int start) {
        int end = start + value.length();
        Character state = quoteState(command, start);
        if (state == null) {
            for (int i = 0; i < value.length(); i++) {
                if (ACTIVE_UNQUOTED.indexOf(value.charAt(i)) >= 0) return STRUCTURE;
            }
        } else if (state == '\'') {
            if (value.indexOf('\'') >= 0) return STRUCTURE;
        } else {
            for (int i = 0; i < value.length(); i++) {
                if (ACTIVE_IN_DOUBLE.indexOf(value.charAt(i)) >= 0) return STRUCTURE;
            }
        }
        if ((start > 0 && Character.isLetterOrDigit(command.charAt(start - 1)))
                || (end < command.length() && Character.isLetterOrDigit(command.charAt(end)))) {
            return null;
        }
        if (state == null) {
            boolean startsDash = value.startsWith("-") && (start == 0 || Character.isWhitespace(command.charAt(start - 1)));
            boolean extraDash = false;
            String[] parts = value.trim().split("\\s+");
            for (int p = 1; p < parts.length; p++) {
                if (parts[p].startsWith("-")) { extraDash = true; break; }
            }
            if ((startsDash || extraDash) && !afterEndOfOptions(command, start)) {
                return OPTION;
            }
            for (int i = 0; i < value.length(); i++) {
                if (Character.isWhitespace(value.charAt(i))) return ARGUMENT;
            }
        }
        return WORD;
    }

    public static String classifyShell(String command, String value) {
        if (value == null || value.isEmpty() || command == null || !command.contains(value)) return null;
        String worst = null;
        int start = command.indexOf(value);
        while (start != -1) {
            String verdict = classifyAt(command, value, start);
            if (rank(verdict) > rank(worst)) {
                worst = verdict;
                if (STRUCTURE.equals(worst)) break;
            }
            start = command.indexOf(value, start + 1);
        }
        return worst;
    }

    public static String classifyArgv(List<String> argv, String value, Set<Integer> skip) {
        if (argv == null || argv.isEmpty() || value == null || value.isEmpty()) return null;
        int dd = argv.indexOf("--");
        int optionsEnd = dd != -1 ? dd : argv.size();
        String worst = null;
        for (int i = 0; i < argv.size(); i++) {
            if (skip != null && skip.contains(i)) continue;
            String arg = argv.get(i);
            if (arg == null || !arg.contains(value)) continue;
            String verdict = null;
            if (i == 0 && (arg.equals(value) || arg.endsWith("/" + value) || arg.endsWith("\\" + value))) {
                verdict = EXECUTABLE;
            } else if (arg.equals(value) && value.startsWith("-") && i <= optionsEnd) {
                verdict = OPTION;
            }
            if (rank(verdict) > rank(worst)) worst = verdict;
        }
        return worst;
    }
}
