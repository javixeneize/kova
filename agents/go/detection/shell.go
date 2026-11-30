package detection

import (
	"strings"
)

const (
	ShellStructure  = "structure"
	ShellExecutable = "executable"
	ShellWord       = "word"
	ShellArgument   = "argument"
	ShellOption     = "option"
)

const (
	shellActiveUnquoted = ";&|<>()$`\\\"'\n\r"
	shellActiveInDouble = "\"$`\\"
	shellCommandBreaks  = ";&|\n(`"
)

// ShellRank returns severity ordering for command/argument verdicts.
func ShellRank(verdict string) int {
	switch verdict {
	case ShellArgument:
		return 1
	case ShellWord:
		return 2
	case ShellExecutable:
		return 3
	case ShellOption:
		return 4
	case ShellStructure:
		return 5
	default:
		return 0
	}
}

// ShellHasMeta reports whether value contains shell metacharacters.
func ShellHasMeta(value string) bool {
	return strings.ContainsAny(value, shellActiveUnquoted)
}

// ShellQuoteState returns 0, '\'' or '"' representing the active shell quoting at byte offset pos.
func ShellQuoteState(command string, pos int) byte {
	var state byte
	if pos > len(command) {
		pos = len(command)
	}
	for i := 0; i < pos; {
		c := command[i]
		switch state {
		case 0:
			if c == '\\' {
				i += 2
				continue
			}
			if c == '\'' || c == '"' {
				state = c
			}
		case '\'':
			if c == '\'' {
				state = 0
			}
		default: // '"'
			if c == '\\' {
				i += 2
				continue
			}
			if c == '"' {
				state = 0
			}
		}
		i++
	}
	return state
}

// ShellIsBroken reports whether command leaves a single or double quote unclosed.
func ShellIsBroken(command string) bool {
	return ShellQuoteState(command, len(command)) != 0
}

// ClassifyShell determines how value sits in a shell command string.
func ClassifyShell(command, value string) string {
	if value == "" || !strings.Contains(command, value) {
		return ""
	}
	worst := ""
	offset := 0
	for {
		idx := strings.Index(command[offset:], value)
		if idx < 0 {
			break
		}
		start := offset + idx
		v := classifyShellAt(command, value, start)
		if ShellRank(v) > ShellRank(worst) {
			worst = v
			if worst == ShellStructure {
				break
			}
		}
		offset = start + 1
	}
	return worst
}

func classifyShellAt(command, value string, start int) string {
	end := start + len(value)
	state := ShellQuoteState(command, start)
	switch state {
	case 0:
		if strings.ContainsAny(value, shellActiveUnquoted) {
			return ShellStructure
		}
	case '\'':
		if strings.IndexByte(value, '\'') >= 0 {
			return ShellStructure
		}
	default: // '"'
		if strings.ContainsAny(value, shellActiveInDouble) {
			return ShellStructure
		}
	}

	if isAlnumAt(command, start-1) || isAlnumAt(command, end) {
		return ""
	}

	if state == 0 {
		hasOption := strings.HasPrefix(value, "-") && (start == 0 || isASCIIOrSpace(command[start-1]))
		if !hasOption {
			fields := strings.Fields(value)
			for i := 1; i < len(fields); i++ {
				if strings.HasPrefix(fields[i], "-") {
					hasOption = true
					break
				}
			}
		}
		if hasOption && !afterEndOfOptions(command, start) {
			return ShellOption
		}
		if strings.ContainsAny(value, " \t\n\r\v\f") {
			return ShellArgument
		}
	}
	return ShellWord
}

func afterEndOfOptions(command string, start int) bool {
	begin := 0
	for i := 0; i < len(shellCommandBreaks); i++ {
		if idx := strings.LastIndexByte(command[:start], shellCommandBreaks[i]); idx >= 0 && idx+1 > begin {
			begin = idx + 1
		}
	}
	searchFrom := begin
	for {
		rel := strings.Index(command[searchFrom:start], "--")
		if rel < 0 {
			break
		}
		i := searchFrom + rel
		beforeOK := i == begin || isASCIIOrSpace(command[i-1])
		afterOK := i+2 < len(command) && isASCIIOrSpace(command[i+2])
		if beforeOK && afterOK && ShellQuoteState(command, i) == 0 {
			return true
		}
		searchFrom = i + 1
	}
	return false
}

// ClassifyArgv inspects a command executed without a shell (exec.Command).
func ClassifyArgv(argv []string, value string) string {
	if value == "" || len(argv) == 0 {
		return ""
	}
	optionsEnd := len(argv)
	for i, arg := range argv {
		if arg == "--" {
			optionsEnd = i
			break
		}
	}
	worst := ""
	for i, arg := range argv {
		if !strings.Contains(arg, value) {
			continue
		}
		var v string
		if i == 0 && (arg == value || strings.HasSuffix(arg, "/"+value) || strings.HasSuffix(arg, "\\"+value)) {
			v = ShellExecutable
		} else if arg == value && strings.HasPrefix(value, "-") && i <= optionsEnd {
			v = ShellOption
		} else {
			continue
		}
		if ShellRank(v) > ShellRank(worst) {
			worst = v
		}
	}
	return worst
}
