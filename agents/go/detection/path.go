package detection

import (
	"regexp"
	"strings"
)

const (
	PathTraversal = "traversal"
	PathAbsolute  = "absolute"
	PathComponent = "component"
)

var (
	pathDotDotRE = regexp.MustCompile(`(?:^|[\\/])\.\.(?:[\\/]|$)`)
	pathDriveRE  = regexp.MustCompile(`^[A-Za-z]:[\\/]`)
	pathSensitiveRE = regexp.MustCompile(
		`(?i)` +
			`^(?:/(?:private/)?(?:etc|proc|sys|dev|root|boot)(?:/|$)|/var/(?:log|run)(?:/|$)` +
			`|[A-Za-z]:[\\/](?:windows|winnt|inetpub|boot\.ini)(?:[\\/]|$)|[\\/]{2})` +
			`|[\\/]\.(?:ssh|aws|gnupg|git|kube|docker)(?:[\\/]|$)` +
			`|[\\/](?:\.env|\.htpasswd|\.netrc|\.pgpass|\.bash_history|id_rsa|id_ed25519|shadow|passwd)$`,
	)
)

// PathRank returns severity ordering for file path verdicts.
func PathRank(verdict string) int {
	switch verdict {
	case PathComponent:
		return 1
	case PathAbsolute:
		return 2
	case PathTraversal:
		return 3
	default:
		return 0
	}
}

// PathHasMeta reports whether value contains traversal or path-rooting metacharacters.
func PathHasMeta(value string) bool {
	return strings.Contains(value, "..") ||
		strings.IndexByte(value, 0) >= 0 ||
		(len(value) > 1 && (value[0] == '/' || value[0] == '\\'))
}

func isPathSep(c byte) bool { return c == '/' || c == '\\' }

func hasDotDotSegment(path, value string) bool {
	offset := 0
	for {
		rel := strings.Index(path[offset:], value)
		if rel < 0 {
			break
		}
		start := offset + rel
		end := start + len(value)
		sub := start
		for {
			dd := strings.Index(path[sub:end], "..")
			if dd < 0 {
				break
			}
			idx := sub + dd
			before := byte('/')
			if idx > 0 {
				before = path[idx-1]
			}
			after := byte('/')
			if idx+2 < len(path) {
				after = path[idx+2]
			}
			if isPathSep(before) && isPathSep(after) {
				return true
			}
			sub = idx + 1
		}
		offset = start + 1
	}
	return false
}

// ClassifyPath determines whether value traverses directories, roots to a sensitive path, or
// picks a filename component.
func ClassifyPath(path, value string) string {
	if value == "" || !strings.Contains(path, value) {
		return ""
	}
	if strings.IndexByte(value, 0) >= 0 || (pathDotDotRE.MatchString(value) && hasDotDotSegment(path, value)) {
		return PathTraversal
	}
	if len(value) > 1 && (isPathSep(value[0]) || pathDriveRE.MatchString(value)) && strings.HasPrefix(path, value) {
		if pathSensitiveRE.MatchString(value) {
			return PathTraversal
		}
		return PathAbsolute
	}
	offset := 0
	for {
		rel := strings.Index(path[offset:], value)
		if rel < 0 {
			break
		}
		start := offset + rel
		end := start + len(value)
		before := byte('/')
		if start > 0 {
			before = path[start-1]
		}
		after := byte('/')
		if end < len(path) {
			after = path[end]
		}
		if isPathSep(before) && (isPathSep(after) || after == '.') {
			return PathComponent
		}
		offset = start + 1
	}
	return ""
}
