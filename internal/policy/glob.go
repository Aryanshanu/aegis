package policy

// Shell globs and brace lists name paths without spelling them: cat /etc/pass?d,
// /etc/{passwd,shadow} and /srv/app/[.][.]/x are read by the shell, or by
// glob.glob, as /etc/passwd and /srv/app/../x. This file expands braces, matches a
// pattern against the protected paths and spots a segment that can match "..".
// site/engine.js ports it; keep them in step.

import (
	"regexp"
	"strings"
)

const (
	maxGlobLen         = 1024 // longer strings are not expanded or matched
	maxBraceExpansions = 64
	maxBraceDepth      = 4
)

// protectedPaths are the entries of blockedTargets that name files and directories,
// as path segments. A trailing "*" segment stands for anything below a directory.
var protectedPaths = [][]string{{"etc", "passwd"}, {"etc", "shadow"}, {"proc", "*"}}

// hasGlob reports whether s contains a glob or brace metacharacter.
func hasGlob(s string) bool { return strings.ContainsAny(s, "*?[{") }

// expandPathBraces returns the brace expansions of s ("a{b,c}d" gives "abd", "acd"),
// at most maxBraceExpansions of them. A brace that is not a list stays as written.
func expandPathBraces(s string) []string {
	if len(s) > maxGlobLen {
		return []string{s}
	}
	out := expandPathBracesDepth(s, 0)
	if len(out) > maxBraceExpansions {
		out = out[:maxBraceExpansions]
	}
	return out
}

func expandPathBracesDepth(s string, depth int) []string {
	open := strings.IndexByte(s, '{')
	if open < 0 || depth > maxBraceDepth {
		return []string{s}
	}
	// Find the matching close and the top-level commas.
	level, end := 0, -1
	var commas []int
	for i := open; i < len(s) && end < 0; i++ {
		switch s[i] {
		case '{':
			level++
		case '}':
			level--
			if level == 0 {
				end = i
			}
		case ',':
			if level == 1 {
				commas = append(commas, i)
			}
		}
	}
	if end < 0 || len(commas) == 0 {
		// Not a list: keep this brace, expand what follows it.
		rest := expandPathBracesDepth(s[open+1:], depth)
		out := make([]string, 0, len(rest))
		for _, r := range rest {
			out = append(out, s[:open+1]+r)
		}
		return out
	}
	var alts []string
	prev := open + 1
	for _, c := range append(commas, end) {
		alts = append(alts, s[prev:c])
		prev = c + 1
	}
	tails := expandPathBracesDepth(s[end+1:], depth)
	var out []string
	for _, alt := range alts {
		for _, head := range expandPathBracesDepth(alt, depth+1) {
			for _, tail := range tails {
				out = append(out, s[:open]+head+tail)
				if len(out) >= maxBraceExpansions {
					return out
				}
			}
		}
	}
	return out
}

// globSegment matches one path segment against a pattern with *, ? and [...]. When
// dotFile is set a leading "." in name is matched only by a literal "." or a bracket.
func globSegment(pat, name string) bool {
	p, n := []rune(pat), []rune(name)
	return globRunes(p, n, true)
}

func globRunes(p, n []rune, start bool) bool {
	for len(p) > 0 {
		switch p[0] {
		case '*':
			for len(p) > 0 && p[0] == '*' {
				p = p[1:]
			}
			if start && len(n) > 0 && n[0] == '.' {
				return false // a leading dot is matched only by a literal dot
			}
			if len(p) == 0 {
				return true
			}
			for i := 0; i <= len(n); i++ {
				if globRunes(p, n[i:], false) {
					return true
				}
			}
			return false
		case '?':
			if len(n) == 0 || (start && n[0] == '.') {
				return false
			}
			p, n = p[1:], n[1:]
		case '[':
			end := bracketEnd(p)
			if end < 0 { // a literal "["
				if len(n) == 0 || n[0] != '[' {
					return false
				}
				p, n = p[1:], n[1:]
				break
			}
			if len(n) == 0 || !bracketHas(p[1:end], n[0]) {
				return false
			}
			p, n = p[end+1:], n[1:]
		case '\\':
			if len(p) > 1 {
				p = p[1:]
			}
			fallthrough
		default:
			if len(n) == 0 || n[0] != p[0] {
				return false
			}
			p, n = p[1:], n[1:]
		}
		start = false
	}
	return len(n) == 0
}

// bracketEnd returns the index of the "]" that closes the bracket starting at p[0].
func bracketEnd(p []rune) int {
	i := 1
	if i < len(p) && (p[i] == '!' || p[i] == '^') {
		i++
	}
	if i < len(p) && p[i] == ']' {
		i++
	}
	for ; i < len(p); i++ {
		if p[i] == ']' {
			return i
		}
	}
	return -1
}

func bracketHas(set []rune, c rune) bool {
	neg := len(set) > 0 && (set[0] == '!' || set[0] == '^')
	if neg {
		set = set[1:]
	}
	in := false
	for i := 0; i < len(set); i++ {
		if i+2 < len(set) && set[i+1] == '-' {
			if c >= set[i] && c <= set[i+2] {
				in = true
			}
			i += 2
		} else if set[i] == c {
			in = true
		}
	}
	return in != neg
}

// globMatchesParent reports whether a path segment with glob syntax can match "..".
func globMatchesParent(seg string) bool {
	return strings.ContainsAny(seg, "*?[") && globSegment(seg, "..")
}

// globProtected reports whether a path pattern (absolute, lower case) can match a
// protected file, or a directory that holds one, once braces and globs are expanded.
// "/etc/pass?d", "/et*/passwd", "/etc/{passwd,shadow}" and "/pro?/self/environ" match;
// "/etc/ssh*" and a bare "/*" do not.
func globProtected(pattern string) bool {
	if !hasGlob(pattern) {
		return false
	}
	if len(pattern) > maxGlobLen {
		return strings.HasPrefix(pattern, "/") // too long to expand: refuse
	}
	for _, p := range expandPathBraces(pattern) {
		if !strings.HasPrefix(p, "/") {
			continue
		}
		var segs []string
		for _, s := range strings.Split(p, "/") {
			if s != "" {
				segs = append(segs, s)
			}
		}
		for _, prot := range protectedPaths {
			if segsMatchProtected(segs, prot) {
				return true
			}
		}
	}
	return false
}

func segsMatchProtected(segs, prot []string) bool {
	if len(segs) == 0 {
		return false
	}
	n := min(len(segs), len(prot))
	for i := 0; i < n; i++ {
		if prot[i] == "*" {
			break
		}
		if !globSegment(segs[i], prot[i]) {
			return false
		}
	}
	if len(segs) >= len(prot) {
		return true
	}
	// A shorter pattern names a directory that holds the protected path: "/et*".
	// A lone wildcard segment is left alone, so "ls /*" is not a read of /etc/passwd.
	last := segs[len(segs)-1]
	return strings.ContainsAny(last, "*?[") && strings.Trim(last, "*?[]!^-") != ""
}

// globToken finds absolute path tokens that contain glob or brace characters, which
// tokenSep would split apart.
var globToken = regexp.MustCompile("(?:^|[\\t\\n\\v\\f\\r \"'`=(,;|<>:])(/[^\\t\\n\\v\\f\\r \"'`<>|;&()]*[*?\\[\\]{}][^\\t\\n\\v\\f\\r \"'`<>|;&()]*)")
