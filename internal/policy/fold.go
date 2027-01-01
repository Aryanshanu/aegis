package policy

// A code tool can build a path or command from pieces: '/et' + 'c/hosts',
// os.path.join('/etc', 'passwd'), "/".join(["", "etc", "passwd"]), f"{root}/passwd",
// String.fromCharCode(47). Reading the code for literals finds only the pieces. This
// file evaluates the parts that are made of literals and variables assigned a literal,
// and returns what they come to, so the path and command checks can see it. It adds
// findings only; an expression it cannot evaluate (input, a call, a loop) is left as
// before and is the gap BENCHMARKS.md lists. site/engine.js ports it; keep them in step.

import (
	"strconv"
	"strings"
)

const (
	maxFoldTokens = 1 << 15
	maxFolded     = 64
	maxFoldedLen  = 4096
)

type codeTok struct {
	kind  byte // s string, f string with placeholders, i identifier, n number, p punctuation
	text  string
	quote byte
}

// lexCode splits code into strings, identifiers, numbers and single punctuation
// characters. Comments are dropped. It gives up on very long input.
func lexCode(src string) []codeTok {
	var toks []codeTok
	for i := 0; i < len(src) && len(toks) < maxFoldTokens; {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			i++
		case c == '#' || (c == '/' && i+1 < len(src) && src[i+1] == '/'):
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return toks
			}
			i += end + 4
		case c == '\'' || c == '"' || c == '`' || (isStrPrefix(src, i)):
			prefix := ""
			for src[i] != '\'' && src[i] != '"' && src[i] != '`' {
				prefix += string(src[i])
				i++
			}
			q := src[i]
			triple := q != '`' && strings.HasPrefix(src[i:], strings.Repeat(string(q), 3))
			if triple {
				i += 3
			} else {
				i++
			}
			raw := strings.ContainsAny(prefix, "rR")
			var b strings.Builder
			closed := false
			for i < len(src) && !closed {
				switch {
				case triple && strings.HasPrefix(src[i:], strings.Repeat(string(q), 3)):
					i += 3
					closed = true
				case !triple && src[i] == q:
					i++
					closed = true
				case src[i] == '\\' && i+1 < len(src) && !raw:
					b.WriteString(unescapeCode(src[i+1]))
					i += 2
				default:
					b.WriteByte(src[i])
					i++
				}
			}
			if !closed {
				return toks
			}
			kind := byte('s')
			if q == '`' || strings.ContainsAny(prefix, "fF") {
				kind = 'f'
			}
			toks = append(toks, codeTok{kind: kind, text: b.String(), quote: q})
		case c == '_' || c == '$' || isAlpha(c):
			j := i
			for j < len(src) && (src[j] == '_' || src[j] == '$' || src[j] >= '0' && src[j] <= '9' || isAlpha(src[j])) {
				j++
			}
			toks = append(toks, codeTok{kind: 'i', text: src[i:j]})
			i = j
		case c >= '0' && c <= '9':
			j := i
			for j < len(src) && (src[j] >= '0' && src[j] <= '9' || src[j] == 'x' || src[j] == 'X' || src[j] >= 'a' && src[j] <= 'f' || src[j] >= 'A' && src[j] <= 'F') {
				j++
			}
			toks = append(toks, codeTok{kind: 'n', text: src[i:j]})
			i = j
		default:
			toks = append(toks, codeTok{kind: 'p', text: string(c)})
			i++
		}
	}
	return toks
}

func isAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// isStrPrefix reports whether src[i:] starts a Python string prefix (r, b, f, u, rb, fr ...).
func isStrPrefix(src string, i int) bool {
	if i > 0 && (src[i-1] == '_' || src[i-1] == '$' || isAlpha(src[i-1]) || src[i-1] >= '0' && src[i-1] <= '9') {
		return false
	}
	j := i
	for j < len(src) && j-i < 2 && strings.IndexByte("rRbBfFuU", src[j]) >= 0 {
		j++
	}
	return j > i && j < len(src) && (src[j] == '\'' || src[j] == '"')
}

func unescapeCode(c byte) string {
	switch c {
	case 'n':
		return "\n"
	case 't':
		return "\t"
	case 'r':
		return "\r"
	case '0':
		return "\x00"
	}
	return string(c)
}

type folder struct {
	toks  []codeTok
	vars  map[string]string
	out   []string
	steps int
}

// foldCode returns the values of the string expressions in src that are built from
// literals, as distinct from the literals themselves.
func foldCode(src string) []string {
	f := &folder{toks: lexCode(src), vars: map[string]string{}}
	seen := map[string]bool{}
	for i := 0; i < len(f.toks) && len(f.out) < maxFolded; {
		if j, ok := f.assignment(i); ok {
			i = j
			continue
		}
		if t := f.toks[i]; t.kind == 's' || t.kind == 'f' || t.kind == 'i' || t.kind == 'n' || (t.kind == 'p' && t.text == "[") {
			if v, j, compound, ok := f.expr(i); ok && j > i {
				if compound && v != "" && len(v) <= maxFoldedLen && !seen[v] {
					seen[v] = true
					f.out = append(f.out, v)
				}
				i = j
				continue
			}
		}
		i++
	}
	return f.out
}

func (f *folder) tok(i int) codeTok {
	if i < len(f.toks) {
		return f.toks[i]
	}
	return codeTok{}
}

func (f *folder) isP(i int, s string) bool { t := f.tok(i); return t.kind == 'p' && t.text == s }

// assignment handles "x = expr", "const x = expr" and "x += expr".
func (f *folder) assignment(i int) (int, bool) {
	j := i
	if t := f.tok(j); t.kind == 'i' && (t.text == "const" || t.text == "let" || t.text == "var") {
		j++
	}
	name := f.tok(j)
	if name.kind != 'i' {
		return i, false
	}
	k := j + 1
	add := false
	if f.isP(k, "+") && f.isP(k+1, "=") {
		add, k = true, k+2
	} else if f.isP(k, "=") && !f.isP(k+1, "=") {
		k++
	} else {
		return i, false
	}
	v, next, _, ok := f.expr(k)
	switch {
	case !ok:
		delete(f.vars, name.text)
		return k, true
	case add:
		f.vars[name.text] += v
	default:
		f.vars[name.text] = v
	}
	return next, true
}

// expr reads term ('+' term)* and adjacent string literals. compound is true unless
// the whole expression is one plain string literal.
func (f *folder) expr(i int) (string, int, bool, bool) {
	v, j, compound, ok := f.term(i)
	if !ok {
		return "", i, false, false
	}
	for f.steps++; f.steps < maxFoldTokens; f.steps++ {
		switch {
		case f.isP(j, "+"):
			w, k, _, ok := f.term(j + 1)
			if !ok {
				return "", i, false, false
			}
			v, j, compound = v+w, k, true
		case (f.tok(j).kind == 's' || f.tok(j).kind == 'f') && f.toks[j-1].kind == 's':
			w, k, _, ok := f.term(j)
			if !ok {
				return "", i, false, false
			}
			v, j, compound = v+w, k, true
		default:
			return v, j, compound, true
		}
	}
	return "", i, false, false
}

func (f *folder) term(i int) (string, int, bool, bool) {
	t := f.tok(i)
	var v string
	j := i + 1
	compound := false
	switch {
	case t.kind == 's':
		v = t.text
	case t.kind == 'f':
		var ok bool
		if v, ok = f.template(t.text); !ok {
			return "", i, false, false
		}
		compound = strings.ContainsAny(t.text, "{")
	case t.kind == 'n':
		v, compound = t.text, false
		if n, err := strconv.ParseInt(t.text, 0, 32); err == nil {
			v = strconv.FormatInt(n, 10)
		}
	case t.kind == 'p' && t.text == "[":
		// ['', 'etc', 'hosts'].join('/')
		items, end, ok := f.args(i+1, "]")
		if !ok || !f.isP(end+1, ".") || f.tok(end+2).text != "join" || !f.isP(end+3, "(") {
			return "", i, false, false
		}
		sep, end2, ok := f.args(end+4, ")")
		if !ok || len(sep) > 1 || slicesHasList(items) {
			return "", i, false, false
		}
		v, j, compound = strings.Join(items, append(sep, ",")[0]), end2+1, true
	case t.kind == 'p' && t.text == "(":
		var end int
		var ok bool
		if v, end, _, ok = f.expr(i + 1); !ok || !f.isP(end, ")") {
			return "", i, false, false
		}
		j, compound = end+1, true
	case t.kind == 'i':
		// a dotted name: os.path.join, String.fromCharCode, path
		name, k := t.text, i+1
		for f.isP(k, ".") && f.tok(k+1).kind == 'i' && !f.isPostfix(f.tok(k+1).text) {
			name, k = f.tok(k+1).text, k+2
		}
		if f.isP(k, "(") {
			args, end, ok := f.args(k+1, ")")
			if !ok {
				return "", i, false, false
			}
			if v, ok = callFold(name, args); !ok {
				return "", i, false, false
			}
			j, compound = end+1, true
		} else if bound, ok := f.vars[name]; ok && k == i+1 {
			v, j, compound = bound, k, true
		} else {
			return "", i, false, false
		}
	default:
		return "", i, false, false
	}
	// "sep".join([...]) and "a".concat("b")
	for f.isP(j, ".") && f.tok(j+1).kind == 'i' && f.isP(j+2, "(") {
		method := f.tok(j + 1).text
		if method != "join" && method != "concat" {
			return "", i, false, false
		}
		args, end, ok := f.args(j+3, ")")
		if !ok {
			return "", i, false, false
		}
		if method == "concat" {
			v += strings.Join(args, "")
		} else {
			if len(args) != 1 {
				return "", i, false, false
			}
			v = strings.Join(splitList(args[0]), v)
		}
		j, compound = end+1, true
	}
	return v, j, compound, true
}

func (f *folder) isPostfix(name string) bool { return name == "join" || name == "concat" }

// list items travel through args as one string joined by this separator.
const listSep = "\x1f"

func splitList(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, listSep)
}

// args reads comma-separated expressions up to the closing bracket. A bracketed list
// ([a, b] or (a, b) as a single argument) becomes one argument joined by listSep.
func (f *folder) args(i int, close string) ([]string, int, bool) {
	var out []string
	if f.isP(i, close) {
		return out, i, true
	}
	for f.steps++; f.steps < maxFoldTokens; f.steps++ {
		var v string
		var j int
		var ok bool
		if f.isP(i, "[") {
			var items []string
			items, j, ok = f.args(i+1, "]")
			v = strings.Join(items, listSep)
			j++
		} else {
			v, j, _, ok = f.expr(i)
		}
		if !ok {
			return nil, i, false
		}
		out = append(out, v)
		i = j
		if f.isP(i, ",") {
			i++
			if f.isP(i, close) { // trailing comma
				return out, i, true
			}
			continue
		}
		if f.isP(i, close) {
			return out, i, true
		}
		return nil, i, false
	}
	return nil, i, false
}

// template fills {name} and ${name} in an f-string or template literal from variables.
func (f *folder) template(s string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '$' && i+1 < len(s) && s[i+1] == '{' {
			continue
		}
		if c != '{' {
			b.WriteByte(c)
			continue
		}
		end := strings.IndexByte(s[i:], '}')
		if end < 0 {
			return "", false
		}
		name := strings.TrimSpace(s[i+1 : i+end])
		v, ok := f.vars[name]
		if !ok {
			return "", false
		}
		b.WriteString(v)
		i += end
	}
	return b.String(), true
}

// callFold evaluates the calls that build paths and characters.
func callFold(name string, args []string) (string, bool) {
	switch name {
	case "join", "resolve", "Path", "PurePath", "PurePosixPath", "PosixPath", "normalize", "abspath", "realpath":
		out := ""
		for i, a := range args {
			switch {
			case strings.Contains(a, listSep):
				return "", false
			case i == 0 || strings.HasPrefix(a, "/"):
				out = a
			case out == "":
				out = a
			default:
				out = strings.TrimRight(out, "/") + "/" + a
			}
		}
		return out, len(args) > 0
	case "chr", "fromCharCode", "fromCodePoint":
		var b strings.Builder
		for _, a := range args {
			n, err := strconv.Atoi(a)
			if err != nil || n < 0 || n > 0x10FFFF {
				return "", false
			}
			b.WriteRune(rune(n))
		}
		return b.String(), len(args) > 0
	case "str", "String", "toString":
		if len(args) == 1 && !strings.Contains(args[0], listSep) {
			return args[0], true
		}
	}
	return "", false
}

func slicesHasList(items []string) bool {
	for _, it := range items {
		if strings.Contains(it, listSep) {
			return true
		}
	}
	return false
}
