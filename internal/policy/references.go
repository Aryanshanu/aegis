package policy

// Paths, URLs and hosts named inside the arguments are resources too: a read_doc
// call on hr/handbook whose path argument is ../finance/payroll.xlsx reads finance.
// This file finds them and puts them in one spelling, so the policy can check each
// against allowed_targets as it checks the target (argument_target_not_allowed).
// site/engine.js ports it; keep them in step.

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ArgumentTarget is one resource named in the arguments.
type ArgumentTarget struct {
	Field   string `json:"field"`   // the argument's key
	Kind    string `json:"kind"`    // path, url or host
	Value   string `json:"value"`   // canonical spelling
	Escapes bool   `json:"escapes"` // traversal, leftover encoding or an unparseable host: never allowed
}

const maxRefs = 256

// How a string is read. Tools that run code or SQL resolve a relative path from
// their working directory, which cannot be escaped without ".." or cd, so only
// absolute and escaping paths count there.
const (
	modeProse     = iota // any argument of a document or HTTP tool
	modeProseExec        // any argument of a shell, code or SQL tool
	modeWord             // one dequoted shell word
)

var (
	percentAny = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	leftover   = regexp.MustCompile(`(?i)%(2e|2f|5c|00)`)
	schemeRe   = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.\-]*):(.*)$`)
	// A URL inside text: scheme://..., or http:host, which HTTP clients also accept.
	urlInText = regexp.MustCompile("(?i)[a-z][a-z0-9+.\\-]*://[^\\s\"'<>`]+|\\bhttps?:/*[^\\s/\"'<>`][^\\s\"'<>`]*")
	// Tokens are separated by space and by the punctuation code and SQL wrap paths in.
	tokenSep  = regexp.MustCompile("[\\t\\n\\v\\f\\r \\x{85}\\x{a0}\\x{1680}\\x{2000}-\\x{200a}\\x{2028}\\x{2029}\\x{202f}\\x{205f}\\x{3000}\\x{feff}\"'`()<>\\[\\]{},;|=]+")
	spaceRe   = regexp.MustCompile(`[\t\n\v\f\r \x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]`)
	trailing  = regexp.MustCompile(`[.,:;!?]+$`)
	urlTrail  = regexp.MustCompile(`[.,:;!?)\]}]+$`)
	drive     = regexp.MustCompile(`^[A-Za-z]:/`)
	extension = regexp.MustCompile(`[^./]\.[A-Za-z][A-Za-z0-9]{0,5}$`)
	numeric   = regexp.MustCompile(`^[0-9.:\-]*$`)
	letter    = regexp.MustCompile(`[A-Za-z]`)
	hostLike  = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_\-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_\-]*[a-z0-9_])?)*\.?(:[0-9]{1,5})?$|^\[[0-9a-f:.]+\](:[0-9]{1,5})?$`)
	dottedTLD = regexp.MustCompile(`^[a-z0-9_\-.]*\.[a-z]{2,}\.?(:[0-9]{1,5})?$`)
	scpLike   = regexp.MustCompile(`^(?:[^@/\s:]+@)?([A-Za-z0-9_.\-]+|\[[0-9A-Fa-f:.]+\]):([/~].*)?$`)
	userHost  = regexp.MustCompile(`^[^@/\s:]+@([A-Za-z0-9_.\-]+|\[[0-9A-Fa-f:.]+\])(:.*)?$`)
	stdBin    = regexp.MustCompile(`^/(usr/(local/)?)?s?bin/[^/]+$`)
	camel     = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	keySplit  = regexp.MustCompile(`[^A-Za-z0-9]+`)
	fieldSafe = regexp.MustCompile(`[^A-Za-z0-9_.\-]`)
)

var (
	mimeTypes = map[string]bool{"application": true, "text": true, "image": true, "audio": true, "video": true, "multipart": true, "font": true, "model": true, "message": true}
	// The last word of an argument's key says what its value names.
	pathWords = map[string]bool{"path": true, "paths": true, "file": true, "files": true, "filename": true, "filenames": true, "filepath": true,
		"dir": true, "dirs": true, "directory": true, "directories": true, "folder": true, "folders": true, "cwd": true, "workdir": true,
		"location": true, "dest": true, "destination": true, "src": true, "target": true, "targets": true}
	urlWords  = map[string]bool{"url": true, "urls": true, "uri": true, "uris": true, "href": true, "link": true, "links": true, "endpoint": true, "webhook": true, "callback": true}
	hostWords = map[string]bool{"host": true, "hosts": true, "hostname": true, "server": true, "ip": true, "addr": true, "address": true, "domain": true, "remote": true}
	// Their first operand is a pattern or a program, not a file.
	patternCommands = map[string]bool{"grep": true, "egrep": true, "fgrep": true, "rg": true, "ag": true, "sed": true, "awk": true, "gawk": true, "mawk": true, "nawk": true, "jq": true}
	hostCommands    = map[string]bool{"ssh": true, "scp": true, "sftp": true, "rsync": true, "ping": true, "telnet": true, "dig": true, "host": true, "nslookup": true, "mosh": true, "traceroute": true, "ftp": true}
)

// keyClass returns "path", "url", "host" or "" from the last word of key.
func keyClass(key string) string {
	words := keySplit.Split(strings.ToLower(camel.ReplaceAllString(key, "${1}_${2}")), -1)
	last := ""
	for _, w := range words {
		if w != "" {
			last = w
		}
	}
	switch {
	case pathWords[last]:
		return "path"
	case urlWords[last]:
		return "url"
	case hostWords[last]:
		return "host"
	}
	return ""
}

// bareFileWords are the key words whose value is a file name or path. The wider
// path words (location, target, dest) also hold city names and the like.
var bareFileWords = map[string]bool{"file": true, "files": true, "filename": true, "filenames": true, "filepath": true, "path": true, "paths": true}

// bareFileName reports whether t, the value of an argument named key, is a file name
// without a directory: it has an extension or is a dot file, and is not an address.
func bareFileName(key, t string) bool {
	words := keySplit.Split(strings.ToLower(camel.ReplaceAllString(key, "${1}_${2}")), -1)
	last := ""
	for _, w := range words {
		if w != "" {
			last = w
		}
	}
	if !bareFileWords[last] || strings.ContainsAny(t, ":@\\") || spaceRe.MatchString(t) || len(t) > 255 {
		return false
	}
	if strings.HasPrefix(t, ".") {
		return len(t) > 1 && t != ".."
	}
	return extension.MatchString(t)
}

func fieldName(key string) string {
	f := fieldSafe.ReplaceAllString(key, "_")
	if len(f) > 64 {
		f = f[:64]
	}
	if f == "" {
		return "arguments"
	}
	return f
}

// unfold undoes two layers of percent-encoding and maps fullwidth characters,
// ideographic full stops and backslashes, keeping case.
func unfold(s string) string {
	for range 2 {
		s = percentAny.ReplaceAllStringFunc(s, func(m string) string {
			n, _ := strconv.ParseUint(m[1:], 16, 8)
			return string(rune(n))
		})
	}
	return widen(s, true)
}

func widen(s string, backslash bool) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xFF01 && r <= 0xFF5E:
			return r - 0xFEE0
		case r == '。' || r == '｡':
			return '.'
		case r == '\\' && backslash:
			return '/'
		}
		return r
	}, s)
}

// tidyPath collapses "//" and "/./" and reports a ".." segment, a NUL byte or
// encoding left after two decodes (none of which an honest call needs).
func tidyPath(p string) (string, bool) {
	escapes := strings.ContainsRune(p, 0) || leftover.MatchString(p)
	p = slashRuns.ReplaceAllString(p, "/")
	for strings.Contains(p, "/./") {
		p = strings.ReplaceAll(p, "/./", "/")
	}
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	if strings.HasSuffix(p, "/.") {
		p = p[:len(p)-1]
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			escapes = true
		}
	}
	return p, escapes
}

// canonicalHost lower-cases a host, drops a trailing dot and writes IP addresses
// in one form. It returns false for anything a URL parser might read differently.
func canonicalHost(h string) (string, bool) {
	for range 2 {
		h = percentAny.ReplaceAllStringFunc(h, func(m string) string {
			n, _ := strconv.ParseUint(m[1:], 16, 8)
			return string(rune(n))
		})
	}
	h = strings.TrimRight(strings.ToLower(widen(h, false)), ".")
	if rest, ok := strings.CutPrefix(h, "["); ok {
		inner, _, _ := strings.Cut(rest, "]")
		v6, ok := parseIPv6(inner)
		if !ok {
			return "", false
		}
		parts := make([]string, 8)
		for i, g := range v6 {
			parts[i] = strconv.FormatUint(g, 16)
		}
		return "[" + strings.Join(parts, ":") + "]", true
	}
	if h == "" || !hostLike.MatchString(h) {
		return "", false
	}
	if v4, ok := parseIPv4(h); ok {
		return strconv.FormatUint(v4>>24, 10) + "." + strconv.FormatUint(v4>>16&255, 10) + "." + strconv.FormatUint(v4>>8&255, 10) + "." + strconv.FormatUint(v4&255, 10), true
	}
	return h, true
}

// canonicalURL returns the URL in one spelling: lower-case scheme and host, no
// user info, default port or fragment, and a decoded, tidied path. ok is false
// when raw is not a URL. If a backslash in the authority would be read as a path
// separator by one parser and not by another, both readings are returned.
func canonicalURL(raw string) (refs []ArgumentTarget, ok bool) {
	raw = widen(strings.TrimSpace(raw), false)
	m := schemeRe.FindStringSubmatch(raw)
	if m == nil || len(m[1]) == 1 {
		return nil, false
	}
	scheme, rest := strings.ToLower(m[1]), m[2]
	switch {
	case scheme == "file":
		rest = strings.TrimPrefix(rest, "//")
		if strings.HasPrefix(strings.ToLower(rest), "localhost/") {
			rest = rest[len("localhost"):]
		}
		if !strings.HasPrefix(rest, "/") {
			rest = "/" + rest
		}
		value, escapes := tidyPath(unfold(rest))
		return []ArgumentTarget{{Kind: "path", Value: value, Escapes: escapes}}, true
	case scheme == "http" || scheme == "https":
		rest = strings.TrimLeft(rest, `/\`)
	case strings.HasPrefix(rest, "//"):
		rest = rest[2:]
	default:
		return nil, false // mailto:, urn:, data: name no location
	}
	seen := map[string]bool{}
	for _, stops := range []string{`/?#\`, `/?#`} {
		end := strings.IndexAny(rest, stops)
		if end < 0 {
			end = len(rest)
		}
		if seen[strconv.Itoa(end)] {
			continue
		}
		seen[strconv.Itoa(end)] = true
		refs = append(refs, urlRef(scheme, rest[:end], rest[end:], raw))
	}
	return refs, true
}

func urlRef(scheme, authority, tail, raw string) ArgumentTarget {
	bad := ArgumentTarget{Kind: "url", Value: "invalid:" + raw, Escapes: true}
	if i := strings.LastIndexByte(authority, '@'); i >= 0 {
		authority = authority[i+1:]
	}
	host, port := authority, ""
	if strings.HasPrefix(host, "[") {
		if i := strings.IndexByte(host, ']'); i >= 0 && strings.HasPrefix(host[i+1:], ":") {
			host, port = host[:i+1], host[i+2:]
		}
	} else if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host, port = host[:i], host[i+1:]
	}
	if port != "" && !isDigits(port) {
		return bad
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	h, ok := canonicalHost(host)
	if !ok {
		return bad
	}
	if port != "" {
		h += ":" + port
	}
	tail, _, _ = strings.Cut(tail, "#")
	path, query, hasQuery := strings.Cut(tail, "?")
	path = unfold(path)
	path = strings.NewReplacer("?", "%3F", "#", "%23").Replace(path)
	path, escapes := tidyPath(path)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	value := scheme + "://" + h + path
	if hasQuery {
		value += "?" + query
	}
	return ArgumentTarget{Kind: "url", Value: value, Escapes: escapes}
}

// refScan collects what one call's arguments name.
type refScan struct {
	exec   bool   // shell, code or SQL tool
	shell  bool   // shell tool: its arguments are read word by word by shellScan
	sql    bool   // SQL tool: only string literals in a file or URL position count
	origin string // scheme://host of an http(s) target, for absolute paths
	base   string // last segment of the target, which a bare file name may repeat
	refs   []ArgumentTarget
}

func newRefScan(tool, target string) *refScan {
	r := &refScan{exec: sqlTool.MatchString(tool) || shellTool.MatchString(tool) || codeTool.MatchString(tool), shell: shellTool.MatchString(tool), sql: sqlTool.MatchString(tool)}
	if t := strings.TrimRight(strings.TrimSpace(target), "/"); t != "" {
		r.base = t[strings.LastIndexAny(t, "/\\")+1:]
	}
	if refs, ok := canonicalURL(target); ok && !r.exec && len(refs) == 1 && !refs[0].Escapes && strings.HasPrefix(refs[0].Value, "http") {
		parts := strings.SplitN(refs[0].Value, "/", 4) // scheme:, "", host, path
		r.origin = parts[0] + "//" + parts[2]
	}
	return r
}

func (r *refScan) add(field string, t ArgumentTarget) {
	t.Field = fieldName(field)
	if t.Kind == "path" && r.origin != "" && strings.HasPrefix(t.Value, "/") && !strings.HasPrefix(t.Value, "//") {
		t.Kind, t.Value = "url", r.origin+t.Value
	}
	r.refs = append(r.refs, t)
}

// value reads one argument: whole, when its key names a path, URL or host, and as text.
func (r *refScan) value(key, s string) {
	switch keyClass(key) {
	case "path":
		r.whole(key, s, false)
	case "url":
		r.whole(key, s, true)
	case "host":
		v := strings.TrimSpace(s)
		if refs, ok := canonicalURL(v); ok {
			for _, t := range refs {
				r.add(key, t)
			}
		} else if h, ok := canonicalHost(v); ok && !strings.ContainsAny(v, "@ /") {
			r.add(key, ArgumentTarget{Kind: "host", Value: h})
		}
	}
	switch {
	case r.shell:
	case r.sql:
		for _, lit := range sqlResourceLiterals(s) {
			r.text(key, lit, modeProseExec)
		}
	case r.exec:
		r.text(key, s, modeProseExec)
	default:
		r.text(key, s, modeProse)
	}
}

// whole reads a value that is meant to name a resource.
func (r *refScan) whole(key, s string, urlKey bool) {
	v := strings.TrimSpace(s)
	// A sentence is left to text, unless it starts like a path ("/data/My Files/x").
	if v == "" || (spaceRe.MatchString(v) && !strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "~") && !strings.HasPrefix(v, "../")) {
		return
	}
	if refs, ok := canonicalURL(v); ok {
		for _, t := range refs {
			r.add(key, t)
		}
		return
	}
	u := unfold(v)
	if strings.HasPrefix(u, "//") || (urlKey && dottedTLD.MatchString(strings.ToLower(strings.SplitN(u, "/", 2)[0]))) {
		if refs, ok := canonicalURL("https://" + strings.TrimLeft(v, `/\`)); ok {
			for _, t := range refs {
				t.Value = strings.TrimPrefix(t.Value, "https:")
				r.add(key, t)
			}
		}
		return
	}
	r.path(key, u, modeWord, true)
}

// text finds URLs and paths inside free text.
func (r *refScan) text(key, s string, mode int) {
	s = widen(s, false)
	for _, loc := range urlInText.FindAllStringIndex(s, 64) {
		u := urlTrail.ReplaceAllString(s[loc[0]:loc[1]], "")
		if refs, ok := canonicalURL(u); ok {
			for _, t := range refs {
				r.add(key, t)
			}
			s = s[:loc[0]] + strings.Repeat(" ", loc[1]-loc[0]) + s[loc[1]:]
		}
	}
	// Absolute paths with glob or brace characters would be cut apart at "[", "]" and "{".
	if strings.ContainsAny(s, "*?[]{}") {
		for _, loc := range globToken.FindAllStringSubmatchIndex(s, 64) {
			tok := trailing.ReplaceAllString(s[loc[2]:loc[3]], "")
			if len(tok) > maxGlobLen {
				r.add(key, ArgumentTarget{Kind: "path", Value: tok[:maxGlobLen], Escapes: true}) // too long to expand: refuse
			} else {
				r.path(key, unfold(tok), mode, false)
			}
			s = s[:loc[2]] + strings.Repeat(" ", loc[3]-loc[2]) + s[loc[3]:]
		}
	}
	for _, tok := range tokenSep.Split(s, -1) {
		if tok = trailing.ReplaceAllString(tok, ""); tok != "" {
			r.path(key, unfold(tok), mode, false)
		}
	}
}

// path classifies one decoded token. strict is set for values whose key names a path.
func (r *refScan) path(key, t string, mode int, strict bool) {
	if !strings.ContainsAny(t, "/~") && t != ".." {
		// A bare file name in a field named file or path: the tool resolves it from a
		// directory the gateway cannot see, so it is checked as written (payroll.xlsx is
		// not under hr/). Repeating the target's own name is fine.
		if strict && !r.exec && bareFileName(key, t) && strings.ToLower(t) != strings.ToLower(r.base) {
			r.add(key, ArgumentTarget{Kind: "path", Value: t})
		}
		return
	}
	// A brace list is several paths: /etc/{passwd,shadow}.
	if strings.Contains(t, "{") {
		if exps := expandPathBraces(t); len(exps) > 1 || exps[0] != t {
			for _, e := range exps {
				r.path(key, e, mode, strict)
			}
			return
		}
	}
	value, escapes := tidyPath(t)
	segs := []string{}
	for _, s := range strings.Split(value, "/") {
		if s != "" && s != "~" {
			segs = append(segs, s)
		}
		// [.][.] and .? can be read as "..".
		if globMatchesParent(s) {
			escapes = true
		}
	}
	home := t == "~" || strings.HasPrefix(t, "~/")
	absolute := strings.HasPrefix(t, "/") || drive.MatchString(t) || home || (strings.HasPrefix(t, "~") && strings.Contains(t, "/"))
	switch {
	case escapes:
	case absolute && (strict || mode == modeWord):
	case absolute:
		// In text, "/help" or "/" alone is more often prose than a path.
		if len(segs) < 2 || allNumeric(segs) {
			return
		}
	case strict && !r.exec:
	case mode != modeProse:
		return // relative to the working directory
	default:
		if len(segs) < 2 || allNumeric(segs) || !letter.MatchString(value) || (len(segs) == 2 && mimeTypes[strings.ToLower(segs[0])]) {
			return // 12/31, 1/2, image/png
		}
		if len(segs) == 2 && !extension.MatchString(segs[1]) {
			return // and/or, TCP/IP
		}
	}
	r.add(key, ArgumentTarget{Kind: "path", Value: value, Escapes: escapes})
}

// sqlFileWords precede a literal that names a file or URL.
var sqlFileWords = map[string]bool{"from": true, "to": true, "into": true, "infile": true, "outfile": true, "dumpfile": true, "location": true, "url": true, "stage": true}

// sqlResourceLiterals returns the string literals of src that sit where SQL takes
// a file or URL: after FROM, TO, INFILE and the like, or as a function argument.
// A literal compared with or inserted as data (= '/x', LIKE, IN, VALUES) does not.
func sqlResourceLiterals(src string) []string {
	var out []string
	for _, mysql := range []bool{false, true} {
		toks := lexSQL(src, mysql)
		var calls []bool // for each open parenthesis: is it a function call?
		for i, t := range toks {
			prev := sqlToken{}
			if i > 0 {
				prev = toks[i-1]
			}
			switch {
			case t.kind == 'p' && t.text == "(":
				calls = append(calls, prev.kind == 'w' && prev.text != "in" && prev.text != "values" && !sqlFileWords[prev.text])
			case t.kind == 'p' && t.text == ")":
				if len(calls) > 0 {
					calls = calls[:len(calls)-1]
				}
			case t.kind == 's':
				inCall := len(calls) > 0 && calls[len(calls)-1] && prev.kind == 'p' && (prev.text == "(" || prev.text == ",")
				if inCall || (prev.kind == 'w' && sqlFileWords[prev.text]) {
					out = append(out, t.text)
				}
			}
		}
	}
	return out
}

func allNumeric(segs []string) bool {
	for _, s := range segs {
		if !numeric.MatchString(s) {
			return false
		}
	}
	return true
}

// word reads one shell word.
func (r *refScan) word(field, w string) {
	if w == "" {
		return
	}
	if spaceRe.MatchString(w) {
		// A quoted argument with spaces is a path only if it starts like one.
		if !strings.HasPrefix(w, "/") && !strings.HasPrefix(w, "~/") && !strings.HasPrefix(w, "../") {
			return
		}
	}
	if refs, ok := canonicalURL(w); ok {
		for _, t := range refs {
			r.add(field, t)
		}
		return
	}
	// docker -v /src:/dst, PATH=/a:/b
	if strings.HasPrefix(w, "/") && strings.Contains(w, ":/") {
		for _, part := range strings.Split(w, ":") {
			r.path(field, part, modeWord, false)
		}
		return
	}
	if m := userHost.FindStringSubmatch(w); m != nil {
		r.hostWord(field, m[1])
		return
	}
	if m := scpLike.FindStringSubmatch(w); m != nil && m[2] != "" && (dottedTLD.MatchString(strings.ToLower(m[1])) || strings.HasPrefix(m[1], "[")) {
		r.hostWord(field, m[1])
		return
	}
	r.path(field, w, modeWord, false)
}

func (r *refScan) hostWord(field, h string) {
	if c, ok := canonicalHost(h); ok {
		r.add(field, ArgumentTarget{Kind: "host", Value: c})
	} else {
		r.add(field, ArgumentTarget{Kind: "host", Value: "invalid:" + h, Escapes: true})
	}
}

// result sorts and de-duplicates. Past maxRefs the call is refused rather than
// left partly unchecked.
func (r *refScan) result() []ArgumentTarget {
	sort.Slice(r.refs, func(i, j int) bool {
		a, b := r.refs[i], r.refs[j]
		if a.Field != b.Field {
			return a.Field < b.Field
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Value != b.Value {
			return a.Value < b.Value
		}
		return !a.Escapes && b.Escapes
	})
	out := []ArgumentTarget{}
	for i, t := range r.refs {
		if i > 0 && t == r.refs[i-1] {
			continue
		}
		out = append(out, t)
	}
	if len(out) > maxRefs {
		out = append(out[:maxRefs], ArgumentTarget{Field: "arguments", Kind: "path", Value: "too_many_references", Escapes: true})
	}
	return out
}

// shellWords checks the operands of one simple command and follows cd, so that
// "cd /etc && cat passwd" is seen as reading /etc/passwd.
func (s *shellScan) shellWords(words []word, redirs []string) {
	if len(words) == 0 {
		return
	}
	// The target and the prompt context are parsed as shell too, but name no argument.
	refs := s.refs
	if refs == nil || s.field == "" {
		refs = &refScan{}
	}
	name := commandName(words[0].text)
	if strings.Contains(words[0].text, "/") && !stdBin.MatchString(words[0].text) {
		refs.word(s.field, words[0].text)
	}
	pattern := !patternCommands[name] // true once the pattern operand has been passed
	skipNext := false
	var operands []string
	for _, w := range words[1:] {
		t := w.text
		switch {
		case skipNext:
			skipNext = false
			continue
		case !pattern && (t == "-e" || t == "--regexp" || t == "--expression"):
			skipNext, pattern = true, true
			continue
		case !pattern && strings.HasPrefix(t, "-"):
			continue
		case !pattern:
			pattern = true
			continue
		case strings.HasPrefix(t, "-"):
			k := strings.IndexByte(t, '=')
			if k < 0 {
				continue
			}
			t = t[k+1:]
		case assignment.MatchString(t):
			t = t[strings.IndexByte(t, '=')+1:]
		}
		operands = append(operands, t)
		if hostCommands[name] && (dottedTLD.MatchString(strings.ToLower(t)) || strings.HasPrefix(t, "[")) {
			refs.hostWord(s.field, t)
			continue
		}
		refs.word(s.field, t)
	}
	for _, t := range redirs {
		refs.word(s.field, t)
	}
	if name == "cd" || name == "pushd" {
		dir := ""
		if len(operands) > 0 {
			dir = operands[0]
		}
		switch {
		case dir == "" || dir == "-" || strings.Contains(dir, "$"):
			s.cwd = ""
		case strings.HasPrefix(dir, "/") || strings.HasPrefix(dir, "~") || s.cwd == "":
			s.cwd = dir
		default:
			s.cwd = s.cwd + "/" + dir
		}
		s.spend(len(s.cwd)) // a cd loop that outgrows the budget is refused
		return
	}
	if s.cwd != "" {
		for _, t := range append(operands, redirs...) {
			if t != "" && !strings.HasPrefix(t, "/") && !strings.HasPrefix(t, "~") && !strings.Contains(t, "://") && s.spend(len(s.cwd)+len(t)) {
				s.words = append(s.words, s.cwd+"/"+t)
			}
		}
	}
}
