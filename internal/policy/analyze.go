package policy

// The gateway parses commands, SQL and addresses here and hands the findings to the
// policy as input.analysis, because Rego cannot run a tokenizer. The regular
// expressions in opa.go and aegis.rego still run too, so a parser bug cannot allow a
// call they would deny. site/engine.js ports this file; keep them in step.

import (
	"encoding/json"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Analysis is what the parsers found in one tool call.
type Analysis struct {
	SQLWrite        bool `json:"sql_write"`
	ShellForbidden  bool `json:"shell_forbidden"`
	ProtectedTarget bool `json:"protected_target"`
	// InternalTarget: a loopback, link-local or private address (canonical.go). Denied
	// unless the agent holds the net:internal scope.
	InternalTarget  bool             `json:"internal_target,omitempty"`
	ArgumentTargets []ArgumentTarget `json:"argument_targets"` // references.go
}

// Tool kinds. The first two mirror sql_tool and shell_tool in policies/aegis.rego.
var (
	sqlTool   = regexp.MustCompile(`sql|postgres|sqlite|mariadb|snowflake|bigquery|clickhouse|(^|[^a-z0-9])(db|database)($|[^a-z0-9])`)
	shellTool = regexp.MustCompile(`shell|bash|command|terminal|subprocess|(^|[^a-z0-9])(exec|sh|zsh|cmd)($|[^a-z0-9])`)
	codeTool  = regexp.MustCompile(`python|(^|[^a-z0-9])(repl|interpreter)($|[^a-z0-9])|(run|exec|execute|eval)[^a-z0-9]?code|code[^a-z0-9]?(run|exec|interpreter|eval)|code[^a-z0-9]?sandbox|(run|exec|execute|eval|evaluate)[^a-z0-9]?(javascript|js|nodejs|typescript|deno|bun|ruby|perl|php|lua|julia|jupyter|notebook|snippet|cell)($|[^a-z0-9])|(^|[^a-z0-9])(javascript|js|node|nodejs|typescript|deno|bun|ruby|perl|php|lua|julia|jupyter)[^a-z0-9]?(code|script|snippet|eval|exec|execute|run|runner|sandbox|interpreter|console|cell)`)
)

// Limits on the parsers. Input past either one is refused rather than left unvetted.
const (
	maxDepth = 6
	maxWork  = 1 << 20 // bytes lexed, variables expanded and words examined
)

// Analyze parses the call. tool is matched by name to decide which parsers apply.
func Analyze(tool, target, payloadText string) Analysis {
	name := strings.ToLower(tool)
	texts, fields, hosts := extractTexts(target, payloadText)
	a := Analysis{}
	refs := newRefScan(name, target)
	sh := &shellScan{refs: refs}
	var built []string
	for i, t := range texts {
		// fields[i] is "" for the target and the prompt context, which are not arguments.
		field, rebuilt := strings.CutPrefix(fields[i], joined)
		sh.field = field
		if field != "" && !rebuilt {
			refs.value(field, t)
		}
		if sqlTool.MatchString(name) && sqlTextWrites(t, 0) {
			a.SQLWrite = true
		}
		if isShellTool(name) {
			sh.script(t, 0)
		}
		if codeTool.MatchString(name) {
			sh.code(t, 0)
			// Paths and commands the code builds from literals: '/et' + 'c/hosts'.
			spawns := codeSpawns.MatchString(strings.ToLower(t))
			for _, v := range foldCode(t) {
				built = append(built, v)
				if field != "" && !rebuilt {
					refs.text(field, v, modeProseExec)
				}
				if spawns {
					sh.script(v, 1)
				}
			}
		}
	}
	a.ShellForbidden = sh.forbidden
	a.ArgumentTargets = refs.result()
	a.ProtectedTarget = protectedTarget(target, append(texts, built...), sh.words, hosts)
	a.InternalTarget = internalTarget(target, append(texts, built...), sh.words, hosts)
	return a
}

// ------------------------------------------------------------------ payload

// extractTexts splits payload_text ("target {json arguments} context") into the
// strings worth parsing: every JSON string, argument vectors joined back into command
// lines, and the text around the JSON. fields holds each text's argument key, or ""
// for the target and the text around the JSON (the prompt context). Without JSON the
// payload is all arguments. hosts are values of address-like keys.
func extractTexts(target, payload string) (texts, fields, hosts []string) {
	// The payload starts with the target; skip it, so braces there cannot hide the JSON.
	if t := strings.TrimSpace(target); t != "" && strings.HasPrefix(payload, t) {
		texts, fields, payload = []string{t}, []string{""}, payload[len(t):]
	}
	start, end, value := findJSON(payload)
	if start < 0 {
		if p := strings.TrimSpace(payload); p != "" {
			return append(texts, p), append(fields, "payload"), nil
		}
		return texts, fields, nil
	}
	nested := 0
	var walk func(v any, key string)
	walk = func(v any, key string) {
		switch x := v.(type) {
		case string:
			texts, fields = append(texts, x), append(fields, argKey(key))
			if addressKeys[strings.ToLower(key)] {
				hosts = append(hosts, x)
			}
			// Some tools take their arguments as a JSON string.
			if t := strings.TrimSpace(x); nested < 16 && (strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")) {
				var inner any
				if json.Unmarshal([]byte(t), &inner) == nil {
					nested++
					walk(inner, key)
				}
			}
		case []any:
			if argv, ok := stringList(x); ok {
				texts, fields = append(texts, quoteAll(argv)), append(fields, joined+argKey(key))
			}
			for _, item := range x {
				walk(item, key)
			}
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			// {"command": "rm", "args": ["-rf", "/"]}
			for _, k := range keys {
				head, ok := x[k].(string)
				if !ok || !commandKeys[strings.ToLower(k)] {
					continue
				}
				for _, other := range keys {
					if list, ok := x[other].([]any); ok {
						if argv, ok := stringList(list); ok {
							texts, fields = append(texts, head+" "+quoteAll(argv)), append(fields, joined+argKey(k))
						}
					}
				}
			}
			for _, k := range keys {
				walk(x[k], k)
			}
		}
	}
	walk(value, "")
	for _, rest := range []string{payload[:start], payload[end:]} {
		if strings.TrimSpace(rest) != "" {
			texts, fields = append(texts, strings.TrimSpace(rest)), append(fields, "")
		}
	}
	return texts, fields, hosts
}

// joined marks a command line rebuilt from an argument vector. Its words are
// checked by the shell parser; its elements are also read one by one.
const joined = "\x00"

// argKey names an argument; a value with no key of its own is "arguments".
func argKey(key string) string {
	if key == "" {
		return "arguments"
	}
	return key
}

var (
	addressKeys = map[string]bool{"url": true, "uri": true, "host": true, "hostname": true, "ip": true, "address": true, "addr": true, "endpoint": true, "server": true}
	commandKeys = map[string]bool{"command": true, "cmd": true, "program": true, "executable": true, "binary": true}
)

// findJSON returns the span and value of the first JSON object in s.
func findJSON(s string) (int, int, any) {
	for i, tries := 0, 0; i < len(s) && tries < 8; i++ {
		if s[i] != '{' {
			continue
		}
		tries++
		dec := json.NewDecoder(strings.NewReader(s[i:]))
		var v any
		if err := dec.Decode(&v); err == nil {
			return i, i + int(dec.InputOffset()), v
		}
	}
	return -1, -1, nil
}

func stringList(x []any) ([]string, bool) {
	out := make([]string, 0, len(x))
	for _, item := range x {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out, len(out) > 0
}

func quoteAll(argv []string) string {
	q := make([]string, len(argv))
	for i, a := range argv {
		q[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(q, " ")
}

// -------------------------------------------------------------------- shell

type word struct {
	text    string
	quoted  bool // any part was quoted or escaped
	dynamic bool // built by command substitution
}

type command struct {
	words   []word
	piped   bool     // reads the previous command's output
	herestr []string // <<< operands
	redirs  []string // other redirection operands
	heredoc bool
	// Filled only for an allowlist scan (allowlist.go).
	allowRedirs []redir
	body        string // here-document bodies
	rawDoc      bool   // a here-document delimiter was quoted, so its body is not expanded
}

type shellScan struct {
	forbidden bool
	words     []string // every dequoted word, for the protected-path check
	work      int
	refs      *refScan   // paths and hosts in the words (references.go)
	field     string     // the argument being parsed
	cwd       string     // the directory set by the last cd
	allow     *allowScan // set only by CheckCommands; nil leaves the denylist scan as it was
}

// refuse marks input the parsers will not vet.
func (s *shellScan) refuse() {
	s.forbidden = true
	if s.allow != nil {
		s.allow.opaque("too large or too deeply nested to vet")
	}
}

// spend charges n units, so nesting, "find -exec find -exec" and a=$a$a cannot run away.
func (s *shellScan) spend(n int) bool {
	if s.work += n + 16; s.work > maxWork {
		s.refuse()
		return false
	}
	return true
}

// script lexes src as POSIX shell and checks every simple command in it.
func (s *shellScan) script(src string, depth int) {
	if depth > maxDepth || !s.spend(len(src)) {
		s.refuse() // too deeply nested to vet
		return
	}
	for _, c := range s.lex(src, depth) {
		s.command(c, src, depth)
	}
}

// matchClose returns the index of the ")" or "`" that closes the substitution
// starting at src[i], or len(src).
func matchClose(src string, i int, closer byte) int {
	depth, quote := 0, byte(0)
	for ; i < len(src); i++ {
		c := src[i]
		switch {
		case c == '\\' && quote != '\'':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == closer && depth == 0:
			return i
		case c == '\'' || c == '"':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
		}
	}
	return len(src)
}

var rawDisk = regexp.MustCompile(`^/dev/(sd|hd|vd|xvd|nvme|mmcblk|disk)`)

var assignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\+?=`)

func (s *shellScan) lex(src string, depth int) []command {
	var cmds []command
	cur := command{}
	vars := map[string]string{}
	var b strings.Builder
	w := word{}
	have := false
	redirect := ""          // operator waiting for its operand
	var docs []heredocDelim // allowlist scan: here-documents waiting for the next line

	endWord := func() {
		if !have {
			return
		}
		w.text = b.String()
		b.Reset()
		have = false
		s.words = append(s.words, w.text)
		switch redirect {
		case "<<<":
			cur.herestr = append(cur.herestr, w.text)
		case "":
			if assignment.MatchString(w.text) && onlyAssignments(cur.words) {
				k, v, _ := strings.Cut(w.text, "=")
				vars[strings.TrimSuffix(k, "+")] = v
			}
			cur.words = append(cur.words, expandBraces(w)...)
		default:
			cur.redirs = append(cur.redirs, w.text)
			if s.allow != nil {
				cur.allowRedirs = append(cur.allowRedirs, redir{op: redirect, target: w})
				if strings.HasPrefix(redirect, "<<") && redirect != "<<<" {
					docs = append(docs, heredocDelim{word: w.text, strip: strings.HasPrefix(redirect, "<<-"), quoted: w.quoted, owner: len(cmds)})
				}
			}
			if strings.Contains(w.text, "/dev/tcp/") || strings.Contains(w.text, "/dev/udp/") || (strings.Contains(redirect, ">") && rawDisk.MatchString(w.text)) {
				s.forbidden = true
			}
		}
		redirect = ""
		w = word{}
	}
	endCommand := func(pipe bool) {
		endWord()
		if len(cur.words) > 0 || len(cur.herestr) > 0 || len(cur.allowRedirs) > 0 {
			cmds = append(cmds, cur)
		}
		cur = command{piped: pipe}
		redirect = ""
	}
	add := func(t string) { b.WriteString(t); have = true }
	sub := func(start int, closer byte) int {
		end := matchClose(src, start, closer)
		if s.allow != nil && closer == ')' && start < len(src) && src[start] == '(' {
			s.allow.arithmetic(s, src[start:end], depth+1) // $(( ... ))
			w.dynamic = true
			add("$()")
			return end
		}
		s.script(src[start:end], depth+1)
		w.dynamic = true
		add("$()")
		return end
	}
	// variable expands $name or ${...} at src[i] and returns the last index used.
	variable := func(i int, inQuotes bool) int {
		j := i + 1
		name, def := "", ""
		switch {
		case j < len(src) && src[j] == '{':
			end := strings.IndexByte(src[j:], '}')
			if end < 0 {
				add("$")
				return i
			}
			name = src[j+1 : j+end]
			if k := strings.IndexAny(name, ":-="); k >= 0 {
				name, def = name[:k], strings.TrimLeft(name[k:], ":-=")
			}
			j += end
		default:
			for j < len(src) && (src[j] == '_' || isAlnum(src[j])) {
				j++
			}
			name = src[i+1 : j]
			j--
		}
		if name == "" {
			add("$")
			return i
		}
		if strings.Contains(def, "$(") || strings.Contains(def, "`") {
			s.script(def, depth+1)
			w.dynamic = true
		}
		value, known := vars[name]
		if !known {
			value = def
		}
		if !s.spend(len(value)) {
			return j
		}
		if strings.Contains(value, "$()") { // assigned from a substitution
			w.dynamic = true
		}
		switch {
		case name == "IFS" && !inQuotes:
			endWord()
		case known || def != "":
			if inQuotes {
				add(value)
				break
			}
			for k, part := range strings.Fields(value) {
				if k > 0 {
					endWord()
				}
				add(part)
			}
		default:
			add("$" + name)
		}
		return j
	}

	for i := 0; i < len(src); i++ {
		c := src[i]
		next := byte(0)
		if i+1 < len(src) {
			next = src[i+1]
		}
		switch {
		case c == '\\':
			if next == '\n' {
				i++
			} else if next != 0 {
				w.quoted = true
				add(string([]byte{next}))
				i++
			}
		case c == '\'':
			end := strings.IndexByte(src[i+1:], '\'')
			if end < 0 {
				end = len(src) - i - 1
			}
			w.quoted = true
			add(src[i+1 : i+1+end])
			i += end + 1
		case c == '$' && next == '\'':
			j := i + 2
			for j < len(src) && src[j] != '\'' {
				if src[j] == '\\' {
					j++
				}
				j++
			}
			w.quoted = true
			add(ansiC(src[i+2 : min(j, len(src))]))
			i = j
		case c == '"' || (c == '$' && next == '"'):
			if c == '$' {
				i++
			}
			w.quoted = true
			add("")
			for i++; i < len(src) && src[i] != '"'; i++ {
				switch {
				case src[i] == '\\' && i+1 < len(src) && strings.IndexByte("\"\\$`\n", src[i+1]) >= 0:
					i++
					if src[i] != '\n' {
						add(src[i : i+1])
					}
				case src[i] == '`':
					i = sub(i+1, '`')
				case src[i] == '$' && i+1 < len(src) && src[i+1] == '(':
					i = sub(i+2, ')')
				case src[i] == '$':
					i = variable(i, true)
				default:
					add(src[i : i+1])
				}
			}
		case c == '`':
			i = sub(i+1, '`')
		case c == '$' && next == '(':
			i = sub(i+2, ')')
		case c == '$':
			i = variable(i, false)
		case (c == '<' || c == '>') && next == '(':
			i = sub(i+2, ')')
		case c == '#' && !have:
			for i+1 < len(src) && src[i+1] != '\n' {
				i++
			}
		case c == ' ' || c == '\t' || c == '\r':
			endWord()
		case c == '\n' && len(docs) > 0:
			endCommand(false)
			i = readHeredocs(src, i, docs, cmds)
			docs = nil
		case c == '\n' || c == ';' || c == '(' || c == ')':
			endCommand(false)
		case c == '|':
			if next == '|' {
				endCommand(false)
				i++
			} else {
				endCommand(true)
				if next == '&' {
					i++
				}
			}
		case c == '&' && next != '>':
			endCommand(false)
			if next == '&' {
				i++
			}
		case c == '<' || c == '>' || c == '&':
			if have && isDigits(b.String()) { // 2>file
				b.Reset()
				have = false
			}
			endWord()
			j := i
			for j < len(src) && strings.IndexByte("<>&|", src[j]) >= 0 {
				j++
			}
			redirect = src[i:j]
			if strings.HasPrefix(redirect, "<<") && redirect != "<<<" {
				cur.heredoc = true
			}
			i = j - 1
		default:
			add(src[i : i+1])
		}
	}
	endCommand(false)
	return cmds
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func onlyAssignments(words []word) bool {
	for _, w := range words {
		if !assignment.MatchString(w.text) && w.text != "export" {
			return false
		}
	}
	return true
}

var ansiEscape = regexp.MustCompile(`\\(x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|[0-7]{1,3}|.)`)

func ansiC(s string) string {
	return ansiEscape.ReplaceAllStringFunc(s, func(m string) string {
		body, base := m[1:], 8
		switch body[0] {
		case 'x', 'u':
			if len(body) == 1 {
				return body
			}
			body, base = body[1:], 16
		case 'n':
			return "\n"
		case 't':
			return "\t"
		}
		if n, err := strconv.ParseInt(body, base, 32); err == nil {
			return string(rune(n))
		}
		return body
	})
}

var braces = regexp.MustCompile(`^([^{}]*)\{([^{}]*,[^{}]*)\}([^{}]*)$`)

// expandBraces turns an unquoted {curl,example.com} into its words.
func expandBraces(w word) []word {
	m := braces.FindStringSubmatch(w.text)
	if w.quoted || m == nil {
		return []word{w}
	}
	var out []word
	for i, part := range strings.Split(m[2], ",") {
		if i == 32 {
			break
		}
		if t := m[1] + part + m[3]; t != "" {
			out = append(out, word{text: t})
		}
	}
	return out
}

var (
	keywords = map[string]bool{"if": true, "then": true, "else": true, "elif": true, "while": true, "until": true, "do": true, "!": true, "{": true, "}": true, "export": true, "coproc": true}
	wrappers = map[string]bool{"sudo": true, "doas": true, "env": true, "nohup": true, "nice": true, "ionice": true, "timeout": true, "stdbuf": true, "setsid": true,
		"command": true, "builtin": true, "exec": true, "xargs": true, "time": true, "chroot": true, "flock": true, "busybox": true, "toybox": true, "watch": true,
		"strace": true, "ltrace": true, "parallel": true, "unshare": true, "nsenter": true, "runuser": true, "su": true}
	findStops    = map[string]bool{";": true, "+": true, "-exec": true, "-execdir": true, "-ok": true, "-okdir": true}
	shells       = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "ash": true, "fish": true, "csh": true, "tcsh": true}
	networkTools = map[string]bool{"curl": true, "wget": true, "nc": true, "ncat": true, "netcat": true, "socat": true}
	destroyers   = map[string]bool{"wipefs": true, "shred": true}
	remoteShells = map[string]bool{"ssh": true, "env": true, "watch": true, "parallel": true, "flock": true}
	interpreter  = regexp.MustCompile(`^(python[0-9.]*|pypy[0-9.]*|perl|ruby|node|nodejs|deno|php)$`)
)

func commandName(t string) string {
	t = strings.ToLower(t)
	return t[strings.LastIndexByte(t, '/')+1:]
}

// shortFlag reports whether args hold a single-dash cluster containing any of letters.
func shortFlag(args []word, letters string) int {
	for i, a := range args {
		if a.text == "--" {
			break
		}
		if len(a.text) > 1 && a.text[0] == '-' && a.text[1] != '-' && strings.ContainsAny(a.text[1:], letters) {
			return i
		}
	}
	return -1
}

func (s *shellScan) command(c command, src string, depth int) {
	if s.allow != nil {
		s.allow.command(s, c, depth)
	}
	words := c.words
	for len(words) > 0 && (keywords[words[0].text] || assignment.MatchString(words[0].text)) {
		words = words[1:]
	}
	if len(words) > 2 && words[0].text == "function" {
		words = words[2:]
		for len(words) > 0 && keywords[words[0].text] {
			words = words[1:]
		}
	}
	if len(words) == 0 {
		return
	}
	s.shellWords(words, c.redirs)
	// A command name assembled by substitution or a glob cannot be vetted.
	if n := commandName(words[0].text); words[0].dynamic || (!words[0].quoted && strings.Contains(words[0].text, "/") && strings.ContainsAny(n, "*?[")) {
		s.forbidden = true
	}
	s.argv(words, c, src, depth)
	// After a wrapper (sudo -u x, xargs -n1, timeout 5) any later word may be the command.
	if wrappers[commandName(words[0].text)] {
		for i := 1; i < len(words) && i < 64; i++ {
			s.argv(words[i:], c, src, depth)
		}
	}
}

func (s *shellScan) argv(words []word, c command, src string, depth int) {
	if depth > maxDepth || !s.spend(len(words)) {
		s.refuse()
		return
	}
	name, args := commandName(words[0].text), words[1:]
	if name == "$shell" || name == "$bash" {
		name = "sh"
	}
	// These hand a string to a shell.
	if remoteShells[name] {
		var all []string
		for _, a := range args {
			all = append(all, a.text)
			if strings.Contains(a.text, " ") {
				s.script(a.text, depth+1)
			}
		}
		if name == "ssh" && len(all) > 2 {
			s.script(strings.Join(all[1:], " "), depth+1)
		}
	}
	switch {
	case name == "rm":
		if shortFlag(args, "rR") >= 0 {
			s.forbidden = true
		}
		for _, a := range args {
			if len(a.text) > 2 && strings.HasPrefix("--recursive", a.text) {
				s.forbidden = true
			}
		}
	case name == "find":
		for i, a := range args {
			switch a.text {
			case "-delete":
				s.forbidden = true
			case "-exec", "-execdir", "-ok", "-okdir":
				if i+1 < len(args) {
					if n := commandName(args[i+1].text); n == "rm" || n == "unlink" || n == "rmdir" {
						s.forbidden = true
					}
					// Only this -exec's own command, so the cost stays linear.
					end := i + 2
					for end < len(args) && !findStops[args[end].text] {
						end++
					}
					s.command(command{words: args[i+1 : end]}, src, depth+1)
				}
			}
		}
	case strings.HasPrefix(name, "mkfs") || destroyers[name] || networkTools[name]:
		s.forbidden = true
	case name == "dd":
		for _, a := range args {
			if strings.HasPrefix(a.text, "if=") || strings.HasPrefix(a.text, "of=/dev/") {
				s.forbidden = true
			}
		}
	case shells[name] || name == "su":
		if c.piped && name != "su" {
			s.forbidden = true
		}
		if i := shortFlag(args, "c"); i >= 0 {
			for _, a := range args[i+1:] {
				if !strings.HasPrefix(a.text, "-") {
					s.script(a.text, depth+1)
					break
				}
			}
		}
		for _, h := range c.herestr {
			s.script(h, depth+1)
		}
	case name == "awk" || name == "gawk" || name == "mawk" || name == "nawk":
		for _, a := range args {
			s.code(a.text, depth+1)
		}
	case name == "eval" || name == "trap":
		for _, a := range args {
			s.script(a.text, depth+1)
		}
	case name == "alias":
		for _, a := range args {
			if _, v, ok := strings.Cut(a.text, "="); ok {
				s.script(v, depth+1)
			}
		}
	case (name == "source" || name == ".") && c.piped:
		s.forbidden = true
	case interpreter.MatchString(name):
		if c.piped && readsStdin(args) {
			s.forbidden = true
		}
		if i := shortFlag(args, "ce"); i >= 0 {
			flag := args[i].text
			if attached := flag[strings.IndexAny(flag, "ce")+1:]; len(attached) > 2 {
				s.code(attached, depth+1)
			}
			if i+1 < len(args) {
				s.code(args[i+1].text, depth+1)
			}
		}
		for _, h := range c.herestr {
			s.code(h, depth+1)
		}
		if c.heredoc {
			body := src
			if c.body != "" {
				body = c.body
			}
			s.code(body, depth+1)
		}
	}
}

// readsStdin reports whether an interpreter given these arguments runs its input.
func readsStdin(args []word) bool {
	for _, a := range args {
		if a.text == "-" {
			return true
		}
		if a.text == "-c" || a.text == "-e" || a.text == "-m" || !strings.HasPrefix(a.text, "-") {
			return false
		}
	}
	return true
}

var (
	codeForbidden = regexp.MustCompile(`\brmtree\b|\bremovedirs\b|\brm_rf?\b|\bremove_entry_secure\b|\b(rm|rmsync|rmdir|rmdirsync)\s*\([^)]*recursive|\burlopen\b|\burlretrieve\b|\brequests\.(get|post|put|patch|delete|request)\b|\bhttp\.client\b|\bsocket\.(socket|create_connection)\b|\bhttpx\.|\baiohttp\b|\bfetch\s*\(|\baxios\b|\bxmlhttprequest\b|\bhttps?\.(get|request)\b|\bnet\.(connect|createconnection|socket)\b|\bnew websocket\b|\b(?:from|require\s*\()\s*['"](?:node:)?(?:https?|net|tls|dgram|http2)['"]`)
	codeSpawns    = regexp.MustCompile("subprocess|os\\.system|os\\.popen|os\\.exec|os\\.spawn|child_process|execsync|spawnsync|execfile|\\bspawn\\s*\\(|deno\\.(run|command)|bun\\.(spawn|spawnsync)|\\bsystem\\b|\\bpopen\\b|`")
	codeString    = regexp.MustCompile("'((?:[^'\\\\\n]|\\\\.)*)'|\"((?:[^\"\\\\\n]|\\\\.)*)\"|`([^`]*)`")
)

// code checks a program in Python, JavaScript, Ruby or Perl.
func (s *shellScan) code(src string, depth int) {
	if depth > maxDepth || !s.spend(len(src)) {
		s.refuse()
		return
	}
	low := strings.ToLower(src)
	if codeForbidden.MatchString(low) {
		s.forbidden = true
	}
	if s.allow != nil {
		s.allow.code(low)
		return
	}
	if !codeSpawns.MatchString(low) {
		return
	}
	var lits []string
	for _, m := range codeString.FindAllStringSubmatch(src, 64) {
		lit := ansiC(m[1]+m[2]) + m[3]
		lits = append(lits, lit)
		s.script(lit, depth+1)
	}
	// subprocess.run(["rm", "-rf", "/"]), cp.spawnSync('rm', ['-rf', '/']): the command
	// starts at some literal, with earlier ones (require('child_process')) before it.
	for i := 0; i < len(lits)-1 && i < 8; i++ {
		s.script(strings.Join(lits[i:], " "), depth+1)
	}
}

// ---------------------------------------------------------------------- SQL

type sqlToken struct {
	kind byte // w(ord), i(dentifier in quotes), s(tring), p(unctuation)
	text string
}

var dollarTag = regexp.MustCompile(`^\$([A-Za-z_][A-Za-z0-9_]*)?\$`)

// lexSQL tokenizes src. mysql selects backslash escapes, "#" comments and
// non-nesting block comments; otherwise PostgreSQL rules apply.
func lexSQL(src string, mysql bool) []sqlToken {
	var out []sqlToken
	for i := 0; i < len(src); i++ {
		c := src[i]
		next := byte(0)
		if i+1 < len(src) {
			next = src[i+1]
		}
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
		case (c == '-' && next == '-') || (mysql && c == '#'):
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '/' && next == '*':
			if i+2 < len(src) && src[i+2] == '!' { // MySQL runs the body of /*! ... */
				for i += 2; i+1 < len(src) && src[i+1] >= '0' && src[i+1] <= '9'; {
					i++
				}
				continue
			}
			depth := 1
			for i += 2; i < len(src) && depth > 0; i++ {
				if strings.HasPrefix(src[i:], "*/") {
					depth--
					i++
				} else if !mysql && strings.HasPrefix(src[i:], "/*") {
					depth++
					i++
				}
			}
			i--
		case c == '\'' || c == '"' || c == '`':
			escapes := mysql && c != '`'
			if n := len(out); c == '\'' && n > 0 && out[n-1].text == "e" && i > 0 && (src[i-1] == 'e' || src[i-1] == 'E') {
				escapes = true
				out = out[:n-1]
			}
			var b strings.Builder
			for i++; i < len(src); i++ {
				if escapes && src[i] == '\\' && i+1 < len(src) {
					i++
				} else if src[i] == c {
					if i+1 < len(src) && src[i+1] == c {
						i++
					} else {
						break
					}
				}
				b.WriteByte(src[i])
			}
			kind := byte('s')
			if c != '\'' {
				kind = 'i'
			}
			out = append(out, sqlToken{kind, b.String()})
		case c == '$' && !mysql && dollarTag.MatchString(src[i:]):
			tag := dollarTag.FindString(src[i:])
			body := src[i+len(tag):]
			end := strings.Index(body, tag)
			if end < 0 {
				end = len(body)
			}
			out = append(out, sqlToken{'s', body[:end]})
			i += len(tag) + end + len(tag) - 1
		case c == '_' || isAlnum(c) || c >= 0x80:
			j := i
			for j < len(src) && (src[j] == '_' || src[j] == '$' || isAlnum(src[j]) || src[j] >= 0x80) {
				j++
			}
			out = append(out, sqlToken{'w', strings.ToLower(src[i:j])})
			i = j - 1
		default:
			out = append(out, sqlToken{'p', src[i : i+1]})
		}
	}
	return out
}

var (
	sqlObjects = map[string]bool{"table": true, "database": true, "schema": true, "view": true, "index": true, "function": true, "procedure": true,
		"trigger": true, "user": true, "role": true, "sequence": true, "type": true, "extension": true, "tablespace": true, "policy": true, "owned": true,
		"system": true, "server": true, "publication": true, "subscription": true, "domain": true, "event": true, "rule": true, "cast": true,
		"aggregate": true, "operator": true, "language": true, "collation": true, "synonym": true, "login": true, "group": true, "foreign": true,
		"privileges": true, "conversion": true, "statistics": true, "access": true}
	sqlModifiers = map[string]bool{"or": true, "replace": true, "temp": true, "temporary": true, "materialized": true, "unlogged": true, "global": true,
		"local": true, "unique": true, "clustered": true, "nonclustered": true, "definer": true, "recursive": true, "constraint": true, "default": true}
	beforeVerb = map[string]bool{"explain": true, "analyze": true, "analyse": true, "verbose": true, "then": true, "else": true, "begin": true, "loop": true}
)

// sqlTextWrites reports whether src, read as SQL, changes data, schema or grants.
func sqlTextWrites(src string, depth int) bool {
	if depth > 3 {
		return true
	}
	for _, mysql := range []bool{false, true} {
		toks := lexSQL(src, mysql)
		start := 0
		for i := 0; i <= len(toks); i++ {
			if i == len(toks) || toks[i].text == ";" && toks[i].kind == 'p' {
				if statementWrites(toks[start:i], depth) {
					return true
				}
				start = i + 1
			}
		}
	}
	return false
}

func statementWrites(st []sqlToken, depth int) bool {
	at := func(i int) sqlToken {
		if i >= 0 && i < len(st) {
			return st[i]
		}
		return sqlToken{}
	}
	// last holds where each word last appears, so "followed by" is a lookup.
	last := map[string]int{}
	for i, t := range st {
		if t.kind == 'w' {
			last[t.text] = i
		}
	}
	later := func(i int, words ...string) bool {
		return slices.ContainsFunc(words, func(w string) bool { p, ok := last[w]; return ok && p > i })
	}
	named := func(t sqlToken) bool { return t.kind == 'w' || t.kind == 'i' }
	level, selects := 0, map[int]bool{} // parenthesis depth; levels inside a SELECT
	copying, prepared := false, false
	for i, t := range st {
		prev, next := at(i-1), at(i+1)
		switch {
		case t.kind == 'p' && t.text == "(":
			level++
			selects[level] = false
		case t.kind == 'p' && t.text == ")":
			selects[level] = false
			level--
		case t.kind == 's' && prepared && sqlTextWrites(t.text, depth+1):
			return true
		case t.kind == 'w' && t.text == "into" && selects[level]:
			return true // SELECT ... INTO creates a table or writes a file
		case t.kind == 'w' && copying && (t.text == "to" || t.text == "from") && (next.text == "program" || next.kind == 's'):
			return true
		}
		verb := i == 0 || (prev.kind == 'p' && (prev.text == "(" || prev.text == ")")) || (prev.kind == 'w' && beforeVerb[prev.text])
		if t.kind != 'w' || !verb {
			continue
		}
		call := next.kind == 'p' && next.text == "("
		switch t.text {
		case "insert", "upsert":
			if !call && later(i, "into", "values", "select", "set") {
				return true
			}
		case "replace":
			if !call && later(i, "into", "values", "set") {
				return true
			}
		case "merge", "load":
			if later(i, "into", "using") {
				return true
			}
		case "update":
			if later(i, "set") {
				return true
			}
		case "delete":
			if later(i, "from") || (named(next) && (i+2 == len(st) || at(i+2).text == "where")) {
				return true
			}
		case "drop", "alter", "create", "rename", "comment", "reindex":
			j := i + 1
			for j < len(st) && (sqlModifiers[at(j).text] || at(j).text == "=" || at(j).text == "if") {
				j++
			}
			if sqlObjects[at(j).text] || (t.text == "comment" && at(j).text == "on") {
				return true
			}
		case "refresh", "reassign", "import":
			if next.text == map[string]string{"refresh": "materialized", "reassign": "owned", "import": "foreign"}[t.text] {
				return true
			}
		case "bulk":
			if next.text == "insert" {
				return true
			}
		case "truncate":
			if named(next) {
				return true
			}
		case "grant", "revoke":
			if later(i, "on", "to", "from") {
				return true
			}
		case "attach", "detach":
			if named(next) || next.kind == 's' {
				return true
			}
		case "shutdown":
			if i+1 == len(st) {
				return true
			}
		case "copy":
			copying = true
		case "select":
			selects[level] = true
		case "call":
			if named(next) {
				return true
			}
		case "do", "exec", "execute":
			// Procedures and dynamic SQL can write anything.
			if next.kind == 's' || call || named(next) {
				return true
			}
		case "prepare":
			prepared = true
		}
	}
	return false
}
