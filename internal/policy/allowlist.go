package policy

// An agent's allowed_commands turns the shell and code checks from a denylist into
// an allowlist. CheckCommands lexes the call with the same parser as analyze.go,
// collects every command the call would run (each part of a pipeline, list, subshell,
// substitution, bash -c string, wrapper such as env, sudo or xargs, and find -exec)
// and denies the call if any one of them is not on the list, or if the call holds
// something the parser cannot vet. Only a call by an agent whose token carries
// allowed_commands is checked; without it nothing here runs. site/engine.js ports
// this file; keep them in step.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/Aryanshanu/aegis/internal/models"
)

// CommandCheck is what CheckCommands found. The gateway sends it to OPA as
// input.command_check; aegis.rego allows a command tool call by an agent with an
// allowlist only if Allowed is true and every name in Commands is on the list.
type CommandCheck struct {
	Allowed  bool     `json:"allowed"`
	Commands []string `json:"commands"` // every command name checked, sorted
	Denied   []string `json:"denied"`   // why the call is denied, sorted
}

// Tools that run a command line but are not named for a shell: execute, run_script,
// spawn_process, pwsh. SQL and code tools keep their own checks.
var shellToolExtra = regexp.MustCompile(`(^|[^a-z0-9])((execute|run|spawn)([^a-z0-9]?(script|process|program))?|pwsh)$`)

// isShellTool mirrors shell_tool in policies/aegis.rego. name is lower case.
func isShellTool(name string) bool {
	return shellTool.MatchString(name) || (shellToolExtra.MatchString(name) && !sqlTool.MatchString(name) && !codeTool.MatchString(name))
}

// commandTool mirrors command_tool in policies/aegis.rego.
func commandTool(name string) bool { return isShellTool(name) || codeTool.MatchString(name) }

// ToolKinds reports which parsers apply to a tool name: SQL, shell-like, or code execution.
func ToolKinds(tool string) (sql, shell, code bool) {
	name := strings.ToLower(tool)
	return sqlTool.MatchString(name), isShellTool(name), codeTool.MatchString(name)
}

// Limits on an allowlist, checked when a token is minted.
const (
	maxCommandRules = 256
	maxRuleLen      = 1024
)

// ValidateCommandRules rejects an allowlist the matcher would read differently from
// its author: a blank or spaced command name, or "..." anywhere but last.
func ValidateCommandRules(rules []models.CommandRule) error {
	if len(rules) > maxCommandRules {
		return fmt.Errorf("allowed_commands: at most %d entries", maxCommandRules)
	}
	for _, r := range rules {
		if r.Command == "" || len(r.Command) > maxRuleLen || strings.IndexFunc(r.Command, unicode.IsSpace) >= 0 || strings.ContainsRune(r.Command, 0) {
			return fmt.Errorf("allowed_commands: %q is not a command name", r.Command)
		}
		for _, p := range r.Args {
			tokens := strings.Fields(p)
			if len(p) > maxRuleLen || strings.ContainsRune(p, 0) {
				return fmt.Errorf("allowed_commands: %s: argument pattern too long", r.Command)
			}
			for i, t := range tokens {
				if t == "..." && i != len(tokens)-1 {
					return fmt.Errorf("allowed_commands: %s: \"...\" must be the last token of %q", r.Command, p)
				}
			}
		}
	}
	return nil
}

// CheckCommands checks a call against rules. It returns nil when rules is nil (no
// allowlist) or the tool is not a shell-like or code tool.
func CheckCommands(rules []models.CommandRule, tool, target, payload string) *CommandCheck {
	name := strings.ToLower(tool)
	if rules == nil || !commandTool(name) {
		return nil
	}
	a := &allowScan{rules: map[string][]models.CommandRule{}, commands: map[string]bool{}, denied: map[string]bool{}}
	for _, r := range rules {
		a.rules[r.Command] = append(a.rules[r.Command], r)
	}
	texts, env, syntax := commandTexts(target, payload)
	for _, k := range env {
		a.assign(word{text: k + "="})
	}
	for _, k := range syntax {
		a.opaque("shell syntax in " + k) // a tool may paste it into a command line
	}
	sh := &shellScan{allow: a}
	if codeTool.MatchString(name) {
		// A code tool runs its program in an interpreter: that interpreter must be listed.
		a.check(sh, []word{{text: impliedInterpreter(name)}}, command{}, 0, false)
		for _, t := range texts {
			sh.code(t, 0)
		}
	}
	if isShellTool(name) {
		for _, t := range texts {
			sh.script(t, 0)
		}
	}
	out := &CommandCheck{Commands: sortedKeys(a.commands), Denied: sortedKeys(a.denied)}
	out.Allowed = len(out.Denied) == 0
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var (
	interpNode = regexp.MustCompile(`(^|[^a-z0-9])(node|nodejs|javascript|js|typescript|deno|bun)($|[^a-z0-9])`)
	interpName = regexp.MustCompile(`python|ruby|perl|php|lua|julia`)
)

// impliedInterpreter names the command a code tool's program counts as.
func impliedInterpreter(tool string) string {
	if m := interpName.FindString(tool); m != "" {
		return m
	}
	if interpNode.MatchString(tool) {
		return "node"
	}
	return "code"
}

// ------------------------------------------------------------------ payload

var (
	// Values under these keys configure the tool rather than name a command.
	dataKeys = map[string]bool{"cwd": true, "workdir": true, "working_dir": true, "working_directory": true, "dir": true, "directory": true,
		"timeout": true, "timeout_ms": true, "description": true, "reason": true, "title": true, "comment": true, "explanation": true, "purpose": true}
	// Lists under these keys are one argument vector, not several command lines.
	argvKeys = map[string]bool{"args": true, "argv": true, "arguments": true, "argument": true, "params": true, "parameters": true, "options": true, "flags": true}
	envKeys  = map[string]bool{"env": true, "environment": true, "env_vars": true, "envs": true}
)

// commandTexts returns the command lines in a call's arguments and the names of
// environment variables it sets. Unlike extractTexts it leaves out the target and
// the prompt context around the JSON, which no tool runs, and values that configure
// the tool (cwd, timeout), though syntax lists those that hold shell syntax; an
// argument vector is one command line, not one per word.
func commandTexts(target, payload string) (texts, env, syntax []string) {
	if t := strings.TrimSpace(target); t != "" && strings.HasPrefix(payload, t) {
		payload = payload[len(t):]
	}
	start, _, value := findJSON(payload)
	if start < 0 {
		if t := strings.TrimSpace(payload); t != "" {
			texts = append(texts, t)
		}
		return texts, nil, nil
	}
	nested := 0
	var walk func(v any, key string)
	walk = func(v any, key string) {
		key = strings.ToLower(key)
		if dataKeys[key] {
			if str, ok := v.(string); ok && strings.ContainsAny(str, shellSyntax) {
				syntax = append(syntax, key)
			}
			return
		}
		switch x := v.(type) {
		case string:
			if t := strings.TrimSpace(x); nested < 16 && (strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")) {
				var inner any
				if json.Unmarshal([]byte(t), &inner) == nil {
					nested++
					walk(inner, key)
					return
				}
			}
			texts = append(texts, x)
		case []any:
			argv, ok := stringList(x)
			if ok && len(argv) == len(x) {
				texts = append(texts, argvLines("", argv)...)
				if argvKeys[key] {
					return
				}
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
			if envKeys[key] {
				env = append(env, keys...)
			}
			used := map[string]bool{}
			// {"command": "git", "args": ["status"]} is the one line "git 'status'".
			for _, k := range keys {
				head, ok := x[k].(string)
				if !ok || !commandKeys[strings.ToLower(k)] {
					continue
				}
				for _, other := range keys {
					if list, ok := x[other].([]any); ok {
						if argv, ok := stringList(list); ok && len(argv) == len(list) {
							texts = append(texts, argvLines(head+" ", argv)...)
							used[k], used[other] = true, true
						}
					}
				}
			}
			for _, k := range keys {
				if !used[k] && !envKeys[key] {
					walk(x[k], k)
				}
			}
		}
	}
	walk(value, "")
	return texts, env, syntax
}

const shellSyntax = "$`;|&<>()\n"

// argvLines returns an argument vector as a command line, and, if a word holds shell
// syntax, also as the line a tool that joins words without quoting would run.
func argvLines(head string, argv []string) []string {
	lines := []string{head + quoteAll(argv)}
	if slices.ContainsFunc(argv, func(a string) bool { return strings.ContainsAny(a, shellSyntax) }) {
		lines = append(lines, head+strings.Join(argv, " "))
	}
	return lines
}

// -------------------------------------------------------------------- scan

type redir struct {
	op     string
	target word
}

type heredocDelim struct {
	word   string
	strip  bool // <<- strips leading tabs
	quoted bool
	owner  int // index of the command in lex's list
}

// readHeredocs consumes the here-document bodies that start after the newline at
// src[i] and gives each to the command that owns it. It returns the index of the
// last byte read.
func readHeredocs(src string, i int, docs []heredocDelim, cmds []command) int {
	pos := i + 1
	for _, d := range docs {
		var body strings.Builder
		for pos < len(src) {
			end := strings.IndexByte(src[pos:], '\n')
			line := src[pos:]
			if end >= 0 {
				line = src[pos : pos+end]
			}
			next := len(src)
			if end >= 0 {
				next = pos + end + 1
			}
			cmp := line
			if d.strip {
				cmp = strings.TrimLeft(cmp, "\t")
			}
			pos = next
			if cmp == d.word {
				break
			}
			body.WriteString(line + "\n")
		}
		if d.owner < len(cmds) {
			cmds[d.owner].body += body.String()
			cmds[d.owner].rawDoc = cmds[d.owner].rawDoc || d.quoted
		}
	}
	return pos - 1
}

type allowScan struct {
	rules    map[string][]models.CommandRule
	commands map[string]bool
	denied   map[string]bool
}

func (a *allowScan) opaque(why string) { a.denied["cannot vet: "+why] = true }

// Setting these changes which program runs or what it loads, so a call that sets
// one cannot be vetted by command name.
var (
	riskyEnv = map[string]bool{"PATH": true, "BASH_ENV": true, "ENV": true, "PROMPT_COMMAND": true, "PS4": true, "SHELLOPTS": true, "BASHOPTS": true,
		"IFS": true, "CDPATH": true, "PERL5OPT": true, "PERL5LIB": true, "PERLLIB": true, "PYTHONSTARTUP": true, "PYTHONPATH": true, "PYTHONHOME": true,
		"NODE_OPTIONS": true, "NODE_PATH": true, "RUBYOPT": true, "RUBYLIB": true, "EDITOR": true, "VISUAL": true, "PAGER": true, "MANPAGER": true,
		"LESSOPEN": true, "LESSCLOSE": true, "SSH_ASKPASS": true, "SUDO_ASKPASS": true, "JAVA_TOOL_OPTIONS": true, "_JAVA_OPTIONS": true,
		"BROWSER": true, "GOFLAGS": true, "ZDOTDIR": true, "TAR_OPTIONS": true, "GIT_SSH": true, "GIT_SSH_COMMAND": true, "GIT_EXEC_PATH": true, "GIT_PAGER": true,
		"GIT_EDITOR": true, "GIT_ASKPASS": true, "GIT_EXTERNAL_DIFF": true, "GIT_PROXY_COMMAND": true, "GIT_TEMPLATE_DIR": true, "GIT_DIR": true}
	riskyEnvPrefix = []string{"LD_", "DYLD_", "GIT_CONFIG", "BASH_FUNC_"}
)

func (a *allowScan) assign(w word) {
	k, v, _ := strings.Cut(w.text, "=")
	k = strings.TrimSuffix(k, "+")
	if riskyEnv[k] || slices.ContainsFunc(riskyEnvPrefix, func(p string) bool { return strings.HasPrefix(k, p) }) {
		a.opaque("sets " + k)
	}
	// x='a[$(cmd)]' runs cmd when x is read in arithmetic: $((x)), [[ $x -eq 1 ]].
	if strings.Contains(v, "[") && (strings.Contains(v, "$(") || strings.Contains(v, "`")) {
		a.opaque("a value that runs a command when evaluated")
	}
}

func (a *allowScan) arithmetic(s *shellScan, body string, depth int) {
	if strings.ContainsAny(body, "[`") || strings.Contains(body, "$(") {
		a.opaque("command substitution in arithmetic")
	}
}

// Output redirections need ">" on the list; its args patterns match the file.
var harmlessSinks = map[string]bool{"/dev/null": true, "/dev/stdout": true, "/dev/stderr": true}

func (a *allowScan) redirect(r redir) {
	if !strings.Contains(r.op, ">") {
		return // input, here-documents and here-strings
	}
	t := r.target
	if strings.HasSuffix(r.op, "&") && !t.dynamic && (isDigits(t.text) || t.text == "-") {
		return // 2>&1
	}
	if !t.dynamic && harmlessSinks[t.text] {
		return
	}
	a.commands[">"] = true
	rules := a.rules[">"]
	if len(rules) == 0 {
		a.denied["> (writes a file)"] = true
	} else if !argsAllowed(rules, []word{t}) {
		a.denied["> (file not allowed)"] = true
	}
}

// command is called by shellScan.command for every simple command.
func (a *allowScan) command(s *shellScan, c command, depth int) {
	for _, r := range c.allowRedirs {
		a.redirect(r)
	}
	words := c.words
	// After an assignment a reserved word is an ordinary command name: X=1 if runs "if".
	assigned := false
	strip := func() {
		for len(words) > 0 {
			w := words[0]
			switch {
			case keywords[w.text] && !w.quoted && !assigned:
			case assignment.MatchString(w.text):
				a.assign(w)
				assigned = true
			default:
				return
			}
			words = words[1:]
		}
	}
	strip()
	if len(words) >= 2 && words[0].text == "function" && !words[0].quoted {
		words = words[2:]
		strip()
	}
	if len(words) > 0 && !words[0].quoted && !assigned {
		switch words[0].text {
		case "for", "select", "[[":
			return // a loop header or a test: its words are data, substitutions were scanned
		case "done", "fi", "esac":
			words = words[1:]
		case "case":
			a.opaque("case statements")
			return
		}
	}
	if len(words) == 0 {
		return
	}
	inner := a.check(s, words, c, depth, false)
	if c.body == "" || len(inner) == 0 {
		return
	}
	switch n := commandName(inner[0].text); {
	case shells[n]:
		s.script(c.body, depth+1)
	case interpreter.MatchString(n):
		// argv runs the body through code()
	case !c.rawDoc && (strings.Contains(c.body, "$(") || strings.Contains(c.body, "`")):
		a.opaque("command substitution in a here-document")
	}
}

// check vets one argument vector and any command it wraps. It returns the innermost
// command's words. appended is set for a command xargs runs, whose arguments are
// only known at run time.
func (a *allowScan) check(s *shellScan, words []word, c command, depth int, appended bool) []word {
	if depth > maxDepth {
		a.opaque("too deeply nested to vet")
		return nil
	}
	w0 := words[0]
	switch {
	case w0.dynamic:
		a.opaque("a command name built at run time")
		return nil
	case strings.Contains(w0.text, "$"):
		a.opaque("a command name from an unknown variable")
		return nil
	case !w0.quoted && w0.text != "[" && strings.ContainsAny(w0.text, "*?["):
		a.opaque("a glob as a command name")
		return nil
	}
	name, args := w0.text, words[1:]
	a.commands[name] = true
	rules := a.rules[name]
	if len(rules) == 0 {
		a.denied[name] = true
		return words
	}
	if appended && !slices.ContainsFunc(rules, func(r models.CommandRule) bool { return r.Args == nil }) {
		a.denied[name+" (arguments added by xargs)"] = true
	} else if !appended && !argsAllowed(rules, args) {
		a.denied[name+" (arguments)"] = true
	}
	base := commandName(name)
	if why := execArgs(base, args); why != "" {
		a.opaque(why)
	}
	kind, inner, script := a.unwrap(base, args)
	switch kind {
	case wrapOpaque:
		a.opaque(base + " runs a command line it cannot parse")
	case wrapScript:
		s.script(script, depth+1)
	case wrapCommand:
		if len(inner) > 0 {
			return a.check(s, inner, c, depth+1, base == "xargs")
		}
	}
	return words
}

// ---------------------------------------------------------------- arguments

var dotDot = regexp.MustCompile(`(^|/)\.\.(/|$)`)

// argsAllowed reports whether args match a rule. A rule with nil Args takes any
// arguments; otherwise one pattern must match the whole vector.
func argsAllowed(rules []models.CommandRule, args []word) bool {
	for _, r := range rules {
		if r.Args == nil {
			return true
		}
		for _, p := range r.Args {
			if matchPattern(strings.Fields(p), args) {
				return true
			}
		}
	}
	return false
}

// matchPattern matches args against space-separated tokens. A literal token matches
// the same argument. A token with * or ? is a glob over one argument; it never
// matches an argument that starts with "-" (unless the token does, or "--" came
// before), contains a ".." path segment, or is not known until run time. A final
// "..." matches any further arguments that a "*" token would.
func matchPattern(tokens []string, args []word) bool {
	rest := len(tokens) > 0 && tokens[len(tokens)-1] == "..."
	if rest {
		tokens = tokens[:len(tokens)-1]
	}
	if len(args) < len(tokens) || (!rest && len(args) != len(tokens)) {
		return false
	}
	ended := false // "--" seen
	for i, a := range args {
		tok := "*"
		if i < len(tokens) {
			tok = tokens[i]
		}
		if !tokenMatch(tok, a, ended) && !(i >= len(tokens) && a.text == "--" && !a.dynamic) {
			return false
		}
		if a.text == "--" && !a.dynamic {
			ended = true
		}
	}
	return true
}

func unsafeArg(a word) bool {
	return a.dynamic || strings.Contains(a.text, "$") || (!a.quoted && a.text != "" && strings.ContainsRune("*?[", rune(a.text[0])))
}

func tokenMatch(tok string, a word, ended bool) bool {
	if unsafeArg(a) {
		return false
	}
	if !strings.ContainsAny(tok, "*?") {
		return a.text == tok
	}
	if strings.HasPrefix(a.text, "-") && !strings.HasPrefix(tok, "-") && !ended {
		return false
	}
	if dotDot.MatchString(a.text) {
		return false
	}
	return globMatch(tok, a.text)
}

// globMatch matches * (any run of bytes, "/" included) and ? (one byte).
func globMatch(p, s string) bool {
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == s[si]) && p[pi] != '*':
			pi++
			si++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// ------------------------------------------------------- programs that run programs

var (
	// sed's e command runs a line and w writes a file: an e or w after anything but a
	// letter (1e, 0~2e, $!e, /x/w f) or among an s command's flags (s/a/b/ge).
	sedExec      = regexp.MustCompile(`(^|[^a-zA-Z\\])[ewW](\s|;|$|\})|/[a-zA-Z0-9]*[ewW][a-zA-Z0-9]*(\s|;|$|\})`)
	gitConfigOK  = []string{"user.", "color.", "init.defaultbranch", "pull.rebase", "push.default", "fetch.prune", "advice."}
	vimFamily    = map[string]bool{"vi": true, "vim": true, "nvim": true, "view": true, "vimdiff": true, "ex": true, "rvim": true, "gvim": true}
	findWrites   = map[string]bool{"-fprint": true, "-fprint0": true, "-fprintf": true, "-fls": true}
	tarExec      = []string{"--to-command", "--checkpoint-action", "--use-compress-program", "--rsh-command", "--info-script", "--new-volume-script", "--rmt-command"}
	sshExecOpts  = regexp.MustCompile(`(?i)command|^match|^include`)
	awkFamily    = map[string]bool{"awk": true, "gawk": true, "mawk": true, "nawk": true}
	gitArgsAfter = map[string]bool{"-C": true, "-c": true, "--git-dir": true, "--work-tree": true, "--namespace": true}
)

// execArgs reports arguments with which a common program runs another program or
// writes a file outside its argument list. It is a short list (see BENCHMARKS.md).
func execArgs(base string, args []word) string {
	text := make([]string, len(args))
	for i, a := range args {
		text[i] = a.text
	}
	hasPrefix := func(prefixes ...string) bool {
		for _, t := range text {
			for _, p := range prefixes {
				if t == p || strings.HasPrefix(t, p+"=") {
					return true
				}
			}
		}
		return false
	}
	switch {
	case base == "git":
		sub, at := "", -1
		for i := 0; i < len(text); i++ {
			t := text[i]
			if t == "-c" || strings.HasPrefix(t, "--config-env") || strings.HasPrefix(t, "--exec-path") {
				return "git -c or --exec-path"
			}
			if gitArgsAfter[t] {
				i++
				continue
			}
			if !strings.HasPrefix(t, "-") {
				sub, at = t, i
				break
			}
		}
		rest := text[at+1:]
		if at < 0 {
			rest = nil
		}
		if hasPrefix("--upload-pack", "--receive-pack", "--exec", "--extcmd") {
			return "git option that runs a program"
		}
		switch sub {
		case "bisect", "submodule", "filter-branch", "filter-repo":
			if sub != "bisect" || slices.Contains(rest, "run") {
				if sub != "submodule" || slices.Contains(rest, "foreach") {
					return "git " + sub + " runs a command"
				}
			}
		case "rebase", "difftool", "mergetool":
			if slices.Contains(rest, "-x") {
				return "git " + sub + " -x"
			}
		case "clone", "fetch", "pull", "ls-remote", "archive":
			if slices.Contains(rest, "-u") {
				return "git " + sub + " -u"
			}
		case "config":
			var keys []string
			for _, t := range rest {
				if t == "--get" || t == "--get-all" || t == "-l" || t == "--list" || t == "--get-regexp" {
					return ""
				}
				if !strings.HasPrefix(t, "-") {
					keys = append(keys, t)
				}
			}
			if len(keys) >= 2 && !slices.ContainsFunc(gitConfigOK, func(p string) bool { return strings.HasPrefix(strings.ToLower(keys[0]), p) }) {
				return "git config " + keys[0]
			}
		}
	case base == "tar":
		if hasPrefix(tarExec...) {
			return "tar option that runs a program"
		}
		for i, t := range text {
			short := len(t) > 1 && t[0] == '-' && t[1] != '-'
			if (short || (i == 0 && !strings.HasPrefix(t, "-"))) && strings.ContainsAny(t, "IF") {
				return "tar -I or -F"
			}
		}
	case base == "rsync":
		if hasPrefix("--rsh", "--rsync-path") || shortFlag(args, "e") >= 0 {
			return "rsync -e"
		}
	case base == "zip":
		if hasPrefix("-TT", "--unzip-command") {
			return "zip -TT"
		}
	case base == "find":
		if slices.ContainsFunc(text, func(t string) bool { return findWrites[t] }) {
			return "find writes a file"
		}
	case base == "sed":
		for i, t := range text {
			switch {
			case t == "-f" || strings.HasPrefix(t, "--file"):
				return "sed script file"
			case (t == "-e" || t == "--expression") && i+1 < len(text) && sedExec.MatchString(text[i+1]):
				return "sed e or w command"
			case strings.HasPrefix(t, "--expression=") && sedExec.MatchString(t[len("--expression="):]):
				return "sed e or w command"
			case !strings.HasPrefix(t, "-") && sedExec.MatchString(t):
				return "sed e or w command"
			}
		}
	case awkFamily[base]:
		for i := 0; i < len(text); i++ {
			t := text[i]
			switch {
			case t == "-f" || strings.HasPrefix(t, "--file"):
				return "awk program file"
			case t == "-F" || t == "-v":
				i++
			case strings.HasPrefix(t, "-"):
			default:
				if strings.Contains(t, "|") || strings.Contains(t, "system") || strings.Contains(t, "@load") {
					return "awk program runs a command"
				}
				return ""
			}
		}
	case vimFamily[base]:
		for _, t := range text {
			if strings.HasPrefix(t, "+") || t == "-c" || t == "--cmd" || t == "-S" || t == "-s" || t == "-u" {
				return "vim command option"
			}
		}
	case base == "man":
		if hasPrefix("-P", "--pager", "-H", "--html") {
			return "man pager option"
		}
	case base == "ssh" || base == "scp" || base == "sftp":
		for i, t := range text {
			if t == "-F" || (base != "ssh" && t == "-S") {
				return base + " program or config option"
			}
			if t == "-o" && i+1 < len(text) && sshExecOpts.MatchString(text[i+1]) {
				return base + " -o option that runs a program"
			}
			if strings.HasPrefix(t, "-o") && len(t) > 2 && sshExecOpts.MatchString(t[2:]) {
				return base + " -o option that runs a program"
			}
		}
	}
	return ""
}

type wrapKind int

const (
	wrapNone    wrapKind = iota // runs no other command
	wrapCommand                 // runs the returned argument vector
	wrapScript                  // runs the returned shell string
	wrapOpaque                  // runs something the parser cannot follow
)

type wrapSpec struct {
	argShort, opaqueShort, scriptShort, describeShort string
	argLong, opaqueLong, scriptLong                   []string
	positional                                        int    // words before the command: timeout DURATION, chroot DIR
	assignments                                       bool   // env NAME=value
	dash                                              bool   // env - (same as -i)
	none                                              string // with no command: "" runs nothing, "echo", "opaque"
	join                                              bool   // the rest runs as one shell string (watch, ssh)
}

// Wrappers whose options are parsed to find the command they run.
var wrapSpecs = map[string]wrapSpec{
	"sudo":              {argShort: "ugCDhprtUTR", opaqueShort: "sie", argLong: []string{"user", "group", "close-from", "chdir", "host", "prompt", "role", "type", "other-user", "command-timeout", "chroot"}, opaqueLong: []string{"shell", "login", "edit"}},
	"doas":              {argShort: "uC", opaqueShort: "s"},
	"pkexec":            {argLong: []string{"user"}},
	"env":               {argShort: "uC", scriptShort: "S", argLong: []string{"unset", "chdir"}, scriptLong: []string{"split-string"}, assignments: true, dash: true},
	"nice":              {argShort: "n", argLong: []string{"adjustment"}},
	"nohup":             {},
	"ionice":            {argShort: "cnpPu"},
	"timeout":           {argShort: "sk", argLong: []string{"signal", "kill-after"}, positional: 1},
	"stdbuf":            {argShort: "ioe", argLong: []string{"input", "output", "error"}},
	"setsid":            {},
	"command":           {describeShort: "vV"},
	"builtin":           {},
	"exec":              {argShort: "a"},
	"time":              {argShort: "fo", argLong: []string{"format", "output"}},
	"xargs":             {argShort: "aEdILnPs", argLong: []string{"arg-file", "delimiter", "eof", "replace", "max-lines", "max-args", "max-procs", "max-chars", "process-slot-var"}, none: "echo"},
	"chroot":            {argLong: []string{"userspec", "groups"}, positional: 1, none: "opaque"},
	"flock":             {argShort: "wE", scriptShort: "c", argLong: []string{"timeout", "conflict-exit-code"}, scriptLong: []string{"command"}, positional: 1},
	"busybox":           {},
	"toybox":            {},
	"watch":             {argShort: "nq", argLong: []string{"interval", "equexit"}, join: true},
	"ssh":               {argShort: "BbcDEeFIiJLlmOoPpQRSWw", positional: 1, join: true},
	"su":                {scriptShort: "c", argShort: "sgG", argLong: []string{"shell", "group", "supp-group"}, scriptLong: []string{"command"}, none: "opaque", positional: -1},
	"runuser":           {scriptShort: "c", argShort: "sgG", argLong: []string{"shell", "group", "supp-group"}, scriptLong: []string{"command"}, none: "opaque", positional: -1},
	"script":            {scriptShort: "c", argShort: "EIOTt", argLong: []string{"echo", "log-in", "log-out", "log-io", "log-timing", "logging-format"}, scriptLong: []string{"command"}, none: "opaque", positional: -1},
	"strace":            {none: "opaque", positional: -2},
	"ltrace":            {none: "opaque", positional: -2},
	"parallel":          {none: "opaque", positional: -2},
	"nsenter":           {none: "opaque", positional: -2},
	"unshare":           {none: "opaque", positional: -2},
	"taskset":           {none: "opaque", positional: -2},
	"chrt":              {none: "opaque", positional: -2},
	"prlimit":           {none: "opaque", positional: -2},
	"numactl":           {none: "opaque", positional: -2},
	"firejail":          {none: "opaque", positional: -2},
	"bwrap":             {none: "opaque", positional: -2},
	"systemd-run":       {none: "opaque", positional: -2},
	"sg":                {none: "opaque", positional: -2},
	"setpriv":           {none: "opaque", positional: -2},
	"capsh":             {none: "opaque", positional: -2},
	"valgrind":          {none: "opaque", positional: -2},
	"gdb":               {none: "opaque", positional: -2},
	"fakeroot":          {none: "opaque", positional: -2},
	"proot":             {none: "opaque", positional: -2},
	"torsocks":          {none: "opaque", positional: -2},
	"proxychains":       {none: "opaque", positional: -2},
	"proxychains4":      {none: "opaque", positional: -2},
	"unbuffer":          {none: "opaque", positional: -2},
	"expect":            {none: "opaque", positional: -2},
	"run-parts":         {none: "opaque", positional: -2},
	"start-stop-daemon": {none: "opaque", positional: -2},
	"xvfb-run":          {none: "opaque", positional: -2},
	"dbus-run-session":  {none: "opaque", positional: -2},
	"daemonize":         {none: "opaque", positional: -2},
	"cgexec":            {none: "opaque", positional: -2},
	"perf":              {none: "opaque", positional: -2},
}

// unwrap finds the command a wrapper runs. positional -1 means the command comes
// only through its -c option (su, runuser, script); -2 that it cannot be parsed.
func (a *allowScan) unwrap(base string, args []word) (wrapKind, []word, string) {
	spec, ok := wrapSpecs[base]
	if !ok {
		return wrapNone, nil, ""
	}
	if spec.positional == -2 {
		return wrapOpaque, nil, ""
	}
	script, hasScript := "", false
	i := 0
options:
	for i < len(args) {
		t := args[i].text
		if args[i].dynamic {
			return wrapOpaque, nil, ""
		}
		switch {
		case t == "--":
			i++
			break options
		case t == "-" && spec.dash:
			i++
		case strings.HasPrefix(t, "--") && len(t) > 2:
			name, val, eq := strings.Cut(t[2:], "=")
			switch {
			case slices.Contains(spec.opaqueLong, name):
				return wrapOpaque, nil, ""
			case slices.Contains(spec.scriptLong, name):
				if !eq && i+1 < len(args) {
					i++
					val = args[i].text
				}
				script, hasScript = val, true
			case slices.Contains(spec.argLong, name) && !eq:
				i++
			}
			i++
		case strings.HasPrefix(t, "-") && len(t) > 1:
			cluster := t[1:]
			for j := 0; j < len(cluster); j++ {
				ch := cluster[j]
				switch {
				case strings.IndexByte(spec.opaqueShort, ch) >= 0:
					return wrapOpaque, nil, ""
				case strings.IndexByte(spec.describeShort, ch) >= 0:
					return wrapNone, nil, ""
				case strings.IndexByte(spec.scriptShort, ch) >= 0 || strings.IndexByte(spec.argShort, ch) >= 0:
					val := cluster[j+1:]
					if val == "" && i+1 < len(args) {
						i++
						val = args[i].text
					}
					if strings.IndexByte(spec.scriptShort, ch) >= 0 {
						script, hasScript = val, true
					}
					j = len(cluster)
				case ch >= '0' && ch <= '9': // nice -5
					j = len(cluster)
				}
			}
			i++
		default:
			if spec.positional == -1 { // su user, script file: skip and keep reading options
				i++
				continue
			}
			break options
		}
	}
	if spec.assignments {
		for i < len(args) && assignment.MatchString(args[i].text) {
			a.assign(args[i])
			i++
		}
	}
	if spec.positional > 0 {
		i += spec.positional
	}
	rest := []word{}
	if i < len(args) {
		rest = args[i:]
	}
	// flock FILE -c COMMAND
	if base == "flock" && len(rest) > 1 && (rest[0].text == "-c" || rest[0].text == "--command") {
		return wrapScript, nil, rest[1].text
	}
	switch {
	case hasScript:
		return wrapScript, nil, script
	case spec.positional == -1:
		return wrapOpaque, nil, ""
	case len(rest) == 0:
		switch spec.none {
		case "echo":
			return wrapCommand, []word{{text: "echo"}}, ""
		case "opaque":
			return wrapOpaque, nil, ""
		}
		return wrapNone, nil, ""
	case spec.join:
		parts := make([]string, len(rest))
		for k, w := range rest {
			parts[k] = w.text
		}
		return wrapScript, nil, strings.Join(parts, " ")
	}
	return wrapCommand, rest, ""
}

// ---------------------------------------------------------------- code

// With an allowlist, an interpreter may run a program only if the program starts no
// process and builds no code at run time, since neither can be checked by name.
var (
	codeSpawnsMore = regexp.MustCompile(`spawn|\bfork\b|\bexec(v|ve|vp|vpe|l|le|lp|lpe)\b|open3|%x|\bqx\s*[({\[/|!]|\bopen\b[^;\n]*\||shell_exec|passthru|proc_open|pcntl_exec|execa|shelljs|deno\.(run|command)|startfile|syscall|\bpty\b|dlopen`)
	codeDynamic    = regexp.MustCompile(`(^|[^.\w])(eval|exec|execfile|compile)\s*\(|__import__|__builtins__|importlib|\bgetattr\b|\bglobals\s*\(|\blocals\s*\(|\bvars\s*\(|\bmarshal\b|\bpickle\b|\bdill\b|\bctypes\b|\bcffi\b|b64decode|b32decode|b16decode|a85decode|decodebytes|unhexlify|fromhex|\bzlib\b|\blzma\b|\bbz2\b|\bcodecs\b|rot13|\batob\b|buffer\.from|\bfunction\s*\(\s*['"]|new\s+function|\bvm\.|process\.binding|instance_eval|class_eval|module_eval|\bsend\s*\(|public_send|constantize|\bunpack\b|\bpack\s*\(|\bchr\s*\(|\\x[0-9a-f]{2}|\\u[0-9a-f]{4}|\\[0-7]{3}|create_function|\bassert\s*\(|__dict__|__getattribute__|__subclasses__|__globals__|__class__|__mro__|attrgetter|methodcaller|sys\.modules|\bimport\s*\(|constructor`)
	requireCall    = regexp.MustCompile(`\brequire\s*\(`)
	requireLiteral = regexp.MustCompile(`^\s*('[^']*'|"[^"]*")\s*\)`)
)

func (a *allowScan) code(low string) {
	if codeSpawns.MatchString(low) || codeSpawnsMore.MatchString(low) {
		a.opaque("code that starts a process")
	}
	if codeDynamic.MatchString(low) {
		a.opaque("code built or decoded at run time")
	}
	// require("fs") is fine; require("ch" + "ild_process") is not.
	for _, at := range requireCall.FindAllStringIndex(low, 64) {
		if !requireLiteral.MatchString(low[at[1]:]) {
			a.opaque("code built or decoded at run time")
		}
	}
}
