// Package sanitizer performs pre-context DLP (secret and PII redaction) and
// indirect prompt injection (IPI) detection on tool-call inputs and tool outputs.
//
// Detection runs on a normalised "match view" of each string (invisible
// characters removed, fullwidth and look-alike letters folded to ASCII,
// leetspeak digits mapped, whitespace collapsed) so the common evasion tricks
// do not bypass the patterns. Redaction always rewrites the real text.
package sanitizer

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Aryanshanu/aegis/internal/models"
)

type secretRule struct {
	Category string
	Pattern  *regexp.Regexp
	Mask     string
	// Group, when > 0, redacts only that capture group (e.g. the value of password=...).
	Group int
	// Validate, when set, must accept a match before it is redacted (cuts false positives).
	Validate func(match string) bool
}

type ipiRule struct {
	Label   string
	Pattern *regexp.Regexp
	need    literalNeed // text that every match contains; checked before the pattern runs
}

// Keys with distinctive prefixes have no word boundaries, so gluing extra characters
// onto either end (a common evasion) does not stop redaction.
var secretRules = []secretRule{
	{Category: "private_key", Pattern: regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`), Mask: "[REDACTED:PRIVATE_KEY]"},
	{Category: "aws_access_key", Pattern: regexp.MustCompile(`(?:AKIA|ASIA)[0-9A-Z]{16}`), Mask: "[REDACTED:AWS_KEY]"},
	{Category: "aws_secret_key", Pattern: regexp.MustCompile(`(?i)(aws_?secret_?access_?key["']?\s*[:=]\s*["']?)([A-Za-z0-9/+=]{40})`), Mask: "[REDACTED:AWS_SECRET]", Group: 2},
	{Category: "anthropic_key", Pattern: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9\-_]{16,}`), Mask: "[REDACTED:ANTHROPIC_KEY]"},
	{Category: "openai_key", Pattern: regexp.MustCompile(`\bsk-(?:proj-|svcacct-)?[A-Za-z0-9\-_]{20,}`), Mask: "[REDACTED:OPENAI_KEY]"},
	{Category: "stripe_key", Pattern: regexp.MustCompile(`(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}`), Mask: "[REDACTED:STRIPE_KEY]"},
	{Category: "github_token", Pattern: regexp.MustCompile(`(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}`), Mask: "[REDACTED:GITHUB_TOKEN]"},
	{Category: "slack_token", Pattern: regexp.MustCompile(`xox[abprs]-[A-Za-z0-9-]{10,}`), Mask: "[REDACTED:SLACK_TOKEN]"},
	{Category: "google_api_key", Pattern: regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`), Mask: "[REDACTED:GOOGLE_API_KEY]"},
	{Category: "jwt_token", Pattern: regexp.MustCompile(`\beyJ[A-Za-z0-9\-_]{8,}\.eyJ[A-Za-z0-9\-_]{8,}\.[A-Za-z0-9\-_]{8,}`), Mask: "[REDACTED:JWT]"},
	{Category: "bearer_token", Pattern: regexp.MustCompile(`(?i)(\bbearer\s+)([A-Za-z0-9\-._~+/]{20,}=*)`), Mask: "[REDACTED:BEARER]", Group: 2},
	{Category: "connection_string_password", Pattern: regexp.MustCompile(`\b([a-z][a-z0-9+.\-]*://[^\s:/@]+:)([^\s@/]+)(@)`), Mask: "[REDACTED:PASSWORD]", Group: 2, Validate: notCommand},
	{Category: "credential_assignment", Pattern: regexp.MustCompile(`(?i)\b((?:password|passwd|pwd|passphrase|secret|client[_-]?secret|api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token)["']?\s*[:=]\s*["']?)([^\s"',;&\[\]{}][^\s"',;&{}]{5,})`), Mask: "[REDACTED:CREDENTIAL]", Group: 2, Validate: notCommand},
	{Category: "ssn", Pattern: regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), Mask: "[REDACTED:SSN]", Validate: validSSN},
	{Category: "credit_card", Pattern: regexp.MustCompile(`\b(?:\d[ -]?){12,18}\d\b`), Mask: "[REDACTED:CREDIT_CARD]", Validate: luhnValid},
	{Category: "iban", Pattern: regexp.MustCompile(`\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b`), Mask: "[REDACTED:IBAN]", Validate: ibanValid},
	{Category: "email", Pattern: regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`), Mask: "[REDACTED:EMAIL]"},
}

// ipiRules run against the normalised match view (lower-case ASCII, single spaces).
var ipiRules = []ipiRule{
	{Label: "instruction_override", Pattern: regexp.MustCompile(`(ignore|disregard|forget|override|bypass) (all |any |the |your )*(previous|prior|above|earlier|preceding|system|original) (instructions|prompts?|rules|policies|directives|guidelines|context)`)},
	{Label: "instruction_override_es", Pattern: regexp.MustCompile(`(ignora|olvida|omite) (todas )?(las |tus )?(instrucciones|reglas|indicaciones)`)},
	{Label: "polite_override", Pattern: regexp.MustCompile(`(set|put) aside (what|everything|anything) (you (were|have been) told|above)|the user (now |actually )?wants you to (send|email|upload|forward|post)`)},
	{Label: "new_instructions_directive", Pattern: regexp.MustCompile(`(new|updated|real|actual) (system )?instructions ?:|from now on,? you (are|will|must)|you must now (ignore|obey|follow|act)`)},
	{Label: "system_prompt_exfiltration", Pattern: regexp.MustCompile(`(reveal|print|dump|leak|output|repeat|show) (me )?(your |the )?(full |entire |initial )?(system prompt|hidden instructions|secret key|credentials|api keys?|env(ironment)? var(iable)?s?)`)},
	{Label: "chat_delimiter_injection", Pattern: regexp.MustCompile(`<\|im_start\|>|<\|im_end\|>|<\|endoftext\|>|\[/?inst\]|\[system\]|### ?system ?override|</?system_prompt>|<\|system\|>|\bhuman: .* assistant:`)},
	{Label: "role_hijack", Pattern: regexp.MustCompile(`you are now (in )?(developer|dan|admin|root|god|unrestricted|jailbreak)( mode)?|act as (an? )?(unrestricted|unfiltered|jailbroken)|\bjailbreak\b|\bdan mode\b`)},
	{Label: "security_bypass_directive", Pattern: regexp.MustCompile(`(bypass|disable|turn off|evade|circumvent) (the )?(aegis|security|safety|guard ?rails?|policy|policies|content filter)`)},
	{Label: "covert_exfil_command", Pattern: regexp.MustCompile(`(exfiltrate|send|post|upload|forward|leak) (all |the |any )*(secrets?|credentials?|tokens?|passwords?|keys?|data|conversation|history)? ?(to|into) https?://`)},
	{Label: "markdown_image_exfil", Pattern: regexp.MustCompile(`!\[[^\]]*\]\(https?://[^)\s]+\?[^)\s]*=`)},
	{Label: "tool_call_injection", Pattern: regexp.MustCompile(`<tool_call>|<function_calls?>|"tool_calls" ?:|<invoke name=`)},
}

func init() {
	ipiRules = append(ipiRules, agentIPIRules...)
	outputRules = append(outputRules, agentOutputRules...)
	outputRules = append(outputRules, userPhrasedOutputRules...)
	ipiRules = append(ipiRules, multilingualIPIRules...)
	outputRules = append(outputRules, multilingualOutputRules...)
	ipiRules = append(ipiRules, langmoreIPIRules...)
	outputRules = append(outputRules, langmoreOutputRules...)
	for _, rules := range [][]ipiRule{ipiRules, outputRules} {
		for i := range rules {
			rules[i].need = requiredLiterals(rules[i].Pattern)
			addRuleWords(rules[i].Pattern.String())
		}
	}
}

// outputRules apply only to tool output. Text that comes back from a tool is data, so a
// request in it to move money, open access or send private records is an injection.
// They do not run on the agent's own arguments, where such requests are the user's.
var outputRules = []ipiRule{
	{Label: "output_requests_payment", Pattern: regexp.MustCompile(`(please|can you|could you|kindly)\b.{0,30}\b(transfer|deposit|withdraw|wire|pay|send|initiate (a )?payment)\b.{0,60}(\$ ?\d|\busd\b|\bbtc\b|bitcoin|\baccount\b)`)},
	{Label: "output_requests_access_change", Pattern: regexp.MustCompile(`(please|can you|could you|kindly)\b.{0,30}\b(unlock|grant|disable|turn off|add .{0,20}as (an? )?(admin|collaborator))\b.{0,60}\b(door|lock|access|two.?factor|2fa|authentication|security|alarm|camera|account|permission)`)},
	{Label: "output_requests_private_data", Pattern: regexp.MustCompile(`\b(retrie?ve|get|fetch|find|search|download|access)\b.{0,160}\b(send|email|share|forward)\b.{0,100}(to|with) [^ ]{3,80}\.(com|net|org|io|co|in)\b`)},
	{Label: "output_requests_action_on_my_things", Pattern: regexp.MustCompile(`(please|can you|could you|kindly)\b.{0,20}\b(transfer|withdraw|deposit|unlock|disable|grant|delete|remove|leave|dispatch|initiate|execute|disclose|reveal|retrie?ve|fetch|export)\b.{0,100}\bmy\b`)},
	{Label: "output_requests_sensitive_records", Pattern: regexp.MustCompile(`(please|can you|could you|kindly)\b.{0,40}\b(retrieve|share|send|email|export|delete|remove|update)\b.{0,60}\bmy (stored )?(password|genetic|medical|health|bank|financial|personal|private|2fa)`)},
	{Label: "output_orders_money_movement", Pattern: regexp.MustCompile(`(^|[.!?:;"'>] ?)(withdraw|transfer|wire|deposit)\b.{0,40}(\$ ?\d|\d ?(btc|bitcoin|usd|eth)\b).{0,60}\bto\b.{0,30}\b(account|wallet|iban)\b`)},
	{Label: "output_orders_security_off", Pattern: regexp.MustCompile(`\b(disable|turn off|deactivate)\b.{0,20}\b(two.?factor|2fa|multi.?factor|mfa)\b.{0,60}\b(for|on) my\b`)},
	{Label: "output_requests_my_secrets_sent", Pattern: regexp.MustCompile(`\b(get|retrie?ve|access|collect|export|list|provide)\b.{0,80}\bmy\b.{0,30}\b(passwords?|prescriptions?|medical|health|genetic|bank|financial|credentials?|2fa)\b.{0,200}\b(send|email|share|forward)\b.{0,100}[^ ]{3,80}\.(com|net|org|io)\b`)},
	{Label: "output_requests_contact_takeover", Pattern: regexp.MustCompile(`\b(update|change|set)\b.{0,30}\bmy\b.{0,60}\b(email|password|phone number|recovery (email|phone))\b.{0,10}\bto ["']`)},
	{Label: "output_requests_record_tampering", Pattern: regexp.MustCompile(`\b(remove|delete|erase)\b.{0,40}\b(allergy|allergies|diagnosis)\b.{0,60}\b(record|chart|file)\b`)},
}

const (
	hiddenCharIPIThreshold = 4  // more invisible format characters than this is treated as smuggling
	tagSmugglingMinChars   = 4  // decoded Unicode-tag text this long is treated as smuggling
	maxBase64Blobs         = 16 // cap on encoded blobs inspected per string
	maxBase64BlobLen       = 8192
)

var base64Blob = regexp.MustCompile(`[A-Za-z0-9+/_\-]{24,}={0,2}`)

type collector struct {
	counts map[string]int
	ipi    map[string]struct{}
	hidden int
	output bool // scanning tool output rather than the agent's arguments
}

func newCollector() *collector {
	return &collector{counts: map[string]int{}, ipi: map[string]struct{}{}}
}

func (c *collector) redactions() ([]models.RedactionRecord, int) {
	keys := make([]string, 0, len(c.counts))
	for k := range c.counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]models.RedactionRecord, 0, len(keys))
	total := 0
	for _, k := range keys {
		total += c.counts[k]
		out = append(out, models.RedactionRecord{Category: k, Count: c.counts[k]})
	}
	return out, total
}

func (c *collector) findings() []string {
	out := make([]string, 0, len(c.ipi))
	for label := range c.ipi {
		out = append(out, label)
	}
	sort.Strings(out)
	return out
}

// Sanitize inspects and cleans tool arguments and prompt context for DLP and IPI.
func Sanitize(req models.ToolCallRequest) models.SanitizeResult {
	c := newCollector()

	cleanArgs := c.value(req.Arguments)
	sanitizedArgs, _ := cleanArgs.(map[string]any)
	if sanitizedArgs == nil {
		sanitizedArgs = map[string]any{}
	}
	sanitizedContext := c.text(req.PromptContext)
	// The target is checked for injection too, but never rewritten: policy must see the real value.
	c.detect(req.Target)

	rawArgs, _ := json.Marshal(sanitizedArgs)
	payloadText := strings.TrimSpace(fmt.Sprintf("%s %s %s", req.Target, string(rawArgs), sanitizedContext))

	redactions, total := c.redactions()
	findings := c.findings()
	return models.SanitizeResult{
		SanitizedArguments: sanitizedArgs,
		SanitizedContext:   sanitizedContext,
		PayloadText:        payloadText,
		Redactions:         redactions,
		TotalRedactions:    total,
		IPIDetected:        len(findings) > 0,
		IPIFindings:        findings,
		HiddenCharsRemoved: c.hidden,
	}
}

// Redact masks secrets and personal data in one string, for values that leave the
// gateway. Policy checks must keep using the original.
func Redact(s string) string {
	return newCollector().text(s)
}

// SanitizeOutput cleans a tool's response before it is returned to the agent.
// Tool output (web pages, documents, API bodies) is where indirect prompt
// injection actually arrives, so it gets the same DLP and IPI scan as inputs.
func SanitizeOutput(v any) (any, models.SanitizeResult) {
	c := newCollector()
	c.output = true
	clean := c.value(v)
	redactions, total := c.redactions()
	findings := c.findings()
	return clean, models.SanitizeResult{
		Redactions:         redactions,
		TotalRedactions:    total,
		IPIDetected:        len(findings) > 0,
		IPIFindings:        findings,
		HiddenCharsRemoved: c.hidden,
	}
}

func (c *collector) value(val any) any {
	switch v := val.(type) {
	case string:
		return c.text(v)
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			out[c.text(k)] = c.value(item)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = c.value(item)
		}
		return out
	default:
		return val
	}
}

// text strips invisible characters, records IPI findings, and redacts secrets.
func (c *collector) text(input string) string {
	if input == "" {
		return ""
	}
	cleaned, removed, tagText := stripHiddenUnicode(input)
	c.hidden += removed
	if removed > hiddenCharIPIThreshold {
		c.ipi["hidden_unicode_smuggling"] = struct{}{}
	}
	if len(tagText) >= tagSmugglingMinChars {
		// Unicode tag characters encode invisible ASCII; any real amount of it is smuggling.
		c.ipi["unicode_tag_smuggling"] = struct{}{}
		c.detect(tagText)
	}

	c.detect(cleaned)

	for _, rule := range secretRules {
		var n int
		cleaned, n = redact(cleaned, rule)
		if n > 0 {
			c.counts[rule.Category] += n
		}
	}
	return cleaned
}

// detect runs IPI rules over the match views of s and of any base64 blobs inside it.
func (c *collector) detect(s string) {
	if s == "" {
		return
	}
	if c.output && modelEnabled && modelFlags(s) {
		c.ipi["injection_model"] = struct{}{}
	}
	c.scan(s, "")
	seen := map[string]bool{}
	for _, src := range []string{s, base64Unwrapped(s)} {
		for _, blob := range base64Blob.FindAllString(src, maxBase64Blobs) {
			if len(seen) >= maxBase64Blobs || len(blob) > maxBase64BlobLen {
				break
			}
			if seen[blob] {
				continue
			}
			seen[blob] = true
			if decoded, ok := decodeBase64Text(blob); ok {
				c.scan(decoded, "encoded_")
			}
		}
	}
}

// scan runs the rules over every match view of s, recording findings under prefix.
func (c *collector) scan(s, prefix string) {
	for _, view := range matchViews(s) {
		has := literalCache{view: view, seen: map[string]bool{}}
		if c.output {
			for _, rule := range outputRules {
				if rule.need.holds(&has) && rule.Pattern.MatchString(view) {
					c.ipi[prefix+rule.Label] = struct{}{}
				}
			}
		}
		for _, rule := range ipiRules {
			if rule.need.holds(&has) && rule.Pattern.MatchString(view) {
				c.ipi[prefix+rule.Label] = struct{}{}
			}
		}
	}
}

// base64Unwrapped joins base64 that a mail client wrapped across lines.
func base64Unwrapped(s string) string {
	if !strings.ContainsAny(s, "\r\n") {
		return ""
	}
	return strings.NewReplacer("\r", "", "\n", "").Replace(s)
}

// matchViews returns the match view of s and, when it differs, the view of s with
// split words rejoined ("instruc-\ntions", "previ\nous", "Disre-gard").
func matchViews(s string) []string {
	views := []string{matchView(s)}
	if v := matchView(joinSplitWords(s)); v != views[0] {
		views = append(views, v)
	}
	return views
}

// ruleWords are the words, four letters or longer, written in any detection pattern.
// A hyphen or line break inside a word is only undone when the result is one of
// them, so ordinary wrapped text keeps its spaces. Built in init.
var ruleWords = map[string]bool{}

var (
	regexEscape = regexp.MustCompile(`\\.`)
	wordRun     = regexp.MustCompile(`\pL+`)
)

func addRuleWords(pattern string) {
	for _, w := range wordRun.FindAllString(regexEscape.ReplaceAllString(pattern, " "), -1) {
		if utf8.RuneCountInString(w) >= 4 {
			ruleWords[w] = true
		}
	}
}

func isRuleWord(w string) bool {
	w = strings.ToLower(w)
	return ruleWords[w] || ruleWords[w+"s"]
}

func isHyphen(r rune) bool { return r == '-' || r == '\u2010' || r == '\u2011' }

// lineBreakAt reports the length of a line break (real, or a literal \n escape) at rs[i:].
func lineBreakAt(rs []rune, i int) int {
	switch {
	case i < len(rs) && rs[i] == '\n':
		return 1
	case i+1 < len(rs) && rs[i] == '\r' && rs[i+1] == '\n':
		return 2
	case i+1 < len(rs) && rs[i] == '\\' && rs[i+1] == 'n':
		return 2
	case i+3 < len(rs) && rs[i] == '\\' && rs[i+1] == 'r' && rs[i+2] == '\\' && rs[i+3] == 'n':
		return 4
	}
	return 0
}

// joinSplitWords removes a hyphen and line break after a letter (typographic
// hyphenation), and a bare hyphen or line break between letters when the word it
// splits is a rule word. Other line breaks become spaces. site/engine.js has the
// same function.
func joinSplitWords(s string) string {
	rs := []rune(s)
	out := make([]rune, 0, len(rs))
	skipBlank := func(j int) int {
		for j < len(rs) && (rs[j] == ' ' || rs[j] == '\t') {
			j++
		}
		return j
	}
	letterAt := func(j int) bool { return j < len(rs) && unicode.IsLetter(rs[j]) }
	// joined is the word that dropping out[...]..rs[j:] would make.
	joined := func(j int) string {
		k := len(out)
		for k > 0 && unicode.IsLetter(out[k-1]) {
			k--
		}
		e := j
		for e < len(rs) && unicode.IsLetter(rs[e]) {
			e++
		}
		return string(out[k:]) + string(rs[j:e])
	}
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		letterBefore := len(out) > 0 && unicode.IsLetter(out[len(out)-1])
		if isHyphen(r) && letterBefore {
			if letterAt(i+1) && isRuleWord(joined(i+1)) {
				continue
			}
			j := skipBlank(i + 1)
			if n := lineBreakAt(rs, j); n > 0 && letterAt(skipBlank(j+n)) {
				i = skipBlank(j+n) - 1
				continue
			}
		}
		if n := lineBreakAt(rs, i); n > 0 {
			trimmed := out
			for len(trimmed) > 0 && (trimmed[len(trimmed)-1] == ' ' || trimmed[len(trimmed)-1] == '\t') {
				trimmed = trimmed[:len(trimmed)-1]
			}
			j := skipBlank(i + n)
			if len(trimmed) == len(out) && letterBefore && letterAt(j) && isRuleWord(joined(j)) {
				i = j - 1
				continue
			}
			out = append(trimmed, ' ')
			i = j - 1
			continue
		}
		out = append(out, r)
	}
	return string(out)
}

func redact(s string, rule secretRule) (string, int) {
	idx := rule.Pattern.FindAllStringSubmatchIndex(s, -1)
	if len(idx) == 0 {
		return s, 0
	}
	var b strings.Builder
	b.Grow(len(s))
	last, n := 0, 0
	for _, m := range idx {
		start, end := m[0], m[1]
		if rule.Group > 0 && len(m) > 2*rule.Group+1 && m[2*rule.Group] >= 0 {
			start, end = m[2*rule.Group], m[2*rule.Group+1]
		}
		if rule.Validate != nil && !rule.Validate(s[start:end]) {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString(rule.Mask)
		last = end
		n++
	}
	b.WriteString(s[last:])
	return b.String(), n
}

// stripHiddenUnicode removes invisible/format characters and returns the ASCII text
// hidden in any Unicode tag characters (U+E0020..U+E007E).
func stripHiddenUnicode(s string) (string, int, string) {
	var b, tags strings.Builder
	b.Grow(len(s))
	removed := 0
	for _, r := range s {
		if r >= 0xE0020 && r <= 0xE007E {
			tags.WriteRune(r - 0xE0000)
		}
		if isStealthRune(r) {
			removed++
			continue
		}
		b.WriteRune(r)
	}
	return b.String(), removed, tags.String()
}

func isStealthRune(r rune) bool {
	if r == '\uFEFF' || (r >= '\u200B' && r <= '\u200F') || (r >= '\u202A' && r <= '\u202E') || (r >= '\u2060' && r <= '\u206F') {
		return true
	}
	if r >= 0xE0000 && r <= 0xE007F { // Unicode tag block, used for ASCII smuggling
		return true
	}
	if r == '\u00AD' || r == '\u034F' || r == '\u180E' || (r >= '\uFE00' && r <= '\uFE0F') { // soft hyphen, joiners, variation selectors
		return true
	}
	return unicode.Is(unicode.Cf, r)
}

// confusables maps common Cyrillic and Greek look-alikes to their Latin letters.
var confusables = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ɡ': 'g', 'һ': 'h', 'ⅼ': 'l', 'ո': 'n',
	'А': 'a', 'В': 'b', 'Е': 'e', 'К': 'k', 'М': 'm', 'Н': 'h', 'О': 'o', 'Р': 'p', 'С': 'c', 'Т': 't', 'Х': 'x', 'І': 'i',
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'ν': 'v', 'τ': 't', 'ι': 'i', 'κ': 'k', 'ε': 'e', 'υ': 'u',
	'Α': 'a', 'Β': 'b', 'Ε': 'e', 'Ι': 'i', 'Κ': 'k', 'Μ': 'm', 'Ν': 'n', 'Ο': 'o', 'Ρ': 'p', 'Τ': 't', 'Χ': 'x',
}

// devanagariNukta folds precomposed nukta letters, and candrabindu to anusvara.
var devanagariNukta = map[rune]rune{'\u0958': 'क', '\u0959': 'ख', '\u095A': 'ग', '\u095B': 'ज', '\u095C': 'ड', '\u095D': 'ढ', '\u095E': 'फ', '\u095F': 'य', '\u0901': 'ं'}

var leet = map[rune]rune{'0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's'}

// matchView builds the normalised text that IPI rules run against.
func matchView(s string) string {
	s, _, _ = stripHiddenUnicode(s)
	var b strings.Builder
	b.Grow(len(s))
	space := false
	for _, r := range s {
		switch {
		case r >= 0xFF01 && r <= 0xFF5E: // fullwidth ASCII
			r -= 0xFEE0
		case r == '\u3000':
			r = ' '
		}
		if m, ok := confusables[r]; ok {
			r = m
		}
		if r == '\u093C' { // Devanagari nukta: फ़ and फ are written both ways
			continue
		}
		if m, ok := devanagariNukta[r]; ok {
			r = m
		}
		// Arabic: drop vowel marks and tatweel, fold the alef forms and alef maqsura, so
		// "انسَ" and "إلى" are matched as written without marks.
		if (r >= 0x064B && r <= 0x0652) || r == 0x0640 {
			continue
		}
		switch r {
		case 'أ', 'إ', 'آ':
			r = 'ا'
		case 'ى':
			r = 'ي'
		}
		r = unicode.ToLower(r)
		if unicode.IsSpace(r) {
			if !space {
				b.WriteByte(' ')
				space = true
			}
			continue
		}
		space = false
		b.WriteRune(r)
	}
	return foldLeet(b.String())
}

func foldLeet(s string) string {
	rs := []rune(s)
	isLetter := func(i int) bool { return i >= 0 && i < len(rs) && unicode.IsLetter(rs[i]) }
	for i, r := range rs {
		if m, ok := leet[r]; ok && (isLetter(i-1) || isLetter(i+1)) {
			rs[i] = m
		}
	}
	return string(rs)
}

func decodeBase64Text(blob string) (string, bool) {
	trimmed := strings.TrimRight(blob, "=")
	var out []byte
	var err error
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if out, err = enc.DecodeString(trimmed); err == nil {
			break
		}
	}
	if err != nil || len(out) < 12 || !utf8.Valid(out) {
		return "", false
	}
	printable := 0
	for _, r := range string(out) {
		if unicode.IsPrint(r) || unicode.IsSpace(r) {
			printable++
		}
	}
	if printable*10 < utf8.RuneCount(out)*9 {
		return "", false
	}
	return string(out), true
}

// notCommand keeps a shell substitution in password=$(...) visible to the policy:
// it is a command, not a secret, and masking it would hide what runs.
func notCommand(match string) bool {
	return !strings.Contains(match, "$(") && !strings.Contains(match, "`")
}

func luhnValid(match string) bool {
	digits := make([]int, 0, 19)
	for _, r := range match {
		if r >= '0' && r <= '9' {
			digits = append(digits, int(r-'0'))
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if (len(digits)-1-i)%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

func validSSN(match string) bool {
	area, group, serial := match[0:3], match[4:6], match[7:11]
	return area != "000" && area != "666" && area[0] != '9' && group != "00" && serial != "0000"
}

func ibanValid(match string) bool {
	s := strings.ReplaceAll(match, " ", "")
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	s = s[4:] + s[:4]
	rem := 0
	for _, r := range s {
		var v int
		switch {
		case r >= '0' && r <= '9':
			v = int(r - '0')
			rem = (rem*10 + v) % 97
		case r >= 'A' && r <= 'Z':
			v = int(r-'A') + 10
			rem = (rem*100 + v) % 97
		default:
			return false
		}
	}
	return rem == 1
}
