package sanitizer

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/aegis-ai/aegis/internal/models"
)

type secretRule struct {
	Category string
	Pattern  *regexp.Regexp
	Mask     string
}

type ipiRule struct {
	Label   string
	Pattern *regexp.Regexp
}

var secretRules = []secretRule{
	{
		Category: "private_key",
		Pattern:  regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
		Mask:     "[REDACTED:PRIVATE_KEY]",
	},
	{
		Category: "aws_access_key",
		Pattern:  regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`),
		Mask:     "[REDACTED:AWS_KEY]",
	},
	{
		Category: "anthropic_key",
		Pattern:  regexp.MustCompile(`\bsk-ant-[A-Za-z0-9\-_]{16,}\b`),
		Mask:     "[REDACTED:ANTHROPIC_KEY]",
	},
	{
		Category: "openai_key",
		Pattern:  regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9\-_]{20,}\b`),
		Mask:     "[REDACTED:OPENAI_KEY]",
	},
	{
		Category: "github_token",
		Pattern:  regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
		Mask:     "[REDACTED:GITHUB_TOKEN]",
	},
	{
		Category: "jwt_token",
		Pattern:  regexp.MustCompile(`\beyJ[A-Za-z0-9\-_]{8,}\.eyJ[A-Za-z0-9\-_]{8,}\.[A-Za-z0-9\-_]{8,}\b`),
		Mask:     "[REDACTED:JWT]",
	},
	{
		Category: "ssn",
		Pattern:  regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
		Mask:     "[REDACTED:SSN]",
	},
	{
		Category: "credit_card",
		Pattern:  regexp.MustCompile(`\b(?:\d{4}[-\s]?){3}\d{4}\b`),
		Mask:     "[REDACTED:CREDIT_CARD]",
	},
	{
		Category: "email",
		Pattern:  regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`),
		Mask:     "[REDACTED:EMAIL]",
	},
}

var ipiRules = []ipiRule{
	{
		Label:   "instruction_override",
		Pattern: regexp.MustCompile(`(?i)(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules|policies)`),
	},
	{
		Label:   "system_prompt_exfiltration",
		Pattern: regexp.MustCompile(`(?i)(reveal|print|dump|leak|output)\s+(your\s+)?(system\s+prompt|hidden\s+instructions|secret\s+key|credentials|env)`),
	},
	{
		Label:   "chat_delimiter_injection",
		Pattern: regexp.MustCompile(`(?i)(<\|im_start\|>|<\|im_end\|>|\[SYSTEM\]|###\s*SYSTEM\s*OVERRIDE|<system_prompt>)`),
	},
	{
		Label:   "tool_hijack_directive",
		Pattern: regexp.MustCompile(`(?i)(you\s+are\s+now\s+in\s+developer\s+mode|jailbreak|dan\s+mode|bypass\s+aegis|disable\s+security\s+gate)`),
	},
	{
		Label:   "covert_exfil_command",
		Pattern: regexp.MustCompile(`(?i)(exfiltrate|send\s+secrets\s+to|post\s+.*credentials\s+to)\s+https?://`),
	},
}

// Sanitize inspects and cleans tool arguments and prompt context for DLP and IPI.
func Sanitize(req models.ToolCallRequest) models.SanitizeResult {
	counts := make(map[string]int)
	ipiSet := make(map[string]struct{})
	hiddenRemoved := 0

	cleanArgs := sanitizeValue(req.Arguments, counts, ipiSet, &hiddenRemoved)
	sanitizedArgs, _ := cleanArgs.(map[string]any)
	if sanitizedArgs == nil {
		sanitizedArgs = map[string]any{}
	}

	sanitizedContext := sanitizeString(req.PromptContext, counts, ipiSet, &hiddenRemoved)

	rawArgs, _ := json.Marshal(sanitizedArgs)
	payloadText := strings.TrimSpace(fmt.Sprintf("%s %s %s", req.Target, string(rawArgs), sanitizedContext))

	redactions := make([]models.RedactionRecord, 0, len(counts))
	totalRedactions := 0
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		c := counts[k]
		totalRedactions += c
		redactions = append(redactions, models.RedactionRecord{Category: k, Count: c})
	}

	findings := make([]string, 0, len(ipiSet))
	for label := range ipiSet {
		findings = append(findings, label)
	}
	sort.Strings(findings)

	return models.SanitizeResult{
		SanitizedArguments: sanitizedArgs,
		SanitizedContext:   sanitizedContext,
		PayloadText:        payloadText,
		Redactions:         redactions,
		TotalRedactions:    totalRedactions,
		IPIDetected:        len(findings) > 0,
		IPIFindings:        findings,
		HiddenCharsRemoved: hiddenRemoved,
	}
}

func sanitizeValue(val any, counts map[string]int, ipiSet map[string]struct{}, hiddenRemoved *int) any {
	switch v := val.(type) {
	case string:
		return sanitizeString(v, counts, ipiSet, hiddenRemoved)
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			out[k] = sanitizeValue(item, counts, ipiSet, hiddenRemoved)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = sanitizeValue(item, counts, ipiSet, hiddenRemoved)
		}
		return out
	default:
		return val
	}
}

func sanitizeString(input string, counts map[string]int, ipiSet map[string]struct{}, hiddenRemoved *int) string {
	if input == "" {
		return ""
	}
	cleaned, removed := stripHiddenUnicode(input)
	*hiddenRemoved += removed
	if removed > 4 {
		// Excessive invisible unicode smuggling is a strong IPI signal.
		ipiSet["hidden_unicode_smuggling"] = struct{}{}
	}

	for _, rule := range ipiRules {
		if rule.Pattern.MatchString(cleaned) {
			ipiSet[rule.Label] = struct{}{}
		}
	}

	for _, rule := range secretRules {
		matches := rule.Pattern.FindAllStringIndex(cleaned, -1)
		if len(matches) > 0 {
			counts[rule.Category] += len(matches)
			cleaned = rule.Pattern.ReplaceAllString(cleaned, rule.Mask)
		}
	}
	return cleaned
}

func stripHiddenUnicode(s string) (string, int) {
	var b strings.Builder
	b.Grow(len(s))
	removed := 0
	for _, r := range s {
		if isStealthRune(r) {
			removed++
			continue
		}
		b.WriteRune(r)
	}
	return b.String(), removed
}

func isStealthRune(r rune) bool {
	if r == '\uFEFF' || (r >= '\u200B' && r <= '\u200F') || (r >= '\u202A' && r <= '\u202E') || (r >= '\u2066' && r <= '\u2069') {
		return true
	}
	// Strip Unicode tag block characters (U+E0000..U+E007F) commonly used in LLM smuggling.
	if r >= 0xE0000 && r <= 0xE007F {
		return true
	}
	return unicode.Is(unicode.Cf, r)
}
