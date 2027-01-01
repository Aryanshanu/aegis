package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Aryanshanu/aegis/internal/models"
)

// Evaluator enforces deterministic Rules of Engagement via OPA or embedded fallback.
type Evaluator struct {
	opaURL        string
	policyPath    string
	allowFallback bool
	client        *http.Client
	errors        atomic.Int64
}

// Errors reports how many OPA queries have failed.
func (e *Evaluator) Errors() int64 { return e.errors.Load() }

// NewEvaluator constructs an OPA evaluator. With an empty opaURL it uses the embedded
// Rego-equivalent evaluator. With an OPA server configured, an OPA error denies the
// call (fail closed) unless allowFallback is set: a deployment's real policy may be
// stricter than the embedded default, so silently switching to it would weaken it.
func NewEvaluator(opaURL, policyPath string, allowFallback bool) *Evaluator {
	return &Evaluator{
		opaURL:        strings.TrimRight(opaURL, "/"),
		policyPath:    policyPath,
		allowFallback: allowFallback,
		client:        &http.Client{Timeout: 800 * time.Millisecond},
	}
}

type opaInput struct {
	Revoked     bool                 `json:"revoked"`
	Tool        string               `json:"tool"`
	Target      string               `json:"target"`
	PayloadText string               `json:"payload_text"`
	RiskLevel   string               `json:"risk_level"`
	Agent       models.AgentIdentity `json:"agent"`
	Analysis    Analysis             `json:"analysis"`
	// Set only for a command tool called by an agent with allowed_commands (allowlist.go).
	CommandCheck *CommandCheck `json:"command_check,omitempty"`
}

type opaResponse struct {
	Result *struct {
		Allow           bool     `json:"allow"`
		Reasons         []string `json:"reasons"`
		RequiresCouncil bool     `json:"requires_council"`
	} `json:"result"`
}

// Evaluate checks whether the agent is deterministically authorized to execute the tool call.
func (e *Evaluator) Evaluate(
	ctx context.Context,
	agent models.AgentIdentity,
	revoked bool,
	tool string,
	target string,
	payloadText string,
	riskLevel models.RiskLevel,
) models.PolicyDecision {
	if agent.AllowedTools == nil {
		agent.AllowedTools = []string{}
	}
	if agent.AllowedTargets == nil {
		agent.AllowedTargets = []string{}
	}
	if agent.Scopes == nil {
		agent.Scopes = []string{}
	}
	input := opaInput{
		Revoked:     revoked,
		Tool:        tool,
		Target:      target,
		PayloadText: payloadText,
		RiskLevel:   string(riskLevel),
		Agent:       agent,
	}

	if e.opaURL != "" {
		input.Analysis = Analyze(tool, target, payloadText)
		input.CommandCheck = CheckCommands(agent.AllowedCommands, tool, target, payloadText)
		dec, err := e.queryOPA(ctx, input)
		if err == nil {
			dec.Engine = "opa"
			return dec
		}
		e.errors.Add(1)
		slog.Error("policy: OPA query failed", "err", err, "fallback", e.allowFallback)
		if !e.allowFallback {
			return models.PolicyDecision{Allow: false, Reasons: []string{"policy_engine_unavailable"}, Engine: "opa-unavailable"}
		}
		dec = evaluateEmbedded(input)
		dec.Engine = "embedded-rego-fallback (opa error)"
		return dec
	}

	dec := evaluateEmbedded(input)
	dec.Engine = "embedded-rego"
	return dec
}

// Ready checks OPA's health endpoint, including that its bundles are loaded.
func (e *Evaluator) Ready(ctx context.Context) error {
	if e.opaURL == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.opaURL+"/health?bundles", nil)
	if err != nil {
		return err
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("opa health HTTP %d", resp.StatusCode)
	}
	return nil
}

func (e *Evaluator) queryOPA(ctx context.Context, input opaInput) (models.PolicyDecision, error) {
	body, err := json.Marshal(map[string]any{"input": input})
	if err != nil {
		return models.PolicyDecision{}, err
	}
	endpoint := fmt.Sprintf("%s%s", e.opaURL, e.policyPath)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return models.PolicyDecision{}, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := e.client.Do(req)
	if err != nil {
		return models.PolicyDecision{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return models.PolicyDecision{}, fmt.Errorf("opa status %d", resp.StatusCode)
	}

	var out opaResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return models.PolicyDecision{}, err
	}
	if out.Result == nil {
		// An undefined decision (wrong policy path, policy not loaded) is an error, not a deny-with-no-reason.
		return models.PolicyDecision{}, fmt.Errorf("opa returned no result for %s", e.policyPath)
	}

	return models.PolicyDecision{
		Allow:           out.Result.Allow,
		Reasons:         out.Result.Reasons,
		RequiresCouncil: out.Result.RequiresCouncil,
	}, nil
}

// internalScope lets an agent reach loopback, link-local and private addresses
// (the net_internal_allowed rule in policies/aegis.rego).
const internalScope = "net:internal"

// evaluateEmbedded mirrors policies/aegis.rego so local dev and tests work without a live OPA sidecar.
func evaluateEmbedded(in opaInput) models.PolicyDecision {
	var reasons []string

	if in.Revoked {
		reasons = append(reasons, "agent_revoked")
	}

	toolAllowed := slices.Contains(in.Agent.AllowedTools, in.Tool) || slices.Contains(in.Agent.AllowedTools, "*")
	if !toolAllowed {
		reasons = append(reasons, "tool_not_in_scope")
	}

	// Recomputed here so the embedded engine never trusts a supplied analysis.
	found := Analyze(in.Tool, in.Target, in.PayloadText)

	dangerousSystem := found.ProtectedTarget || containsDangerousTarget(in.Target) || containsDangerousTarget(in.PayloadText) || containsTraversal(in.Target) ||
		(found.InternalTarget && !slices.Contains(in.Agent.Scopes, internalScope))
	targetAllowed := !dangerousSystem
	// Deny by default: no listed target means no target. "*" opts in to any.
	if targetAllowed && !slices.Contains(in.Agent.AllowedTargets, "*") {
		matched := false
		for _, prefix := range in.Agent.AllowedTargets {
			if underPrefix(in.Target, prefix) {
				matched = true
				break
			}
		}
		targetAllowed = matched
	}
	if !targetAllowed {
		reasons = append(reasons, "target_not_allowed")
	}
	reasons = append(reasons, deniedArguments(found.ArgumentTargets, in.Agent.AllowedTargets)...)

	commands := canonicalCommands(in.PayloadText)
	tool := strings.ToLower(in.Tool)
	if sqlTool.MatchString(tool) && !slices.Contains(in.Agent.Scopes, "sql:write") && (found.SQLWrite || matchesAny(sqlWrites, commands)) {
		reasons = append(reasons, "forbidden_sql_mutation")
	}
	if (codeTool.MatchString(tool) && found.ShellForbidden) || (isShellTool(tool) && (found.ShellForbidden || matchesAny(shellPatterns, commands))) {
		reasons = append(reasons, "forbidden_shell_pattern")
	}
	if commandNotAllowed(in.Agent.AllowedCommands, CheckCommands(in.Agent.AllowedCommands, in.Tool, in.Target, in.PayloadText)) {
		reasons = append(reasons, "command_not_allowed")
	}

	if riskRank(in.RiskLevel) > ceilingRank(in.Agent.MaxRisk) {
		reasons = append(reasons, "risk_exceeds_agent_ceiling")
	}

	allow := len(reasons) == 0
	requiresCouncil := allow && (in.RiskLevel == string(models.RiskHigh) || in.RiskLevel == string(models.RiskCritical))

	return models.PolicyDecision{
		Allow:           allow,
		Reasons:         reasons,
		RequiresCouncil: requiresCouncil,
	}
}

// deniedArguments mirrors denied_argument_fields in policies/aegis.rego: every path,
// URL or host named in the arguments must be allowed as a target would be.
func deniedArguments(refs []ArgumentTarget, allowed []string) []string {
	if slices.Contains(allowed, "*") {
		return nil // protected system paths are checked by ProtectedTarget
	}
	var out []string
	for _, r := range refs {
		reason := "argument_target_not_allowed:" + r.Field
		if !argumentAllowed(r, allowed) && !slices.Contains(out, reason) {
			out = append(out, reason)
		}
	}
	return out
}

func argumentAllowed(r ArgumentTarget, allowed []string) bool {
	if r.Escapes {
		return false
	}
	var forms []string
	switch {
	case r.Kind == "host":
		forms = []string{"https://" + r.Value + "/", "http://" + r.Value + "/"}
		if slices.Contains(allowed, r.Value) {
			return true
		}
	case strings.HasPrefix(r.Value, "//"): // a URL with no scheme
		forms = []string{"https:" + r.Value, "http:" + r.Value}
	default:
		forms = []string{r.Value}
	}
	// A directory named without its slash: cd /srv/app under "/srv/app/".
	if f := forms[len(forms)-1]; !strings.HasSuffix(f, "/") {
		forms = append(forms, f+"/")
	}
	for _, f := range forms {
		for _, p := range allowed {
			if underPrefix(f, p) {
				return true
			}
		}
	}
	return false
}

// commandNotAllowed mirrors command_not_allowed in policies/aegis.rego. check is nil
// unless the agent has an allowlist and the tool runs commands.
func commandNotAllowed(rules []models.CommandRule, check *CommandCheck) bool {
	if check == nil {
		return false
	}
	if !check.Allowed {
		return true
	}
	return slices.ContainsFunc(check.Commands, func(name string) bool {
		return !slices.ContainsFunc(rules, func(r models.CommandRule) bool { return r.Command == name })
	})
}

func containsDangerousTarget(s string) bool {
	lower := strings.ToLower(s)
	for _, blocked := range blockedTargets {
		if strings.Contains(lower, blocked) {
			return true
		}
	}
	return false
}

// underPrefix reports whether target is prefix itself or sits below it, so that
// "hr" does not also grant "hr-private".
func underPrefix(target, prefix string) bool {
	if prefix == "" {
		return false
	}
	// A prefix ending in a delimiter ("hr/", "analytics.", "s3:") names a namespace.
	if target == prefix || strings.ContainsRune("/.:", rune(prefix[len(prefix)-1])) {
		return strings.HasPrefix(target, prefix)
	}
	return strings.HasPrefix(target, prefix+"/") || strings.HasPrefix(target, prefix+"?")
}

// The patterns below mirror sql_writes and shell_patterns in policies/aegis.rego.
var sqlWrites = compileAll(
	`\b(insert|merge)\s+into\b`,
	`\breplace\s+into\b`,
	`\bupdate\s+[^\s;]+(\s+(as\s+)?\w+)?\s+set\b`,
	`\bdelete\s+from\b`,
	`\b(drop|alter|create)\s+(or\s+replace\s+)?((temp|temporary|materialized|unlogged|global|unique)\s+)*(table|database|schema|view|index|function|procedure|trigger|user|role|sequence|type|extension|tablespace|policy)\b`,
	`\bdrop\s+owned\b`,
	`\balter\s+system\b`,
	`\btruncate\s+\S`,
	`\b(grant|revoke)\s+[\w, ]+\s+(on|to|from)\b`,
	`\bcopy\s+\S+.*?\b(to|from)\s+(program\b|')`,
)

var shellPatterns = compileAll(
	`\brm\s+(-\S+\s+)*(-[a-z]*r[a-z]*|--recursive)\b`,
	`\bmkfs\b`,
	`:\(\)\s*\{`,
	`\b(curl|wget|nc|ncat)\b`,
	`\|\s*(\S*/)?(sh|bash|zsh|dash)\b`,
	`\bdd\s+if=`,
)

var (
	blockComments = regexp.MustCompile(`(?s)/\*.*?\*/`)
	lineComments  = regexp.MustCompile(`--[^\n]*`)
	spaceRuns     = regexp.MustCompile(`\s+`)
	// Undo the escaping json.Marshal applies, so "a\u0026\u0026curl" reads as "a&&curl".
	jsonUnescape = strings.NewReplacer(`\u0026`, "&", `\u003c`, "<", `\u003e`, ">",
		`\n`, "\n", `\r`, "\n", `\t`, " ", `\f`, " ", `\b`, " ", `\u000b`, " ")
)

func compileAll(patterns ...string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, len(patterns))
	for i, p := range patterns {
		out[i] = regexp.MustCompile(p)
	}
	return out
}

func matchesAny(rules []*regexp.Regexp, commands []string) bool {
	return slices.ContainsFunc(rules, func(r *regexp.Regexp) bool {
		return slices.ContainsFunc(commands, r.MatchString)
	})
}

// canonicalCommands returns the lower-cased payload twice: as sent, and with SQL
// comments removed, so a comment marker inside a string literal cannot hide the
// statement after it. Both collapse runs of space.
func canonicalCommands(s string) []string {
	decoded := jsonUnescape.Replace(strings.ToLower(s))
	stripped := blockComments.ReplaceAllString(lineComments.ReplaceAllString(decoded, " "), " ")
	return []string{spaceRuns.ReplaceAllString(decoded, " "), spaceRuns.ReplaceAllString(stripped, " ")}
}

// containsTraversal mirrors the ".." / "%2e" dangerous_system_target rule in policies/aegis.rego.
func containsTraversal(target string) bool {
	lower := strings.ToLower(target)
	for _, marker := range traversalMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// traversalMarkers mirrors the traversal and NUL-byte rules in policies/aegis.rego.
// "%25" is a percent sign that is itself encoded (%252e), so a second decoder
// would turn it into a dot; the fullwidth, ideographic, halfwidth and leader
// dots are what a Unicode normalizer turns into "..".
var traversalMarkers = []string{"..", "%2e", "%25", "%00", "\x00", "\uff0e", "\u3002", "\uff61", "\u2025", "\u2024"}

// ceilingRank mirrors ceiling_rank in policies/aegis.rego: an unknown agent ceiling permits nothing.
func ceilingRank(level string) int {
	switch strings.ToLower(level) {
	case "low", "medium", "high", "critical":
		return riskRank(level)
	default:
		return 0
	}
}

func riskRank(level string) int {
	switch strings.ToLower(level) {
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	default:
		return 4
	}
}
