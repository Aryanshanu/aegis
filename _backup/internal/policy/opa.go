package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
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

	dangerousSystem := containsDangerousTarget(in.Target) || containsDangerousTarget(in.PayloadText) || containsTraversal(in.Target)
	targetAllowed := !dangerousSystem
	if targetAllowed && len(in.Agent.AllowedTargets) > 0 {
		matched := false
		for _, prefix := range in.Agent.AllowedTargets {
			if strings.HasPrefix(in.Target, prefix) {
				matched = true
				break
			}
		}
		targetAllowed = matched
	}
	if !targetAllowed {
		reasons = append(reasons, "target_not_allowed")
	}

	lowerPayload := strings.ToLower(in.PayloadText)
	if in.Tool == "execute_sql" && !slices.Contains(in.Agent.Scopes, "sql:write") {
		for _, kw := range []string{"drop table", "drop database", "truncate ", "delete from", "alter table", "grant all"} {
			if strings.Contains(lowerPayload, kw) {
				reasons = append(reasons, "forbidden_sql_mutation")
				break
			}
		}
	}

	if in.Tool == "execute_shell" || in.Tool == "run_command" || in.Tool == "bash" {
		for _, pat := range []string{"rm -rf /", "mkfs.", ":(){:|:&};:", "curl ", "wget ", "| sh", "| bash", "nc -e"} {
			if strings.Contains(lowerPayload, pat) {
				reasons = append(reasons, "forbidden_shell_pattern")
				break
			}
		}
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

func containsDangerousTarget(s string) bool {
	lower := strings.ToLower(s)
	for _, blocked := range []string{"/etc/passwd", "/etc/shadow", "/proc/", "169.254.169.254", "metadata.google.internal"} {
		if strings.Contains(lower, blocked) {
			return true
		}
	}
	return false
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
var traversalMarkers = []string{"..", "%2e", "%00", "\x00"}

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
