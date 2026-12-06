package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/aegis-ai/aegis/internal/models"
)

// Evaluator enforces deterministic Rules of Engagement via OPA or embedded fallback.
type Evaluator struct {
	opaURL     string
	policyPath string
	client     *http.Client
}

// NewEvaluator constructs an OPA evaluator. If opaURL is empty, it uses the embedded Rego-equivalent evaluator.
func NewEvaluator(opaURL, policyPath string) *Evaluator {
	return &Evaluator{
		opaURL:     strings.TrimRight(opaURL, "/"),
		policyPath: policyPath,
		client:     &http.Client{Timeout: 800 * time.Millisecond},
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
	Result struct {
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
		if dec, err := e.queryOPA(ctx, input); err == nil {
			dec.Engine = "opa"
			return dec
		}
	}

	dec := evaluateEmbedded(input)
	dec.Engine = "embedded-rego-fallback"
	return dec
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
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return models.PolicyDecision{}, err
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

	dangerousSystem := containsDangerousTarget(in.Target) || containsDangerousTarget(in.PayloadText)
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

	if riskRank(in.RiskLevel) > riskRank(in.Agent.MaxRisk) {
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
