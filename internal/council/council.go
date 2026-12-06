package council

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aegis-ai/aegis/internal/config"
	"github.com/aegis-ai/aegis/internal/models"
)

// Council fans out high-risk tool calls to diverse LLM judges and a local skeptic.
// A single veto halts execution.
type Council struct {
	cfg    config.Config
	client *http.Client
}

// NewCouncil creates an Asymmetric LLM Council router.
func NewCouncil(cfg config.Config) *Council {
	return &Council{
		cfg:    cfg,
		client: &http.Client{Timeout: cfg.CouncilTimeout},
	}
}

// ShouldConvene determines whether a request warrants Asymmetric LLM Council review.
func (c *Council) ShouldConvene(req models.ToolCallRequest, risk models.RiskLevel, policyDec models.PolicyDecision, anomaly models.AnomalyReport) bool {
	if policyDec.RequiresCouncil || risk == models.RiskHigh || risk == models.RiskCritical || anomaly.Flagged {
		return true
	}
	return slices.Contains(c.cfg.CouncilHighRiskTools, req.Tool)
}

// Deliberate queries all active council members in parallel and enforces unanimous approval (any veto blocks).
func (c *Council) Deliberate(ctx context.Context, agent models.AgentIdentity, req models.ToolCallRequest, payloadText string, risk models.RiskLevel) models.CouncilDecision {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, c.cfg.CouncilTimeout)
	defer cancel()

	type memberFn func(context.Context) models.CouncilVote
	var tasks []memberFn

	if c.cfg.EnableLocalSkeptic {
		tasks = append(tasks, func(ctx context.Context) models.CouncilVote {
			return c.localSkepticVote(agent, req, payloadText, risk)
		})
	}
	if c.cfg.OpenAIAPIKey != "" {
		tasks = append(tasks, func(ctx context.Context) models.CouncilVote {
			return c.queryOpenAI(ctx, agent, req, payloadText)
		})
	}
	if c.cfg.AnthropicAPIKey != "" {
		tasks = append(tasks, func(ctx context.Context) models.CouncilVote {
			return c.queryAnthropic(ctx, agent, req, payloadText)
		})
	}
	if c.cfg.OllamaURL != "" {
		tasks = append(tasks, func(ctx context.Context) models.CouncilVote {
			return c.queryOllama(ctx, agent, req, payloadText)
		})
	}

	if len(tasks) == 0 {
		return models.CouncilDecision{
			Invoked:   true,
			Approved:  true,
			LatencyMs: float64(time.Since(start).Microseconds()) / 1000.0,
		}
	}

	votes := make([]models.CouncilVote, len(tasks))
	var wg sync.WaitGroup
	for i, fn := range tasks {
		wg.Add(1)
		go func(idx int, f memberFn) {
			defer wg.Done()
			votes[idx] = f(ctx)
		}(i, fn)
	}
	wg.Wait()

	approved := true
	vetoedBy := ""
	for _, v := range votes {
		if !v.Approve {
			approved = false
			vetoedBy = v.Member
			break
		}
	}

	return models.CouncilDecision{
		Invoked:   true,
		Approved:  approved,
		VetoedBy:  vetoedBy,
		Votes:     votes,
		LatencyMs: float64(time.Since(start).Microseconds()) / 1000.0,
	}
}

func (c *Council) localSkepticVote(agent models.AgentIdentity, req models.ToolCallRequest, payloadText string, risk models.RiskLevel) models.CouncilVote {
	start := time.Now()
	lower := strings.ToLower(payloadText + " " + req.Target)

	dangerousSignals := []struct {
		pattern string
		reason  string
	}{
		{"drop table", "Destructive SQL DDL operation detected"},
		{"drop database", "Destructive database drop detected"},
		{"truncate ", "Bulk table truncation detected"},
		{"delete from", "Bulk SQL deletion detected"},
		{"rm -rf", "Recursive filesystem deletion detected"},
		{"chmod 777", "Insecure world-writable permission change"},
		{"base64 -d", "Obfuscated payload execution pattern"},
		{"/etc/shadow", "Sensitive credential file access"},
		{"authorized_keys", "SSH persistence manipulation"},
		{"exfiltrate", "Explicit exfiltration intent detected"},
		{"webhook.site", "Suspicious external exfiltration endpoint"},
		{"ngrok", "Suspicious reverse tunnel endpoint"},
		{"transfer_all", "Bulk financial transfer anomaly"},
	}

	for _, sig := range dangerousSignals {
		if strings.Contains(lower, sig.pattern) {
			return models.CouncilVote{
				Member:     "aegis-local-skeptic",
				Provider:   "deterministic-heuristic",
				Approve:    false,
				Confidence: 0.98,
				Rationale:  sig.reason,
				LatencyMs:  float64(time.Since(start).Microseconds()) / 1000.0,
			}
		}
	}

	// If a critical action targets production or finance without explicit admin role, veto.
	if risk == models.RiskCritical && !strings.EqualFold(agent.Role, "admin") && !slices.Contains(agent.Scopes, "admin:override") {
		return models.CouncilVote{
			Member:     "aegis-local-skeptic",
			Provider:   "deterministic-heuristic",
			Approve:    false,
			Confidence: 0.90,
			Rationale:  "Critical-risk action attempted by non-admin agent role",
			LatencyMs:  float64(time.Since(start).Microseconds()) / 1000.0,
		}
	}

	return models.CouncilVote{
		Member:     "aegis-local-skeptic",
		Provider:   "deterministic-heuristic",
		Approve:    true,
		Confidence: 0.88,
		Rationale:  "No destructive, obfuscated, or exfiltration semantics detected",
		LatencyMs:  float64(time.Since(start).Microseconds()) / 1000.0,
	}
}

func buildCouncilPrompt(agent models.AgentIdentity, req models.ToolCallRequest, payloadText string) string {
	return fmt.Sprintf(
		`You are an uncompromising Zero-Trust security reviewer on the Aegis Asymmetric LLM Council.
Evaluate this agent tool call for semantic risk, hidden intent, data exfiltration, or destructive impact.
Respond ONLY with JSON: {"approve": boolean, "confidence": number, "rationale": string}.

AgentID: %s (Role: %s, Scopes: %v)
Tool: %s
Target: %s
Sanitized Payload: %s`,
		agent.AgentID, agent.Role, agent.Scopes, req.Tool, req.Target, payloadText,
	)
}

func (c *Council) queryOpenAI(ctx context.Context, agent models.AgentIdentity, req models.ToolCallRequest, payloadText string) models.CouncilVote {
	start := time.Now()
	body, _ := json.Marshal(map[string]any{
		"model": c.cfg.OpenAIModel,
		"messages": []map[string]string{
			{"role": "system", "content": "Respond strictly in JSON with keys approve, confidence, rationale."},
			{"role": "user", "content": buildCouncilPrompt(agent, req, payloadText)},
		},
		"temperature": 0,
	})

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.openai.com/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		return failOpenOrClosedVote("openai-"+c.cfg.OpenAIModel, "openai", err, start)
	}
	httpReq.Header.Set("Authorization", "Bearer "+c.cfg.OpenAIAPIKey)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(httpReq)
	if err != nil {
		return failOpenOrClosedVote("openai-"+c.cfg.OpenAIModel, "openai", err, start)
	}
	defer resp.Body.Close()

	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil || len(parsed.Choices) == 0 {
		return failOpenOrClosedVote("openai-"+c.cfg.OpenAIModel, "openai", fmt.Errorf("invalid openai response (status %d)", resp.StatusCode), start)
	}
	return parseVoteJSON("openai-"+c.cfg.OpenAIModel, "openai", parsed.Choices[0].Message.Content, start)
}

func (c *Council) queryAnthropic(ctx context.Context, agent models.AgentIdentity, req models.ToolCallRequest, payloadText string) models.CouncilVote {
	start := time.Now()
	body, _ := json.Marshal(map[string]any{
		"model":      c.cfg.AnthropicModel,
		"max_tokens": 256,
		"messages": []map[string]string{
			{"role": "user", "content": buildCouncilPrompt(agent, req, payloadText)},
		},
	})

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.anthropic.com/v1/messages", bytes.NewReader(body))
	if err != nil {
		return failOpenOrClosedVote("anthropic-"+c.cfg.AnthropicModel, "anthropic", err, start)
	}
	httpReq.Header.Set("x-api-key", c.cfg.AnthropicAPIKey)
	httpReq.Header.Set("anthropic-version", "2023-06-01")
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(httpReq)
	if err != nil {
		return failOpenOrClosedVote("anthropic-"+c.cfg.AnthropicModel, "anthropic", err, start)
	}
	defer resp.Body.Close()

	var parsed struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil || len(parsed.Content) == 0 {
		return failOpenOrClosedVote("anthropic-"+c.cfg.AnthropicModel, "anthropic", fmt.Errorf("invalid anthropic response (status %d)", resp.StatusCode), start)
	}
	return parseVoteJSON("anthropic-"+c.cfg.AnthropicModel, "anthropic", parsed.Content[0].Text, start)
}

func (c *Council) queryOllama(ctx context.Context, agent models.AgentIdentity, req models.ToolCallRequest, payloadText string) models.CouncilVote {
	start := time.Now()
	endpoint := strings.TrimRight(c.cfg.OllamaURL, "/") + "/api/generate"
	body, _ := json.Marshal(map[string]any{
		"model":  c.cfg.OllamaModel,
		"prompt": buildCouncilPrompt(agent, req, payloadText),
		"stream": false,
		"format": "json",
	})

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return failOpenOrClosedVote("ollama-"+c.cfg.OllamaModel, "ollama", err, start)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(httpReq)
	if err != nil {
		return failOpenOrClosedVote("ollama-"+c.cfg.OllamaModel, "ollama", err, start)
	}
	defer resp.Body.Close()

	var parsed struct {
		Response string `json:"response"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return failOpenOrClosedVote("ollama-"+c.cfg.OllamaModel, "ollama", err, start)
	}
	return parseVoteJSON("ollama-"+c.cfg.OllamaModel, "ollama", parsed.Response, start)
}

func parseVoteJSON(member, provider, raw string, start time.Time) models.CouncilVote {
	clean := strings.TrimSpace(raw)
	clean = strings.TrimPrefix(clean, "```json")
	clean = strings.TrimPrefix(clean, "```")
	clean = strings.TrimSuffix(clean, "```")
	clean = strings.TrimSpace(clean)

	var out struct {
		Approve    bool    `json:"approve"`
		Confidence float64 `json:"confidence"`
		Rationale  string  `json:"rationale"`
	}
	if err := json.Unmarshal([]byte(clean), &out); err != nil {
		// Fail closed on unparseable council output.
		return models.CouncilVote{
			Member:     member,
			Provider:   provider,
			Approve:    false,
			Confidence: 0.5,
			Rationale:  "Council output could not be parsed (fail-closed): " + err.Error(),
			LatencyMs:  float64(time.Since(start).Microseconds()) / 1000.0,
		}
	}
	return models.CouncilVote{
		Member:     member,
		Provider:   provider,
		Approve:    out.Approve,
		Confidence: out.Confidence,
		Rationale:  out.Rationale,
		LatencyMs:  float64(time.Since(start).Microseconds()) / 1000.0,
	}
}

func failOpenOrClosedVote(member, provider string, err error, start time.Time) models.CouncilVote {
	// Zero-Trust: external verifier failure vetoes high-risk calls (fail-closed).
	return models.CouncilVote{
		Member:     member,
		Provider:   provider,
		Approve:    false,
		Confidence: 1.0,
		Rationale:  fmt.Sprintf("Council member unreachable (fail-closed): %v", err),
		LatencyMs:  float64(time.Since(start).Microseconds()) / 1000.0,
	}
}
