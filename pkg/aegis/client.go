// Package aegis is the public Go SDK for the Aegis gateway.
//
// Agents use Client to route tool calls through /v1/intercept. Operators use
// AdminClient for the control plane (minting agent tokens, the kill switch, and
// audit verification).
package aegis

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Aryanshanu/aegis/internal/models"
)

// Public aliases for the gateway's wire types. Go code outside this module cannot
// import internal packages, so these names are the supported way to use them.
type (
	ToolCallRequest   = models.ToolCallRequest
	InterceptResponse = models.InterceptResponse
	AgentIdentity     = models.AgentIdentity
	CommandRule       = models.CommandRule // an entry of AgentIdentity.AllowedCommands
	KillSwitchEvent   = models.KillSwitchEvent
	AuditEvent        = models.AuditEvent
	AgentStatus       = models.AgentStatus
	RiskLevel         = models.RiskLevel
	Verdict           = models.Verdict
)

// Verdicts returned by the gateway.
const (
	VerdictAllow      = models.VerdictAllow
	VerdictDenyPolicy = models.VerdictDenyPolicy
	VerdictDenyIPI    = models.VerdictDenyIPI
	VerdictDenyAuth   = models.VerdictDenyAuth
	VerdictKillSwitch = models.VerdictKillSwitch
	VerdictVetoed     = models.VerdictVetoed
)

// ErrBlocked is wrapped by the error Client.Execute returns when Aegis blocks a call.
var ErrBlocked = errors.New("aegis blocked the tool call")

// BlockedError describes a call that Aegis denied, vetoed or isolated.
type BlockedError struct {
	Response *InterceptResponse
}

func (e *BlockedError) Error() string {
	return fmt.Sprintf("aegis blocked %s [%s]: %s", e.Response.Tool, e.Response.Verdict, strings.Join(e.Response.Reasons, ", "))
}

func (e *BlockedError) Unwrap() error { return ErrBlocked }

// Client routes an agent's tool calls through the gateway with the agent's scoped JWT.
type Client struct {
	baseURL    string
	agentToken string
	httpClient *http.Client
}

// Option configures a Client or AdminClient.
type Option func(*http.Client)

// WithHTTPClient replaces the default HTTP client (10s timeout).
func WithHTTPClient(c *http.Client) Option {
	return func(dst *http.Client) { *dst = *c }
}

func newHTTPClient(opts []Option) *http.Client {
	c := &http.Client{Timeout: 10 * time.Second}
	for _, o := range opts {
		o(c)
	}
	return c
}

// NewClient initializes an agent client.
func NewClient(baseURL, agentToken string, opts ...Option) *Client {
	return &Client{
		baseURL:    strings.TrimRight(baseURL, "/"),
		agentToken: agentToken,
		httpClient: newHTTPClient(opts),
	}
}

// Intercept submits a tool call and returns the gateway's decision, whatever it was.
func (c *Client) Intercept(ctx context.Context, req ToolCallRequest) (*InterceptResponse, error) {
	var out InterceptResponse
	status, err := do(ctx, c.httpClient, http.MethodPost, c.baseURL+"/v1/intercept", map[string]string{"Authorization": "Bearer " + c.agentToken}, req, &out)
	if err != nil {
		return nil, err
	}
	if out.Verdict == "" {
		return nil, fmt.Errorf("aegis: unexpected response (HTTP %d)", status)
	}
	return &out, nil
}

// Execute is Intercept that returns a *BlockedError (matching ErrBlocked) unless the call was allowed.
func (c *Client) Execute(ctx context.Context, req ToolCallRequest) (*InterceptResponse, error) {
	resp, err := c.Intercept(ctx, req)
	if err != nil {
		return nil, err
	}
	if !resp.Allowed {
		return resp, &BlockedError{Response: resp}
	}
	return resp, nil
}

// AdminClient calls the operator control plane with AEGIS_ADMIN_TOKEN.
type AdminClient struct {
	baseURL    string
	adminToken string
	httpClient *http.Client
}

// NewAdminClient initializes a control-plane client.
func NewAdminClient(baseURL, adminToken string, opts ...Option) *AdminClient {
	return &AdminClient{baseURL: strings.TrimRight(baseURL, "/"), adminToken: adminToken, httpClient: newHTTPClient(opts)}
}

func (a *AdminClient) call(ctx context.Context, method, path string, body, out any) error {
	status, err := do(ctx, a.httpClient, method, a.baseURL+path, map[string]string{"X-Aegis-Admin-Token": a.adminToken}, body, out)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("aegis: %s %s returned HTTP %d", method, path, status)
	}
	return nil
}

// MintToken issues a scoped agent JWT. ttl is capped at 24h by the gateway.
func (a *AdminClient) MintToken(ctx context.Context, id AgentIdentity, ttl time.Duration) (string, error) {
	var out struct {
		Token string `json:"token"`
	}
	body := map[string]any{
		"agent_id": id.AgentID, "role": id.Role, "allowed_tools": id.AllowedTools,
		"allowed_targets": id.AllowedTargets, "scopes": id.Scopes, "max_risk": id.MaxRisk,
		"ttl_seconds": int(ttl.Seconds()),
	}
	// Sent only when set: nil means no allowlist, an empty list allows no command.
	if id.AllowedCommands != nil {
		body["allowed_commands"] = id.AllowedCommands
	}
	err := a.call(ctx, http.MethodPost, "/v1/tokens/mint", body, &out)
	return out.Token, err
}

// Kill isolates an agent immediately.
func (a *AdminClient) Kill(ctx context.Context, agentID, reason string) (*KillSwitchEvent, error) {
	var ev KillSwitchEvent
	err := a.call(ctx, http.MethodPost, "/v1/killswitch/trigger", map[string]string{"agent_id": agentID, "reason": reason}, &ev)
	return &ev, err
}

// Restore lifts isolation after review. Tokens revoked by an automatic kill stay revoked.
func (a *AdminClient) Restore(ctx context.Context, agentID string) error {
	return a.call(ctx, http.MethodPost, "/v1/killswitch/restore", map[string]string{"agent_id": agentID}, nil)
}

// Agents lists tracked agents and their isolation status.
func (a *AdminClient) Agents(ctx context.Context) ([]AgentStatus, error) {
	var out []AgentStatus
	err := a.call(ctx, http.MethodGet, "/v1/agents", nil, &out)
	return out, err
}

// AuditVerification is the result of GET /v1/audit/verify.
type AuditVerification struct {
	Valid    bool   `json:"valid"`
	Checked  int    `json:"checked"`
	BrokenAt int    `json:"broken_at"`
	BrokenID string `json:"broken_event_id"`
	Problem  string `json:"problem"`
	HeadHash string `json:"head_hash"`
}

// VerifyAudit recomputes the audit hash chain. Tampering is reported as Valid=false, not as an error.
func (a *AdminClient) VerifyAudit(ctx context.Context) (*AuditVerification, error) {
	var out AuditVerification
	status, err := do(ctx, a.httpClient, http.MethodGet, a.baseURL+"/v1/audit/verify", map[string]string{"X-Aegis-Admin-Token": a.adminToken}, nil, &out)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK && status != http.StatusConflict {
		return nil, fmt.Errorf("aegis: audit verify returned HTTP %d", status)
	}
	return &out, nil
}

func do(ctx context.Context, hc *http.Client, method, url string, headers map[string]string, body, out any) (int, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rdr)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if out == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out); err != nil {
		if resp.StatusCode >= 300 {
			return resp.StatusCode, nil
		}
		return resp.StatusCode, fmt.Errorf("aegis: decode response (HTTP %d): %w", resp.StatusCode, err)
	}
	return resp.StatusCode, nil
}
