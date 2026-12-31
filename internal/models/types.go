package models

import "time"

// RiskLevel represents the evaluated severity of a tool invocation.
type RiskLevel string

const (
	RiskLow      RiskLevel = "low"
	RiskMedium   RiskLevel = "medium"
	RiskHigh     RiskLevel = "high"
	RiskCritical RiskLevel = "critical"
)

// Verdict represents the final governance disposition of a request.
type Verdict string

const (
	VerdictAllow      Verdict = "ALLOW"
	VerdictDenyPolicy Verdict = "DENY_POLICY"
	VerdictDenyIPI    Verdict = "DENY_IPI"
	VerdictDenyAuth   Verdict = "DENY_AUTH"
	VerdictKillSwitch Verdict = "KILL_SWITCH"
	VerdictVetoed     Verdict = "VETOED_BY_COUNCIL"
)

// AgentIdentity holds verified claims extracted from an agent's scoped JWT.
type AgentIdentity struct {
	AgentID        string   `json:"id"`
	Role           string   `json:"role"`
	AllowedTools   []string `json:"allowed_tools"`
	AllowedTargets []string `json:"allowed_targets"`
	Scopes         []string `json:"scopes"`
	MaxRisk        string   `json:"max_risk"`
	TokenID        string   `json:"jti"`
	// AllowedCommands, when not nil, is the only set of commands shell-like and code
	// tools may run (an empty list allows none). nil leaves the denylists alone.
	AllowedCommands []CommandRule `json:"allowed_commands"`
}

// ToolCallRequest represents an intercepted tool call from an autonomous agent.
type ToolCallRequest struct {
	RequestID       string         `json:"request_id,omitempty"`
	SessionID       string         `json:"session_id,omitempty"`
	Framework       string         `json:"framework,omitempty"` // langchain, autogen, crewai, custom
	Tool            string         `json:"tool"`
	Target          string         `json:"target,omitempty"`
	Arguments       map[string]any `json:"arguments,omitempty"`
	PromptContext   string         `json:"prompt_context,omitempty"`
	EstimatedTokens int            `json:"estimated_tokens,omitempty"`
	RiskHint        RiskLevel      `json:"risk_hint,omitempty"`
	UpstreamURL     string         `json:"upstream_url,omitempty"`
}

// RedactionRecord captures a single DLP redaction event without exposing raw secrets.
type RedactionRecord struct {
	Category string `json:"category"`
	Count    int    `json:"count"`
}

// SanitizeResult summarizes pre-context DLP and IPI inspection.
type SanitizeResult struct {
	SanitizedArguments map[string]any    `json:"sanitized_arguments"`
	SanitizedContext   string            `json:"sanitized_context"`
	PayloadText        string            `json:"payload_text"`
	Redactions         []RedactionRecord `json:"redactions"`
	TotalRedactions    int               `json:"total_redactions"`
	IPIDetected        bool              `json:"ipi_detected"`
	IPIFindings        []string          `json:"ipi_findings,omitempty"`
	HiddenCharsRemoved int               `json:"hidden_chars_removed"`
}

// PolicyDecision holds the result of OPA / Rego evaluation.
type PolicyDecision struct {
	Allow           bool     `json:"allow"`
	Reasons         []string `json:"reasons,omitempty"`
	RequiresCouncil bool     `json:"requires_council"`
	Engine          string   `json:"engine"` // "opa" or "embedded-rego-fallback"
}

// AnomalyReport captures velocity, payload, budget, and semantic drift telemetry.
type AnomalyReport struct {
	Flagged          bool     `json:"flagged"`
	TriggerKill      bool     `json:"trigger_kill"`
	RequestsInWindow int      `json:"requests_in_window"`
	MaxInWindow      int      `json:"max_in_window"`
	PayloadBytes     int      `json:"payload_bytes"`
	TokensUsed       int      `json:"tokens_used"`
	TokenBudget      int      `json:"token_budget"`
	DriftScore       float64  `json:"drift_score"`
	Reasons          []string `json:"reasons,omitempty"`
}

// CouncilVote records the verdict of a single LLM council member.
type CouncilVote struct {
	Member     string  `json:"member"`
	Provider   string  `json:"provider"`
	Approve    bool    `json:"approve"`
	Confidence float64 `json:"confidence"`
	Rationale  string  `json:"rationale"`
	LatencyMs  float64 `json:"latency_ms"`
}

// CouncilDecision aggregates votes across the Asymmetric LLM Council.
type CouncilDecision struct {
	Invoked   bool          `json:"invoked"`
	Approved  bool          `json:"approved"`
	VetoedBy  string        `json:"vetoed_by,omitempty"`
	Votes     []CouncilVote `json:"votes,omitempty"`
	LatencyMs float64       `json:"latency_ms"`
}

// KillSwitchEvent describes an agent isolation and forensic dump action.
type KillSwitchEvent struct {
	DumpID       string         `json:"dump_id"`
	AgentID      string         `json:"agent_id"`
	Reason       string         `json:"reason"`
	TriggeredAt  time.Time      `json:"triggered_at"`
	LatencyMs    float64        `json:"latency_ms"`
	RevokedToken string         `json:"revoked_token,omitempty"`
	DumpPath     string         `json:"dump_path,omitempty"`
	Snapshot     map[string]any `json:"snapshot,omitempty"`
}

// InterceptResponse is returned by the Aegis Gateway for every intercepted call.
type InterceptResponse struct {
	EventID        string           `json:"event_id"`
	Timestamp      time.Time        `json:"timestamp"`
	AgentID        string           `json:"agent_id"`
	Tool           string           `json:"tool"`
	Target         string           `json:"target,omitempty"`
	RiskLevel      RiskLevel        `json:"risk_level"`
	Verdict        Verdict          `json:"verdict"`
	Allowed        bool             `json:"allowed"`
	StatusCode     int              `json:"status_code"`
	LatencyMs      float64          `json:"latency_ms"`
	Reasons        []string         `json:"reasons,omitempty"`
	Sanitization   *SanitizeResult  `json:"sanitization,omitempty"`
	Policy         *PolicyDecision  `json:"policy,omitempty"`
	Anomaly        *AnomalyReport   `json:"anomaly,omitempty"`
	Council        *CouncilDecision `json:"council,omitempty"`
	KillSwitch     *KillSwitchEvent `json:"kill_switch,omitempty"`
	Output         *SanitizeResult  `json:"output_sanitization,omitempty"`
	Quarantined    bool             `json:"output_quarantined,omitempty"`
	UpstreamResult any              `json:"upstream_result,omitempty"`
}

// AuditEvent is stored in the append-only PostgreSQL ledger with hash chaining.
type AuditEvent struct {
	EventID             string        `json:"event_id"`
	Timestamp           time.Time     `json:"timestamp"`
	AgentID             string        `json:"agent_id"`
	SessionID           string        `json:"session_id,omitempty"`
	Tool                string        `json:"tool"`
	Target              string        `json:"target,omitempty"`
	RiskLevel           RiskLevel     `json:"risk_level"`
	Verdict             Verdict       `json:"verdict"`
	StatusCode          int           `json:"status_code"`
	LatencyMs           float64       `json:"latency_ms"`
	Sanitized           bool          `json:"sanitized"`
	RedactionsCount     int           `json:"redactions_count"`
	IPIDetected         bool          `json:"ipi_detected"`
	PolicyAllowed       bool          `json:"policy_allowed"`
	AnomalyFlagged      bool          `json:"anomaly_flagged"`
	CouncilInvoked      bool          `json:"council_invoked"`
	CouncilVetoed       bool          `json:"council_vetoed"`
	KillSwitchTriggered bool          `json:"kill_switch_triggered"`
	OutputQuarantined   bool          `json:"output_quarantined,omitempty"`
	Reasons             []string      `json:"reasons,omitempty"`
	CouncilVotes        []CouncilVote `json:"council_votes,omitempty"`
	PayloadHash         string        `json:"payload_hash"`
	PrevHash            string        `json:"prev_hash"`
	RecordHash          string        `json:"record_hash"`
}

// AgentStatus summarizes live operational status for the dashboard and CLI.
type AgentStatus struct {
	AgentID          string    `json:"agent_id"`
	Revoked          bool      `json:"revoked"`
	RevokedReason    string    `json:"revoked_reason,omitempty"`
	RevokedAt        time.Time `json:"revoked_at,omitempty"`
	RequestsInWindow int       `json:"requests_in_window"`
	TotalRequests    int       `json:"total_requests"`
	TokensUsed       int       `json:"tokens_used"`
	LastTool         string    `json:"last_tool,omitempty"`
	LastSeen         time.Time `json:"last_seen"`
}

// GatewayStats aggregates telemetry across the gateway.
type GatewayStats struct {
	TotalRequests      int64   `json:"total_requests"`
	AllowedRequests    int64   `json:"allowed_requests"`
	BlockedRequests    int64   `json:"blocked_requests"`
	RedactionsTotal    int64   `json:"redactions_total"`
	IPIDetections      int64   `json:"ipi_detections"`
	CouncilVetoes      int64   `json:"council_vetoes"`
	KillSwitchesFired  int64   `json:"kill_switches_fired"`
	AvgLatencyMs       float64 `json:"avg_latency_ms"`
	ActiveRevokedCount int     `json:"active_revoked_count"`
}
