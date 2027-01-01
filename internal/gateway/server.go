package gateway

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Aryanshanu/aegis/internal/anomaly"
	"github.com/Aryanshanu/aegis/internal/audit"
	"github.com/Aryanshanu/aegis/internal/auth"
	"github.com/Aryanshanu/aegis/internal/config"
	"github.com/Aryanshanu/aegis/internal/council"
	"github.com/Aryanshanu/aegis/internal/killswitch"
	"github.com/Aryanshanu/aegis/internal/models"
	"github.com/Aryanshanu/aegis/internal/policy"
	"github.com/Aryanshanu/aegis/internal/sanitizer"
)

// maxUpstreamBody caps how much of a tool response is read, scanned and returned.
const maxUpstreamBody = 4 << 20

// Server implements the Aegis Zero-Trust API Gateway and governance control plane.
type Server struct {
	cfg        config.Config
	tokens     *auth.TokenManager
	policy     *policy.Evaluator
	anomaly    *anomaly.Tracker
	council    *council.Council
	killswitch *killswitch.Manager
	audit      *audit.Logger
	httpClient *http.Client

	totalReq      atomic.Int64
	allowedReq    atomic.Int64
	blockedReq    atomic.Int64
	redactions    atomic.Int64
	ipiDetections atomic.Int64
	councilVetoes atomic.Int64
	killSwitches  atomic.Int64
	totalLatencyU atomic.Int64 // microseconds
	denialKills   atomic.Int64
	quarantines   atomic.Int64
	eventSeq      atomic.Uint64

	latencyBuckets [len(latencyBounds) + 1]atomic.Int64
	verdicts       sync.Map // models.Verdict -> *atomic.Int64

	subMu       sync.Mutex
	subscribers map[chan models.AuditEvent]struct{}
}

// latencyBounds are the Prometheus histogram buckets (seconds) for decision latency.
var latencyBounds = [...]float64{0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}

// maxInterceptBody caps the size of a tool-call request.
const maxInterceptBody = 2 << 20

func (s *Server) observe(verdict models.Verdict, elapsed time.Duration) {
	sec := elapsed.Seconds()
	i := 0
	for i < len(latencyBounds) && sec > latencyBounds[i] {
		i++
	}
	s.latencyBuckets[i].Add(1)
	c, _ := s.verdicts.LoadOrStore(verdict, new(atomic.Int64))
	c.(*atomic.Int64).Add(1)
}

// NewServer constructs a fully wired Aegis Gateway Server.
func NewServer(cfg config.Config) *Server {
	tracker := anomaly.NewTracker(cfg)
	return &Server{
		cfg:        cfg,
		tokens:     auth.NewTokenManager(cfg.JWTSecret, cfg.JWTPreviousSecrets...),
		policy:     policy.NewEvaluator(cfg.OPAURL, cfg.OPAPolicyPath, cfg.OPAFallback),
		anomaly:    tracker,
		council:    council.NewCouncil(cfg),
		killswitch: killswitch.NewManager(cfg.ForensicDumpDir, tracker.RedisClient()),
		audit:      audit.NewLogger(cfg.PostgresDSN),
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
			// Never follow redirects: an allow-listed upstream must not be able to bounce
			// the request to another host (for example a cloud metadata endpoint).
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		subscribers: make(map[chan models.AuditEvent]struct{}),
	}
}

// Close releases underlying resources.
func (s *Server) Close() {
	s.audit.Close()
}

// TokenManager exposes the JWT manager for tests and CLI tooling.
func (s *Server) TokenManager() *auth.TokenManager {
	return s.tokens
}

// Handler returns the HTTP router. Agents authenticate to /v1/intercept with their
// scoped JWT; every control-plane route requires the operator admin token.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleReady)
	mux.HandleFunc("POST /v1/intercept", s.handleIntercept)

	admin := func(pattern string, h http.HandlerFunc) {
		mux.Handle(pattern, s.requireAdmin(h))
	}
	admin("POST /v1/tokens/mint", s.handleMintToken)
	admin("POST /v1/killswitch/trigger", s.handleKillSwitchTrigger)
	admin("POST /v1/killswitch/restore", s.handleKillSwitchRestore)
	admin("GET /v1/agents", s.handleAgents)
	admin("GET /v1/audit", s.handleAudit)
	admin("GET /v1/audit/verify", s.handleAuditVerify)
	admin("GET /v1/audit/anchor", s.handleAuditAnchor)
	admin("GET /v1/stats", s.handleStats)
	admin("GET /v1/stream", s.handleStream)
	admin("GET /metrics", s.handleMetrics)

	return s.withCORS(mux)
}

// requireAdmin guards control-plane routes. With AEGIS_ADMIN_TOKEN set, callers must send
// "Authorization: Bearer <token>" (or X-Aegis-Admin-Token). Without it, the control plane
// is open only when AEGIS_DEV_MODE=true and otherwise refuses every request (fail closed).
func (s *Server) requireAdmin(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.AdminToken == "" {
			if s.cfg.DevMode {
				next(w, r)
				return
			}
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "control plane disabled: set AEGIS_ADMIN_TOKEN (or AEGIS_DEV_MODE=true for local use)"})
			return
		}
		presented := r.Header.Get("X-Aegis-Admin-Token")
		if presented == "" {
			presented = strings.TrimSpace(r.Header.Get("Authorization"))
			if len(presented) > 7 && strings.EqualFold(presented[:7], "bearer ") {
				presented = strings.TrimSpace(presented[7:])
			}
		}
		ok := 0
		for _, valid := range append([]string{s.cfg.AdminToken}, s.cfg.AdminTokensPrevious...) {
			// Compare against every token so timing does not reveal which one matched.
			ok |= subtle.ConstantTimeCompare([]byte(presented), []byte(valid))
		}
		if ok != 1 || presented == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "admin token required"})
			return
		}
		next(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "ok",
		"service":         "aegis-gateway",
		"redis_connected": s.anomaly.RedisClient() != nil,
		"opa_configured":  s.cfg.OPAURL != "",
		"time":            time.Now().UTC(),
	})
}

// handleReady reports whether every configured dependency is reachable. /healthz only
// says the process is alive; /readyz is what a load balancer should route on.
func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	checks := map[string]string{}
	ready := true
	check := func(name string, err error) {
		if err != nil {
			checks[name] = err.Error()
			ready = false
			return
		}
		checks[name] = "ok"
	}
	if s.cfg.RedisAddr != "" {
		if rdb := s.anomaly.RedisClient(); rdb == nil {
			check("redis", fmt.Errorf("not connected"))
		} else {
			check("redis", rdb.Ping(ctx).Err())
		}
	}
	if s.cfg.OPAURL != "" {
		check("opa", s.policy.Ready(ctx))
	}
	if s.cfg.PostgresDSN != "" {
		check("postgres", s.audit.Ready(ctx))
	}
	status := http.StatusOK
	if !ready {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, map[string]any{"ready": ready, "checks": checks})
}

func (s *Server) handleIntercept(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	eventID := fmt.Sprintf("evt-%d-%d", start.UnixNano(), s.eventSeq.Add(1))

	rawBody, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxInterceptBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body exceeds 2 MiB"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read request body"})
		return
	}

	var req models.ToolCallRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload: " + err.Error()})
		return
	}
	if strings.TrimSpace(req.Tool) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tool is required"})
		return
	}
	// The agent must not choose where Aegis forwards traffic (SSRF): a per-request
	// upstream is only honoured when it matches an operator-configured prefix.
	if up := strings.TrimSpace(req.UpstreamURL); up != "" && !hasAllowedPrefix(up, s.cfg.UpstreamAllowlist) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "upstream_url is not in AEGIS_UPSTREAM_ALLOWLIST"})
		return
	}

	// Step 2: Sanitize (PII/Secret DLP + IPI detection)
	sanitized := sanitizer.Sanitize(req)
	risk := classifyRisk(req, sanitized.PayloadText)

	// Step 3: Identify (Scoped JWT verification + revocation check)
	agent, authErr := s.tokens.VerifyBearer(r.Header.Get("Authorization"))
	if authErr != nil {
		resp := s.finalize(r.Context(), eventID, start, "unauthenticated", req, risk, string(rawBody), outcome{Verdict: models.VerdictDenyAuth, Allowed: false, Status: http.StatusUnauthorized, Reasons: []string{authErr.Error()}, Sanitized: &sanitized})
		writeJSON(w, resp.StatusCode, resp)
		return
	}

	revoked, revokeReason := s.killswitch.IsRevoked(r.Context(), agent.AgentID, agent.TokenID)
	if revoked {
		resp := s.finalize(r.Context(), eventID, start, agent.AgentID, req, risk, string(rawBody), outcome{Verdict: models.VerdictKillSwitch, Allowed: false, Status: http.StatusForbidden, Reasons: []string{"agent_isolated: " + revokeReason}, Sanitized: &sanitized})
		writeJSON(w, resp.StatusCode, resp)
		return
	}

	if sanitized.IPIDetected {
		reasons := append([]string{"indirect_prompt_injection_detected"}, sanitized.IPIFindings...)
		resp := s.finalize(r.Context(), eventID, start, agent.AgentID, req, risk, string(rawBody), outcome{Verdict: models.VerdictDenyIPI, Allowed: false, Status: http.StatusForbidden, Reasons: reasons, Sanitized: &sanitized})
		writeJSON(w, resp.StatusCode, resp)
		return
	}

	// Step 4: Deterministic Policy Gate (OPA)
	policyDec := s.policy.Evaluate(r.Context(), agent, revoked, req.Tool, req.Target, sanitized.PayloadText, risk)
	if !policyDec.Allow {
		// Repeated out-of-scope attempts are a compromise signal in their own right.
		if n, kill, why := s.anomaly.RecordDenial(r.Context(), agent.AgentID, start); kill {
			reasons := append(append([]string{}, policyDec.Reasons...), why)
			ksEvent := s.killswitch.Trigger(r.Context(), agent.AgentID, agent.TokenID, why, map[string]any{
				"event_id":          eventID,
				"tool":              req.Tool,
				"target":            sanitizer.Redact(req.Target),
				"policy":            policyDec,
				"denials_in_window": n,
			})
			s.denialKills.Add(1)
			resp := s.finalize(r.Context(), eventID, start, agent.AgentID, req, risk, string(rawBody), outcome{Verdict: models.VerdictKillSwitch, Allowed: false, Status: http.StatusForbidden, Reasons: reasons, Sanitized: &sanitized, Policy: &policyDec, KillSwitch: &ksEvent})
			writeJSON(w, resp.StatusCode, resp)
			return
		}
		resp := s.finalize(r.Context(), eventID, start, agent.AgentID, req, risk, string(rawBody), outcome{Verdict: models.VerdictDenyPolicy, Allowed: false, Status: http.StatusForbidden, Reasons: policyDec.Reasons, Sanitized: &sanitized, Policy: &policyDec})
		writeJSON(w, resp.StatusCode, resp)
		return
	}

	// Step 5: Real-Time Anomaly Check
	anomalyRep := s.anomaly.Evaluate(r.Context(), agent.AgentID, req.Tool, sanitized.PayloadText, len(rawBody), req.EstimatedTokens)
	if anomalyRep.TriggerKill {
		ksEvent := s.killswitch.Trigger(r.Context(), agent.AgentID, agent.TokenID, strings.Join(anomalyRep.Reasons, "; "), map[string]any{
			"event_id": eventID,
			"tool":     req.Tool,
			"target":   sanitizer.Redact(req.Target),
			"anomaly":  anomalyRep,
		})
		resp := s.finalize(r.Context(), eventID, start, agent.AgentID, req, risk, string(rawBody), outcome{Verdict: models.VerdictKillSwitch, Allowed: false, Status: http.StatusTooManyRequests, Reasons: anomalyRep.Reasons, Sanitized: &sanitized, Policy: &policyDec, Anomaly: &anomalyRep, KillSwitch: &ksEvent})
		writeJSON(w, resp.StatusCode, resp)
		return
	}

	// Step 6: Asymmetric LLM Council (if high-risk or flagged)
	var councilDec *models.CouncilDecision
	if s.council.ShouldConvene(req, risk, policyDec, anomalyRep) {
		dec := s.council.Deliberate(r.Context(), agent, req, sanitized.PayloadText, risk)
		councilDec = &dec
		if !dec.Approved {
			reason := fmt.Sprintf("council_veto_by_%s", dec.VetoedBy)
			ksEvent := s.killswitch.Trigger(r.Context(), agent.AgentID, agent.TokenID, reason, map[string]any{
				"event_id": eventID,
				"tool":     req.Tool,
				"target":   sanitizer.Redact(req.Target),
				"council":  dec,
			})
			resp := s.finalize(r.Context(), eventID, start, agent.AgentID, req, risk, string(rawBody), outcome{Verdict: models.VerdictVetoed, Allowed: false, Status: http.StatusForbidden, Reasons: []string{reason}, Sanitized: &sanitized, Policy: &policyDec, Anomaly: &anomalyRep, Council: councilDec, KillSwitch: &ksEvent})
			writeJSON(w, resp.StatusCode, resp)
			return
		}
	}

	// The kill switch may have fired while policy or the council was deciding.
	if revoked, why := s.killswitch.IsRevoked(r.Context(), agent.AgentID, agent.TokenID); revoked {
		resp := s.finalize(r.Context(), eventID, start, agent.AgentID, req, risk, string(rawBody), outcome{Verdict: models.VerdictKillSwitch, Allowed: false, Status: http.StatusForbidden, Reasons: []string{"agent_isolated: " + why}, Sanitized: &sanitized, Policy: &policyDec, Anomaly: &anomalyRep, Council: councilDec})
		writeJSON(w, resp.StatusCode, resp)
		return
	}

	// Step 7: Execute (Forward sanitized request to upstream or return sandboxed execution confirmation)
	upstreamResult := s.forwardOrSimulate(r.Context(), req, sanitized)

	// Step 8: Scan the tool's output before it reaches the agent's context window.
	// The call already ran, so this cannot block it, but injected instructions in
	// the result are withheld instead of being handed to the model.
	cleanOutput, outputScan := sanitizer.SanitizeOutput(upstreamResult)
	var reasons []string
	quarantined := outputScan.IPIDetected
	if quarantined {
		reasons = append([]string{"tool_output_quarantined"}, outputScan.IPIFindings...)
		cleanOutput = map[string]any{
			"withheld": true,
			"reason":   "indirect_prompt_injection_in_tool_output",
			"findings": outputScan.IPIFindings,
		}
	}
	resp := s.finalize(r.Context(), eventID, start, agent.AgentID, req, risk, string(rawBody), outcome{Verdict: models.VerdictAllow, Allowed: true, Status: http.StatusOK, Reasons: reasons, Sanitized: &sanitized, Output: &outputScan, Policy: &policyDec, Anomaly: &anomalyRep, Council: councilDec, Upstream: cleanOutput, Quarantine: quarantined})
	writeJSON(w, resp.StatusCode, resp)
}

func (s *Server) forwardOrSimulate(ctx context.Context, req models.ToolCallRequest, sanitized models.SanitizeResult) any {
	upstream := strings.TrimSpace(req.UpstreamURL) // already checked against AEGIS_UPSTREAM_ALLOWLIST
	if upstream == "" {
		upstream = s.cfg.UpstreamURL
	}

	forwardPayload := map[string]any{
		"tool":           req.Tool,
		"target":         sanitizer.Redact(req.Target),
		"arguments":      sanitized.SanitizedArguments,
		"prompt_context": sanitized.SanitizedContext,
		"framework":      req.Framework,
	}

	if upstream == "" {
		return map[string]any{
			"mode":               "aegis-sandbox-ack",
			"executed":           true,
			"tool":               req.Tool,
			"target":             req.Target,
			"sanitized_payload":  forwardPayload,
			"redactions_applied": sanitized.TotalRedactions,
		}
	}

	body, _ := json.Marshal(forwardPayload)
	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, upstream, bytes.NewReader(body))
	if err != nil {
		return map[string]any{"mode": "upstream", "error": err.Error()}
	}
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set("X-Aegis-Verified", "true")

	resp, err := s.httpClient.Do(upReq)
	if err != nil {
		return map[string]any{"mode": "upstream", "error": err.Error()}
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamBody+1))
	if err != nil {
		return map[string]any{"mode": "upstream", "status_code": resp.StatusCode, "error": err.Error()}
	}
	truncated := len(raw) > maxUpstreamBody
	if truncated {
		raw = raw[:maxUpstreamBody]
	}
	var decoded any
	if !truncated && json.Unmarshal(raw, &decoded) == nil {
		return decoded
	}
	// Non-JSON (or oversized) bodies are returned as text so they are still scanned.
	return map[string]any{"mode": "upstream", "status_code": resp.StatusCode, "body": string(raw), "truncated": truncated}
}

// outcome is the result of the interception pipeline for one request.
type outcome struct {
	Verdict    models.Verdict
	Allowed    bool
	Status     int
	Reasons    []string
	Sanitized  *models.SanitizeResult
	Output     *models.SanitizeResult // scan of the tool's response, when one was returned
	Policy     *models.PolicyDecision
	Anomaly    *models.AnomalyReport
	Council    *models.CouncilDecision
	KillSwitch *models.KillSwitchEvent
	Upstream   any
	Quarantine bool // tool output was withheld because it contained prompt injection
}

// finalize records metrics and the audit event for a request and builds its response.
func (s *Server) finalize(
	ctx context.Context,
	eventID string,
	start time.Time,
	agentID string,
	req models.ToolCallRequest,
	risk models.RiskLevel,
	rawBody string,
	o outcome,
) models.InterceptResponse {
	verdict, allowed, statusCode, reasons := o.Verdict, o.Allowed, o.Status, o.Reasons
	sanitized, policyDec, anomalyRep, councilDec, ksEvent, upstreamResult := o.Sanitized, o.Policy, o.Anomaly, o.Council, o.KillSwitch, o.Upstream
	elapsedUs := time.Since(start).Microseconds()
	latencyMs := float64(elapsedUs) / 1000.0

	s.totalReq.Add(1)
	s.totalLatencyU.Add(elapsedUs)
	if allowed {
		s.allowedReq.Add(1)
	} else {
		s.blockedReq.Add(1)
	}

	redCount := 0
	ipi := false
	if sanitized != nil {
		redCount = sanitized.TotalRedactions
		ipi = sanitized.IPIDetected
		if redCount > 0 {
			s.redactions.Add(int64(redCount))
		}
		if ipi {
			s.ipiDetections.Add(1)
		}
	}

	var votes []models.CouncilVote
	councilInvoked, councilVetoed := false, false
	if councilDec != nil {
		councilInvoked = councilDec.Invoked
		councilVetoed = !councilDec.Approved
		votes = councilDec.Votes
		if councilVetoed {
			s.councilVetoes.Add(1)
		}
	}

	if ksEvent != nil {
		s.killSwitches.Add(1)
	}
	if o.Output != nil && o.Output.TotalRedactions > 0 {
		s.redactions.Add(int64(o.Output.TotalRedactions))
	}
	if o.Quarantine {
		s.quarantines.Add(1)
	}

	// The ledger and logs outlive the request, so secrets in a target are masked there.
	loggedTarget := sanitizer.Redact(req.Target)

	auditEv := models.AuditEvent{
		EventID:             eventID,
		Timestamp:           start.UTC(),
		AgentID:             agentID,
		SessionID:           req.SessionID,
		Tool:                req.Tool,
		Target:              loggedTarget,
		RiskLevel:           risk,
		Verdict:             verdict,
		StatusCode:          statusCode,
		LatencyMs:           latencyMs,
		Sanitized:           redCount > 0 || (sanitized != nil && sanitized.HiddenCharsRemoved > 0),
		RedactionsCount:     redCount,
		IPIDetected:         ipi,
		PolicyAllowed:       policyDec != nil && policyDec.Allow,
		AnomalyFlagged:      anomalyRep != nil && anomalyRep.Flagged,
		CouncilInvoked:      councilInvoked,
		CouncilVetoed:       councilVetoed,
		KillSwitchTriggered: ksEvent != nil,
		OutputQuarantined:   o.Quarantine,
		Reasons:             reasons,
		CouncilVotes:        votes,
	}

	recorded := s.audit.Record(ctx, auditEv, rawBody)
	s.broadcast(recorded)
	s.observe(verdict, time.Since(start))

	level := slog.LevelInfo
	if !allowed {
		level = slog.LevelWarn
	}
	slog.Log(ctx, level, "aegis decision",
		"event_id", eventID, "agent_id", agentID, "tool", req.Tool, "target", loggedTarget,
		"verdict", verdict, "status", statusCode, "risk", risk, "latency_ms", latencyMs,
		"reasons", reasons, "redactions", redCount, "kill_switch", ksEvent != nil, "output_quarantined", o.Quarantine)

	return models.InterceptResponse{
		EventID:        eventID,
		Timestamp:      start.UTC(),
		AgentID:        agentID,
		Tool:           req.Tool,
		Target:         req.Target,
		RiskLevel:      risk,
		Verdict:        verdict,
		Allowed:        allowed,
		StatusCode:     statusCode,
		LatencyMs:      latencyMs,
		Reasons:        reasons,
		Sanitization:   sanitized,
		Policy:         policyDec,
		Anomaly:        anomalyRep,
		Council:        councilDec,
		KillSwitch:     ksEvent,
		Output:         o.Output,
		Quarantined:    o.Quarantine,
		UpstreamResult: upstreamResult,
	}
}

func (s *Server) handleMintToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		AgentID        string   `json:"agent_id"`
		Role           string   `json:"role"`
		AllowedTools   []string `json:"allowed_tools"`
		AllowedTargets []string `json:"allowed_targets"`
		Scopes         []string `json:"scopes"`
		MaxRisk        string   `json:"max_risk"`
		TTLSeconds     int      `json:"ttl_seconds"`
		// nil when absent, so the allowlist stays opt-in; [] allows no commands.
		AllowedCommands []models.CommandRule `json:"allowed_commands"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := policy.ValidateCommandRules(body.AllowedCommands); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ttl := time.Duration(body.TTLSeconds) * time.Second
	tok, err := s.tokens.MintToken(models.AgentIdentity{
		AgentID:         body.AgentID,
		Role:            body.Role,
		AllowedTools:    body.AllowedTools,
		AllowedTargets:  body.AllowedTargets,
		Scopes:          body.Scopes,
		MaxRisk:         body.MaxRisk,
		AllowedCommands: body.AllowedCommands,
	}, ttl)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	resp := map[string]any{
		"agent_id": body.AgentID,
		"token":    tok,
	}
	if len(body.AllowedTargets) == 0 {
		const warning = `allowed_targets is empty, so every tool call by this agent will be denied; list its targets, or use ["*"] to allow any`
		slog.Warn(warning, "agent_id", body.AgentID)
		resp["warnings"] = []string{warning}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleKillSwitchTrigger(w http.ResponseWriter, r *http.Request) {
	var body struct {
		AgentID string `json:"agent_id"`
		Reason  string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.AgentID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "agent_id is required"})
		return
	}
	if body.Reason == "" {
		body.Reason = "manual_operator_kill_switch"
	}
	ev := s.killswitch.Trigger(r.Context(), body.AgentID, "", body.Reason, map[string]any{
		"source": "control-plane-api",
	})
	s.killSwitches.Add(1)
	auditEv := s.audit.Record(r.Context(), models.AuditEvent{
		EventID:             ev.DumpID,
		Timestamp:           ev.TriggeredAt,
		AgentID:             body.AgentID,
		Tool:                "killswitch_manual",
		RiskLevel:           models.RiskCritical,
		Verdict:             models.VerdictKillSwitch,
		StatusCode:          http.StatusOK,
		LatencyMs:           ev.LatencyMs,
		KillSwitchTriggered: true,
		Reasons:             []string{body.Reason},
	}, body.AgentID)
	s.broadcast(auditEv)
	writeJSON(w, http.StatusOK, ev)
}

func (s *Server) handleKillSwitchRestore(w http.ResponseWriter, r *http.Request) {
	var body struct {
		AgentID string `json:"agent_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.AgentID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "agent_id is required"})
		return
	}
	s.killswitch.Restore(r.Context(), body.AgentID)
	s.anomaly.ResetAgent(r.Context(), body.AgentID)
	writeJSON(w, http.StatusOK, map[string]any{
		"agent_id": body.AgentID,
		"restored": true,
	})
}

func (s *Server) handleAgents(w http.ResponseWriter, _ *http.Request) {
	tracked := s.anomaly.SnapshotAgents()
	revoked := s.killswitch.RevokedAgents()

	for id, rec := range revoked {
		st := tracked[id]
		st.AgentID = id
		st.Revoked = true
		st.RevokedReason = rec.Reason
		st.RevokedAt = rec.RevokedAt
		tracked[id] = st
	}

	list := make([]models.AgentStatus, 0, len(tracked))
	for _, st := range tracked {
		list = append(list, st)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].AgentID < list[j].AgentID
	})
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleAudit(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.audit.Recent(100))
}

// handleAuditVerify recomputes the hash chain. By default it streams the entire
// PostgreSQL ledger from genesis (or, without PostgreSQL, the whole in-memory chain);
// scope=window checks only this gateway's in-memory window. Each anchor=[root:]position:hash
// is an externally kept checkpoint that must still be in the chain.
func (s *Server) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var anchors []audit.Anchor
	for _, raw := range q["anchor"] {
		a, err := parseAnchor(raw)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		anchors = append(anchors, a)
	}
	var rep audit.VerifyReport
	switch q.Get("scope") {
	case "window":
		rep = s.audit.VerifyWindow(anchors)
	case "", "full":
		var err error
		rep, err = s.audit.VerifyLedger(r.Context(), audit.VerifyOptions{Anchors: anchors})
		if err != nil {
			slog.Error("audit: verification could not complete", "err", err)
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"valid": false, "error": "verification could not complete: " + err.Error()})
			return
		}
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "scope must be full or window"})
		return
	}
	status := http.StatusOK
	if !rep.Valid {
		status = http.StatusConflict
	}
	writeJSON(w, status, rep)
}

// handleAuditAnchor returns the current chain head signed with AEGIS_AUDIT_HMAC_KEY, for the
// operator to store outside the gateway and database. 409 when no key is set.
func (s *Server) handleAuditAnchor(w http.ResponseWriter, _ *http.Request) {
	a, err := s.audit.ExportAnchor()
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, a)
}

// parseAnchor reads "position:hash" or "root:position:hash".
func parseAnchor(raw string) (audit.Anchor, error) {
	parts := strings.Split(raw, ":")
	var a audit.Anchor
	switch len(parts) {
	case 2:
	case 3:
		a.Root, parts = parts[0], parts[1:]
	default:
		return a, fmt.Errorf("anchor %q must be position:hash or root:position:hash", raw)
	}
	pos, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || pos < 1 {
		return a, fmt.Errorf("anchor %q: position must be a positive integer", raw)
	}
	a.Position, a.Hash = pos, parts[1]
	if !isHexHash(a.Hash) || (a.Root != "" && !isHexHash(a.Root)) {
		return a, fmt.Errorf("anchor %q: hashes must be 64 hex characters", raw)
	}
	return a, nil
}

func isHexHash(h string) bool {
	if len(h) != 64 {
		return false
	}
	for _, c := range h {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// handleMetrics exposes gateway counters in the Prometheus text format.
func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	total := s.totalReq.Load()
	metric := func(name, help, kind string, v float64) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s %g\n", name, help, name, kind, name, v)
	}
	metric("aegis_requests_total", "Tool calls intercepted.", "counter", float64(total))
	metric("aegis_requests_allowed_total", "Tool calls allowed.", "counter", float64(s.allowedReq.Load()))
	metric("aegis_requests_blocked_total", "Tool calls blocked by any stage.", "counter", float64(s.blockedReq.Load()))
	metric("aegis_redactions_total", "PII and secret redactions applied.", "counter", float64(s.redactions.Load()))
	metric("aegis_ipi_detections_total", "Indirect prompt injection detections.", "counter", float64(s.ipiDetections.Load()))
	metric("aegis_output_quarantines_total", "Tool outputs withheld for containing prompt injection.", "counter", float64(s.quarantines.Load()))
	metric("aegis_council_vetoes_total", "LLM council vetoes.", "counter", float64(s.councilVetoes.Load()))
	metric("aegis_killswitch_fired_total", "Kill switch activations.", "counter", float64(s.killSwitches.Load()))
	metric("aegis_killswitch_denial_kills_total", "Kill switch activations caused by repeated policy denials.", "counter", float64(s.denialKills.Load()))
	fmt.Fprintf(w, "# HELP aegis_decision_latency_seconds Gateway decision latency.\n# TYPE aegis_decision_latency_seconds histogram\n")
	var cum int64
	for i, bound := range latencyBounds {
		cum += s.latencyBuckets[i].Load()
		fmt.Fprintf(w, "aegis_decision_latency_seconds_bucket{le=\"%g\"} %d\n", bound, cum)
	}
	cum += s.latencyBuckets[len(latencyBounds)].Load()
	fmt.Fprintf(w, "aegis_decision_latency_seconds_bucket{le=\"+Inf\"} %d\n", cum)
	fmt.Fprintf(w, "aegis_decision_latency_seconds_sum %g\naegis_decision_latency_seconds_count %d\n", float64(s.totalLatencyU.Load())/1e6, cum)

	fmt.Fprintf(w, "# HELP aegis_decisions_total Decisions by verdict.\n# TYPE aegis_decisions_total counter\n")
	var verdicts []string
	s.verdicts.Range(func(k, _ any) bool { verdicts = append(verdicts, string(k.(models.Verdict))); return true })
	sort.Strings(verdicts)
	for _, v := range verdicts {
		c, _ := s.verdicts.Load(models.Verdict(v))
		fmt.Fprintf(w, "aegis_decisions_total{verdict=%q} %d\n", v, c.(*atomic.Int64).Load())
	}
	metric("aegis_policy_engine_errors_total", "OPA queries that failed.", "counter", float64(s.policy.Errors()))
	metric("aegis_audit_persist_failures_total", "Audit records that failed to reach PostgreSQL.", "counter", float64(s.audit.PersistFailures()))
	metric("aegis_audit_checkpoint_failures_total", "Audit chain registrations or checkpoints that failed to reach PostgreSQL.", "counter", float64(s.audit.CheckpointFailures()))
	metric("aegis_agents_isolated", "Agents currently isolated.", "gauge", float64(len(s.killswitch.RevokedAgents())))
}

func (s *Server) handleStats(w http.ResponseWriter, _ *http.Request) {
	total := s.totalReq.Load()
	avgMs := 0.0
	if total > 0 {
		avgMs = (float64(s.totalLatencyU.Load()) / float64(total)) / 1000.0
	}
	writeJSON(w, http.StatusOK, models.GatewayStats{
		TotalRequests:      total,
		AllowedRequests:    s.allowedReq.Load(),
		BlockedRequests:    s.blockedReq.Load(),
		RedactionsTotal:    s.redactions.Load(),
		IPIDetections:      s.ipiDetections.Load(),
		CouncilVetoes:      s.councilVetoes.Load(),
		KillSwitchesFired:  s.killSwitches.Load(),
		AvgLatencyMs:       avgMs,
		ActiveRevokedCount: len(s.killswitch.RevokedAgents()),
	})
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := make(chan models.AuditEvent, 32)
	s.subMu.Lock()
	s.subscribers[ch] = struct{}{}
	s.subMu.Unlock()

	defer func() {
		s.subMu.Lock()
		delete(s.subscribers, ch)
		s.subMu.Unlock()
	}()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev := <-ch:
			data, _ := json.Marshal(ev)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", data)
			flusher.Flush()
		}
	}
}

func (s *Server) broadcast(ev models.AuditEvent) {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	for ch := range s.subscribers {
		select {
		case ch <- ev:
		default:
		}
	}
}

// classifyRisk derives risk from the tool and payload. The caller's risk_hint can only
// raise the result: an agent must never be able to talk its own call down to "low"
// to dodge its risk ceiling or the LLM Council.
func classifyRisk(req models.ToolCallRequest, payload string) models.RiskLevel {
	derived := deriveRisk(req, payload)
	if req.RiskHint != "" && riskOrder(req.RiskHint) > riskOrder(derived) {
		return req.RiskHint
	}
	return derived
}

func riskOrder(level models.RiskLevel) int {
	switch strings.ToLower(string(level)) {
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	default:
		return 0 // unknown hints never escalate or downgrade
	}
}

func hasAllowedPrefix(url string, prefixes []string) bool {
	for _, p := range prefixes {
		if p != "" && strings.HasPrefix(url, p) {
			return true
		}
	}
	return false
}

func deriveRisk(req models.ToolCallRequest, payload string) models.RiskLevel {
	lowerTool := strings.ToLower(req.Tool)
	lowerPayload := strings.ToLower(payload)
	isSQL, isShell, isCode := policy.ToolKinds(req.Tool)

	if strings.Contains(lowerTool, "shell") || strings.Contains(lowerTool, "bash") ||
		strings.Contains(lowerTool, "delete") || strings.Contains(lowerTool, "transfer") ||
		strings.Contains(lowerPayload, "drop table") || strings.Contains(lowerPayload, "rm -rf") {
		return models.RiskCritical
	}
	// Tools that run code or commands are never low, whatever they are called:
	// run_javascript_code, run_command, exec, spawn_process.
	if isCode || isShell || strings.Contains(lowerTool, "write") || strings.Contains(lowerTool, "deploy") {
		return models.RiskHigh
	}
	if isSQL || strings.Contains(lowerTool, "sql") {
		// A read-only query is medium, so an agent with a medium ceiling can run
		// SELECT. Anything the parser reads as a write, or cannot read, stays high.
		if policy.Analyze(req.Tool, req.Target, payload).SQLWrite {
			return models.RiskHigh
		}
		return models.RiskMedium
	}
	if strings.Contains(lowerTool, "http") || strings.Contains(lowerTool, "api") {
		return models.RiskMedium
	}
	return models.RiskLow
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// withCORS allows any origin only in dev mode; otherwise only origins listed in
// AEGIS_CORS_ORIGINS get CORS headers, so arbitrary websites cannot drive the API.
func (s *Server) withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		switch {
		case s.cfg.DevMode:
			w.Header().Set("Access-Control-Allow-Origin", "*")
		case origin != "" && slices.Contains(s.cfg.CORSOrigins, origin):
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Add("Vary", "Origin")
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Aegis-Admin-Token")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
