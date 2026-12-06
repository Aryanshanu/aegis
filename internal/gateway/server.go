package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aegis-ai/aegis/internal/anomaly"
	"github.com/aegis-ai/aegis/internal/audit"
	"github.com/aegis-ai/aegis/internal/auth"
	"github.com/aegis-ai/aegis/internal/config"
	"github.com/aegis-ai/aegis/internal/council"
	"github.com/aegis-ai/aegis/internal/killswitch"
	"github.com/aegis-ai/aegis/internal/models"
	"github.com/aegis-ai/aegis/internal/policy"
	"github.com/aegis-ai/aegis/internal/sanitizer"
)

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

	subMu       sync.Mutex
	subscribers map[chan models.AuditEvent]struct{}
}

// NewServer constructs a fully wired Aegis Gateway Server.
func NewServer(cfg config.Config) *Server {
	tracker := anomaly.NewTracker(cfg)
	return &Server{
		cfg:         cfg,
		tokens:      auth.NewTokenManager(cfg.JWTSecret),
		policy:      policy.NewEvaluator(cfg.OPAURL, cfg.OPAPolicyPath),
		anomaly:     tracker,
		council:     council.NewCouncil(cfg),
		killswitch:  killswitch.NewManager(cfg.ForensicDumpDir, tracker.RedisClient()),
		audit:       audit.NewLogger(cfg.PostgresDSN),
		httpClient:  &http.Client{Timeout: 10 * time.Second},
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

// Handler returns the HTTP router wrapped with CORS headers.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("POST /v1/intercept", s.handleIntercept)
	mux.HandleFunc("POST /v1/tokens/mint", s.handleMintToken)
	mux.HandleFunc("POST /v1/killswitch/trigger", s.handleKillSwitchTrigger)
	mux.HandleFunc("POST /v1/killswitch/restore", s.handleKillSwitchRestore)
	mux.HandleFunc("GET /v1/agents", s.handleAgents)
	mux.HandleFunc("GET /v1/audit", s.handleAudit)
	mux.HandleFunc("GET /v1/stats", s.handleStats)
	mux.HandleFunc("GET /v1/stream", s.handleStream)

	return withCORS(mux)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"service": "aegis-gateway",
		"redis_connected": s.anomaly.RedisClient() != nil,
		"opa_configured": s.cfg.OPAURL != "",
		"time": time.Now().UTC(),
	})
}

func (s *Server) handleIntercept(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	eventID := fmt.Sprintf("evt-%d", start.UnixNano())

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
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

	// Step 2: Sanitize (PII/Secret DLP + IPI detection)
	sanitized := sanitizer.Sanitize(req)
	risk := classifyRisk(req, sanitized.PayloadText)

	// Step 3: Identify (Scoped JWT verification + revocation check)
	agent, authErr := s.tokens.VerifyBearer(r.Header.Get("Authorization"))
	if authErr != nil {
		resp := s.finalize(r.Context(), eventID, start, "unauthenticated", req, risk, models.VerdictDenyAuth, false, http.StatusUnauthorized, []string{authErr.Error()}, &sanitized, nil, nil, nil, nil, string(rawBody), nil)
		writeJSON(w, resp.StatusCode, resp)
		return
	}

	revoked, revokeReason := s.killswitch.IsRevoked(r.Context(), agent.AgentID)
	if revoked {
		resp := s.finalize(r.Context(), eventID, start, agent.AgentID, req, risk, models.VerdictKillSwitch, false, http.StatusForbidden, []string{"agent_isolated: " + revokeReason}, &sanitized, nil, nil, nil, nil, string(rawBody), nil)
		writeJSON(w, resp.StatusCode, resp)
		return
	}

	if sanitized.IPIDetected {
		reasons := append([]string{"indirect_prompt_injection_detected"}, sanitized.IPIFindings...)
		resp := s.finalize(r.Context(), eventID, start, agent.AgentID, req, risk, models.VerdictDenyIPI, false, http.StatusForbidden, reasons, &sanitized, nil, nil, nil, nil, string(rawBody), nil)
		writeJSON(w, resp.StatusCode, resp)
		return
	}

	// Step 4: Deterministic Policy Gate (OPA)
	policyDec := s.policy.Evaluate(r.Context(), agent, revoked, req.Tool, req.Target, sanitized.PayloadText, risk)
	if !policyDec.Allow {
		resp := s.finalize(r.Context(), eventID, start, agent.AgentID, req, risk, models.VerdictDenyPolicy, false, http.StatusForbidden, policyDec.Reasons, &sanitized, &policyDec, nil, nil, nil, string(rawBody), nil)
		writeJSON(w, resp.StatusCode, resp)
		return
	}

	// Step 5: Real-Time Anomaly Check
	anomalyRep := s.anomaly.Evaluate(r.Context(), agent.AgentID, req.Tool, sanitized.PayloadText, len(rawBody), req.EstimatedTokens)
	if anomalyRep.TriggerKill {
		ksEvent := s.killswitch.Trigger(r.Context(), agent.AgentID, agent.TokenID, strings.Join(anomalyRep.Reasons, "; "), map[string]any{
			"event_id": eventID,
			"tool":     req.Tool,
			"target":   req.Target,
			"anomaly":  anomalyRep,
		})
		resp := s.finalize(r.Context(), eventID, start, agent.AgentID, req, risk, models.VerdictKillSwitch, false, http.StatusTooManyRequests, anomalyRep.Reasons, &sanitized, &policyDec, &anomalyRep, nil, &ksEvent, string(rawBody), nil)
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
				"target":   req.Target,
				"council":  dec,
			})
			resp := s.finalize(r.Context(), eventID, start, agent.AgentID, req, risk, models.VerdictVetoed, false, http.StatusForbidden, []string{reason}, &sanitized, &policyDec, &anomalyRep, councilDec, &ksEvent, string(rawBody), nil)
			writeJSON(w, resp.StatusCode, resp)
			return
		}
	}

	// Step 7: Execute (Forward sanitized request to upstream or return sandboxed execution confirmation)
	upstreamResult := s.forwardOrSimulate(r.Context(), req, sanitized)
	resp := s.finalize(r.Context(), eventID, start, agent.AgentID, req, risk, models.VerdictAllow, true, http.StatusOK, nil, &sanitized, &policyDec, &anomalyRep, councilDec, nil, string(rawBody), upstreamResult)
	writeJSON(w, resp.StatusCode, resp)
}

func (s *Server) forwardOrSimulate(ctx context.Context, req models.ToolCallRequest, sanitized models.SanitizeResult) any {
	upstream := strings.TrimSpace(req.UpstreamURL)
	if upstream == "" {
		upstream = s.cfg.UpstreamURL
	}

	forwardPayload := map[string]any{
		"tool":           req.Tool,
		"target":         req.Target,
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

	var decoded any
	if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
		return map[string]any{"mode": "upstream", "status_code": resp.StatusCode}
	}
	return decoded
}

func (s *Server) finalize(
	ctx context.Context,
	eventID string,
	start time.Time,
	agentID string,
	req models.ToolCallRequest,
	risk models.RiskLevel,
	verdict models.Verdict,
	allowed bool,
	statusCode int,
	reasons []string,
	sanitized *models.SanitizeResult,
	policyDec *models.PolicyDecision,
	anomalyRep *models.AnomalyReport,
	councilDec *models.CouncilDecision,
	ksEvent *models.KillSwitchEvent,
	rawBody string,
	upstreamResult any,
) models.InterceptResponse {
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

	auditEv := models.AuditEvent{
		EventID:             eventID,
		Timestamp:           start.UTC(),
		AgentID:             agentID,
		SessionID:           req.SessionID,
		Tool:                req.Tool,
		Target:              req.Target,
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
		Reasons:             reasons,
		CouncilVotes:        votes,
	}

	recorded := s.audit.Record(ctx, auditEv, rawBody)
	s.broadcast(recorded)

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
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	ttl := time.Duration(body.TTLSeconds) * time.Second
	tok, err := s.tokens.MintToken(models.AgentIdentity{
		AgentID:        body.AgentID,
		Role:           body.Role,
		AllowedTools:   body.AllowedTools,
		AllowedTargets: body.AllowedTargets,
		Scopes:         body.Scopes,
		MaxRisk:        body.MaxRisk,
	}, ttl)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"agent_id": body.AgentID,
		"token":    tok,
	})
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

func classifyRisk(req models.ToolCallRequest, payload string) models.RiskLevel {
	if req.RiskHint != "" {
		return req.RiskHint
	}
	lowerTool := strings.ToLower(req.Tool)
	lowerPayload := strings.ToLower(payload)

	if strings.Contains(lowerTool, "shell") || strings.Contains(lowerTool, "bash") ||
		strings.Contains(lowerTool, "delete") || strings.Contains(lowerTool, "transfer") ||
		strings.Contains(lowerPayload, "drop table") || strings.Contains(lowerPayload, "rm -rf") {
		return models.RiskCritical
	}
	if strings.Contains(lowerTool, "sql") || strings.Contains(lowerTool, "write") || strings.Contains(lowerTool, "deploy") {
		return models.RiskHigh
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

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
