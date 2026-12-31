package anomaly

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Aryanshanu/aegis/internal/config"
	"github.com/Aryanshanu/aegis/internal/models"
	"github.com/redis/go-redis/v9"
)

type agentWindowState struct {
	timestamps    []time.Time
	totalRequests int
	tokensUsed    int
	lastTool      string
	lastPayload   string
	repeatCount   int
	lastSeen      time.Time
	readOps       int
	writeOps      int
	denials       []time.Time
	budgetStart   time.Time
}

// Tracker detects velocity spikes, payload bloat, token budget exhaustion, and semantic drift.
type Tracker struct {
	cfg       config.Config
	rdb       *redis.Client
	mu        sync.Mutex
	state     map[string]*agentWindowState
	lastSweep time.Time
	now       func() time.Time // injectable clock for tests
}

// sweepInterval is how often idle agents are evicted from in-memory state.
const sweepInterval = time.Minute

// NewTracker initializes a Redis-backed anomaly tracker with an in-memory fallback.
func NewTracker(cfg config.Config) *Tracker {
	var rdb *redis.Client
	if cfg.RedisAddr != "" {
		client := redis.NewClient(&redis.Options{
			Addr:     cfg.RedisAddr,
			Password: cfg.RedisPassword,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		if err := client.Ping(ctx).Err(); err == nil {
			rdb = client
		} else {
			_ = client.Close()
		}
	}
	return &Tracker{
		cfg:   cfg,
		rdb:   rdb,
		state: make(map[string]*agentWindowState),
	}
}

// RedisClient returns the underlying Redis client if connected (may be nil).
func (t *Tracker) RedisClient() *redis.Client {
	return t.rdb
}

// Evaluate records the request telemetry and checks anomaly thresholds.
func (t *Tracker) Evaluate(ctx context.Context, agentID, tool, payloadText string, payloadBytes, estimatedTokens int) models.AnomalyReport {
	now := time.Now()
	if t.now != nil {
		now = t.now()
	}
	// The count comes from the client, so never accept less than the payload implies.
	estimatedTokens = max(estimatedTokens, payloadBytes/4, 1)

	reqInWindow, totalReqs, tokensUsed, repeatCount, driftScore := t.recordAndMeasure(ctx, agentID, tool, payloadText, estimatedTokens, now)

	var reasons []string
	flagged := false
	triggerKill := false

	if reqInWindow > t.cfg.MaxRequestsPerWindow {
		flagged = true
		triggerKill = true
		reasons = append(reasons, fmt.Sprintf("velocity_limit_exceeded (%d/%d in %s)", reqInWindow, t.cfg.MaxRequestsPerWindow, t.cfg.VelocityWindow))
	}

	if payloadBytes > t.cfg.MaxPayloadBytes {
		flagged = true
		reasons = append(reasons, fmt.Sprintf("payload_size_exceeded (%d > %d bytes)", payloadBytes, t.cfg.MaxPayloadBytes))
	}

	if tokensUsed > t.cfg.MaxTokenBudget {
		flagged = true
		triggerKill = true
		reasons = append(reasons, fmt.Sprintf("token_budget_exhausted (%d > %d)", tokensUsed, t.cfg.MaxTokenBudget))
	}

	if repeatCount >= 5 {
		flagged = true
		triggerKill = true
		reasons = append(reasons, fmt.Sprintf("infinite_loop_suspected (identical call repeated %d times)", repeatCount))
	}

	if driftScore >= t.cfg.DriftThreshold {
		flagged = true
		reasons = append(reasons, fmt.Sprintf("semantic_drift_detected (score=%.2f >= %.2f)", driftScore, t.cfg.DriftThreshold))
	}

	// Keep unused totalReqs meaningful in future metrics; also ensure non-negative.
	_ = totalReqs

	return models.AnomalyReport{
		Flagged:          flagged,
		TriggerKill:      triggerKill,
		RequestsInWindow: reqInWindow,
		MaxInWindow:      t.cfg.MaxRequestsPerWindow,
		PayloadBytes:     payloadBytes,
		TokensUsed:       tokensUsed,
		TokenBudget:      t.cfg.MaxTokenBudget,
		DriftScore:       driftScore,
		Reasons:          reasons,
	}
}

func (t *Tracker) recordAndMeasure(
	ctx context.Context,
	agentID, tool, payloadText string,
	tokens int,
	now time.Time,
) (reqInWindow int, totalReqs int, tokensUsed int, repeatCount int, driftScore float64) {
	// Update Redis sliding window & token counter if available.
	if t.rdb != nil {
		winKey := fmt.Sprintf("aegis:vel:%s", agentID)
		tokKey := fmt.Sprintf("aegis:tok:%s", agentID)
		cutoff := float64(now.Add(-t.cfg.VelocityWindow).UnixNano())
		member := fmt.Sprintf("%d", now.UnixNano())

		pipe := t.rdb.Pipeline()
		pipe.ZRemRangeByScore(ctx, winKey, "-inf", fmt.Sprintf("%f", cutoff))
		pipe.ZAdd(ctx, winKey, redis.Z{Score: float64(now.UnixNano()), Member: member})
		pipe.Expire(ctx, winKey, t.cfg.VelocityWindow*2)
		zcardCmd := pipe.ZCard(ctx, winKey)
		tokCmd := pipe.IncrBy(ctx, tokKey, int64(tokens))
		if _, err := pipe.Exec(ctx); err == nil {
			reqInWindow = int(zcardCmd.Val())
			tokensUsed = int(tokCmd.Val())
			if tokensUsed == tokens {
				// First spend in this budget window: start the window's clock.
				_ = t.rdb.Expire(ctx, tokKey, t.budgetWindow()).Err()
			}
		}
	}

	sum := sha256.Sum256([]byte(tool + "|" + payloadText))
	sig := hex.EncodeToString(sum[:8])

	t.mu.Lock()
	defer t.mu.Unlock()
	t.sweepLocked(now)

	st, ok := t.state[agentID]
	if !ok {
		st = &agentWindowState{}
		t.state[agentID] = st
	}
	if st.budgetStart.IsZero() || now.Sub(st.budgetStart) >= t.budgetWindow() {
		st.budgetStart = now
		st.tokensUsed = 0
	}

	cutoffTime := now.Add(-t.cfg.VelocityWindow)
	kept := st.timestamps[:0]
	for _, ts := range st.timestamps {
		if ts.After(cutoffTime) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	st.timestamps = kept
	st.totalRequests++
	st.tokensUsed += tokens
	st.lastSeen = now

	if st.lastPayload == sig {
		st.repeatCount++
	} else {
		st.repeatCount = 1
		st.lastPayload = sig
	}

	isMutating := isHighImpactTool(tool, payloadText)
	if isMutating {
		st.writeOps++
	} else {
		st.readOps++
	}

	// Drift heuristic: if an agent established a read-heavy baseline and suddenly pivots to destructive/exfil action.
	if isMutating && st.readOps >= 3 {
		driftScore = 0.80
	} else if st.lastTool != "" && st.lastTool != tool && isMutating {
		driftScore = 0.55
	} else {
		driftScore = 0.10
	}
	st.lastTool = tool

	if reqInWindow == 0 {
		reqInWindow = len(st.timestamps)
	}
	if tokensUsed == 0 {
		tokensUsed = st.tokensUsed
	}

	return reqInWindow, st.totalRequests, tokensUsed, st.repeatCount, driftScore
}

// budgetWindow is the period over which MaxTokenBudget applies. Without a window the
// budget would never reset, and every long-lived agent would eventually be killed.
func (t *Tracker) budgetWindow() time.Duration {
	if t.cfg.TokenBudgetWindow > 0 {
		return t.cfg.TokenBudgetWindow
	}
	return time.Hour
}

// sweepLocked evicts agents idle for longer than every tracking window, so state
// for short-lived agents does not grow without bound. Caller holds t.mu.
func (t *Tracker) sweepLocked(now time.Time) {
	if now.Sub(t.lastSweep) < sweepInterval {
		return
	}
	t.lastSweep = now
	idle := max(t.budgetWindow(), t.cfg.VelocityWindow)
	for id, st := range t.state {
		if now.Sub(st.lastSeen) > idle {
			delete(t.state, id)
		}
	}
}

// RecordDenial counts a policy denial for the agent and reports whether repeated
// out-of-scope attempts inside the velocity window should fire the kill switch.
// Probing for access (an HR agent repeatedly reaching into finance/) is itself a
// compromise signal, so denials are tracked even though they never execute.
func (t *Tracker) RecordDenial(ctx context.Context, agentID string, now time.Time) (denialsInWindow int, triggerKill bool, reason string) {
	if t.rdb != nil {
		key := fmt.Sprintf("aegis:deny:%s", agentID)
		cutoff := float64(now.Add(-t.cfg.VelocityWindow).UnixNano())
		pipe := t.rdb.Pipeline()
		pipe.ZRemRangeByScore(ctx, key, "-inf", fmt.Sprintf("%f", cutoff))
		pipe.ZAdd(ctx, key, redis.Z{Score: float64(now.UnixNano()), Member: fmt.Sprintf("%d", now.UnixNano())})
		pipe.Expire(ctx, key, t.cfg.VelocityWindow*2)
		card := pipe.ZCard(ctx, key)
		if _, err := pipe.Exec(ctx); err == nil {
			denialsInWindow = int(card.Val())
		}
	}

	t.mu.Lock()
	st, ok := t.state[agentID]
	if !ok {
		st = &agentWindowState{}
		t.state[agentID] = st
	}
	cutoffTime := now.Add(-t.cfg.VelocityWindow)
	kept := st.denials[:0]
	for _, ts := range st.denials {
		if ts.After(cutoffTime) {
			kept = append(kept, ts)
		}
	}
	st.denials = append(kept, now)
	st.lastSeen = now
	if denialsInWindow == 0 {
		denialsInWindow = len(st.denials)
	}
	t.mu.Unlock()

	if t.cfg.MaxDenialsPerWindow > 0 && denialsInWindow >= t.cfg.MaxDenialsPerWindow {
		return denialsInWindow, true, fmt.Sprintf("repeated_policy_denials (%d in %s)", denialsInWindow, t.cfg.VelocityWindow)
	}
	return denialsInWindow, false, ""
}

// SnapshotAgents returns live metrics for all tracked agents.
func (t *Tracker) SnapshotAgents() map[string]models.AgentStatus {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-t.cfg.VelocityWindow)
	out := make(map[string]models.AgentStatus, len(t.state))

	for id, st := range t.state {
		winCount := 0
		for _, ts := range st.timestamps {
			if ts.After(cutoff) {
				winCount++
			}
		}
		out[id] = models.AgentStatus{
			AgentID:          id,
			RequestsInWindow: winCount,
			TotalRequests:    st.totalRequests,
			TokensUsed:       st.tokensUsed,
			LastTool:         st.lastTool,
			LastSeen:         st.lastSeen,
		}
	}
	return out
}

// ResetAgent clears velocity/loop counters after an operator restores an agent.
func (t *Tracker) ResetAgent(ctx context.Context, agentID string) {
	t.mu.Lock()
	delete(t.state, agentID)
	t.mu.Unlock()

	if t.rdb != nil {
		_ = t.rdb.Del(ctx, fmt.Sprintf("aegis:vel:%s", agentID), fmt.Sprintf("aegis:tok:%s", agentID), fmt.Sprintf("aegis:deny:%s", agentID)).Err()
	}
}

func isHighImpactTool(tool, payload string) bool {
	lowerTool := strings.ToLower(tool)
	lowerPayload := strings.ToLower(payload)
	if strings.Contains(lowerTool, "shell") || strings.Contains(lowerTool, "delete") ||
		strings.Contains(lowerTool, "bash") || strings.Contains(lowerTool, "transfer") ||
		strings.Contains(lowerTool, "deploy") {
		return true
	}
	for _, kw := range []string{"drop ", "delete ", "rm ", "chmod ", "curl ", "wget ", "upload", "export"} {
		if strings.Contains(lowerPayload, kw) {
			return true
		}
	}
	return false
}
