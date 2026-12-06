package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/aegis-ai/aegis/internal/models"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Logger writes hash-chained immutable audit events to PostgreSQL and an in-memory ring buffer.
type Logger struct {
	pool     *pgxpool.Pool
	mu       sync.Mutex
	lastHash string
	events   []models.AuditEvent
	maxMem   int
}

// NewLogger creates an audit Logger, connecting to PostgreSQL if dsn is provided.
func NewLogger(dsn string) *Logger {
	var pool *pgxpool.Pool
	if dsn != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if p, err := pgxpool.New(ctx, dsn); err == nil {
			if err := p.Ping(ctx); err == nil {
				pool = p
			} else {
				p.Close()
			}
		}
	}

	return &Logger{
		pool:     pool,
		lastHash: "0000000000000000000000000000000000000000000000000000000000000000",
		events:   make([]models.AuditEvent, 0, 256),
		maxMem:   500,
	}
}

// Close releases PostgreSQL connections.
func (l *Logger) Close() {
	if l.pool != nil {
		l.pool.Close()
	}
}

// Record hashes and appends an audit event.
func (l *Logger) Record(ctx context.Context, ev models.AuditEvent, rawPayload string) models.AuditEvent {
	pSum := sha256.Sum256([]byte(rawPayload))
	ev.PayloadHash = hex.EncodeToString(pSum[:])

	l.mu.Lock()
	ev.PrevHash = l.lastHash
	chainInput := fmt.Sprintf("%s|%s|%s|%s|%s|%d|%s",
		ev.EventID, ev.Timestamp.UTC().Format(time.RFC3339Nano),
		ev.AgentID, ev.Tool, ev.Verdict, ev.StatusCode, ev.PrevHash,
	)
	rSum := sha256.Sum256([]byte(chainInput))
	ev.RecordHash = hex.EncodeToString(rSum[:])
	l.lastHash = ev.RecordHash

	if len(l.events) >= l.maxMem {
		copy(l.events, l.events[1:])
		l.events[len(l.events)-1] = ev
	} else {
		l.events = append(l.events, ev)
	}
	l.mu.Unlock()

	if l.pool != nil {
		l.persistPostgres(ctx, ev)
	}
	return ev
}

func (l *Logger) persistPostgres(ctx context.Context, ev models.AuditEvent) {
	reasons := ev.Reasons
	if reasons == nil {
		reasons = []string{}
	}
	votes := ev.CouncilVotes
	if votes == nil {
		votes = []models.CouncilVote{}
	}
	reasonsJSON, _ := json.Marshal(reasons)
	votesJSON, _ := json.Marshal(votes)

	cctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	_, _ = l.pool.Exec(cctx, `
		INSERT INTO aegis_audit_log (
			event_id, timestamp, agent_id, session_id, tool, target, risk_level,
			verdict, status_code, latency_ms, sanitized, redactions_count, ipi_detected,
			policy_allowed, anomaly_flagged, council_invoked, council_vetoed,
			kill_switch_triggered, reasons, council_votes, payload_hash, prev_hash, record_hash
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7,
			$8, $9, $10, $11, $12, $13,
			$14, $15, $16, $17,
			$18, $19, $20, $21, $22, $23
		) ON CONFLICT (event_id) DO NOTHING
	`,
		ev.EventID, ev.Timestamp, ev.AgentID, ev.SessionID, ev.Tool, ev.Target, string(ev.RiskLevel),
		string(ev.Verdict), ev.StatusCode, ev.LatencyMs, ev.Sanitized, ev.RedactionsCount, ev.IPIDetected,
		ev.PolicyAllowed, ev.AnomalyFlagged, ev.CouncilInvoked, ev.CouncilVetoed,
		ev.KillSwitchTriggered, reasonsJSON, votesJSON, ev.PayloadHash, ev.PrevHash, ev.RecordHash,
	)
}

// Recent returns the latest audit events in reverse chronological order.
func (l *Logger) Recent(limit int) []models.AuditEvent {
	if limit <= 0 {
		limit = 50
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	n := len(l.events)
	if n == 0 {
		return []models.AuditEvent{}
	}
	if limit > n {
		limit = n
	}
	out := make([]models.AuditEvent, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, l.events[i])
	}
	return out
}
