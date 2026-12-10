package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Aryanshanu/aegis/internal/audit/chain"
	"github.com/Aryanshanu/aegis/internal/models"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Logger writes hash-chained immutable audit events to PostgreSQL and an in-memory ring buffer.
type Logger struct {
	pool     *pgxpool.Pool
	mu       sync.Mutex
	lastHash string
	events   []models.AuditEvent
	maxMem   int

	persistFailures atomic.Int64
	configured      bool // a DSN was supplied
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
				slog.Error("audit: PostgreSQL unreachable, using in-memory audit only", "err", err)
				p.Close()
			}
		} else {
			slog.Error("audit: invalid PostgreSQL DSN, using in-memory audit only", "err", err)
		}
	}

	l := &Logger{
		configured: dsn != "",
		pool:       pool,
		lastHash:   chain.Genesis,
		events:     make([]models.AuditEvent, 0, 256),
		maxMem:     500,
	}
	l.resumeChain()
	return l
}

// resumeChain continues the persisted chain after a restart instead of starting a
// second chain at the genesis hash. The head is the newest record whose hash no
// other record points to (insert order alone is not chain order under concurrency).
func (l *Logger) resumeChain() {
	if l.pool == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var head string
	err := l.pool.QueryRow(ctx, `
		SELECT a.record_hash FROM aegis_audit_log a
		WHERE NOT EXISTS (SELECT 1 FROM aegis_audit_log b WHERE b.prev_hash = a.record_hash)
		ORDER BY a.id DESC LIMIT 1`).Scan(&head)
	if err != nil {
		// No rows means an empty ledger; anything else is worth surfacing.
		if !errors.Is(err, pgx.ErrNoRows) {
			slog.Error("audit: could not resume hash chain from PostgreSQL", "err", err)
		}
		return
	}
	l.lastHash = head
	slog.Info("audit: resumed hash chain", "head", head)
}

// Ready reports whether the PostgreSQL ledger is reachable. A Logger created without
// a DSN is always ready; one whose DSN failed to connect at startup never is.
func (l *Logger) Ready(ctx context.Context) error {
	if !l.configured {
		return nil
	}
	if l.pool == nil {
		return errors.New("postgres audit ledger not connected; audit is in-memory only")
	}
	return l.pool.Ping(ctx)
}

// PersistFailures reports how many audit records failed to reach PostgreSQL.
func (l *Logger) PersistFailures() int64 {
	return l.persistFailures.Load()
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
	ev = chain.Seal(ev, l.lastHash)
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

	_, err := l.pool.Exec(cctx, `
		INSERT INTO aegis_audit_log (
			event_id, timestamp, agent_id, session_id, tool, target, risk_level,
			verdict, status_code, latency_ms, sanitized, redactions_count, ipi_detected,
			policy_allowed, anomaly_flagged, council_invoked, council_vetoed,
			kill_switch_triggered, reasons, council_votes, payload_hash, prev_hash, record_hash,
			output_quarantined
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7,
			$8, $9, $10, $11, $12, $13,
			$14, $15, $16, $17,
			$18, $19, $20, $21, $22, $23,
			$24
		) ON CONFLICT (event_id) DO NOTHING
	`,
		ev.EventID, ev.Timestamp, ev.AgentID, ev.SessionID, ev.Tool, ev.Target, string(ev.RiskLevel),
		string(ev.Verdict), ev.StatusCode, ev.LatencyMs, ev.Sanitized, ev.RedactionsCount, ev.IPIDetected,
		ev.PolicyAllowed, ev.AnomalyFlagged, ev.CouncilInvoked, ev.CouncilVetoed,
		ev.KillSwitchTriggered, reasonsJSON, votesJSON, ev.PayloadHash, ev.PrevHash, ev.RecordHash,
		ev.OutputQuarantined,
	)
	if err != nil {
		// The in-memory chain still holds the record; surface the gap instead of hiding it.
		l.persistFailures.Add(1)
		slog.Error("audit: failed to persist audit record", "event_id", ev.EventID, "err", err)
	}
}

// Verify recomputes the hash chain over the in-memory window (oldest first).
func (l *Logger) Verify() chain.Result {
	l.mu.Lock()
	evs := make([]models.AuditEvent, len(l.events))
	copy(evs, l.events)
	l.mu.Unlock()
	return chain.Verify(evs)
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
