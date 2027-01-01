package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Aryanshanu/aegis/internal/audit/chain"
	"github.com/Aryanshanu/aegis/internal/models"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DefaultCheckpointEvery is how often (in records) a gateway stores a checkpoint of its
// chain position in PostgreSQL. A checkpoint is also stored on Close.
const DefaultCheckpointEvery = 100

// Logger writes hash-chained immutable audit events to PostgreSQL and an in-memory ring buffer.
//
// Each Logger writes one linear chain. With PostgreSQL, the chain is leased with a session
// advisory lock so that two gateways sharing a database never append to the same chain.
type Logger struct {
	pool     *pgxpool.Pool
	mu       sync.Mutex
	lastHash string
	seq      int64 // chain position of lastHash; 0 for an empty chain
	root     string
	events   []models.AuditEvent
	firstSeq int64 // chain position of events[0]
	maxMem   int
	key      []byte // optional HMAC key (AEGIS_AUDIT_HMAC_KEY); nil: unkeyed SHA-256 chain

	// Durable watermark: every record up to durSeq has finished its PostgreSQL write
	// (successfully or not). It is the in-memory reference for truncation checks.
	durSeq  int64
	durHash string
	done    map[int64]string

	refs            bool          // aegis_audit_chains and aegis_audit_checkpoints exist
	leaseMu         sync.Mutex    // guards lease and leased; never held with mu
	lease           *pgxpool.Conn // holds the advisory lock on this gateway's chain
	leased          string        // root hash the lease is held for
	lastCheckpoint  int64
	checkpointEvery int64
	pageSize        int
	retryDelay      time.Duration

	persistFailures atomic.Int64
	refFailures     atomic.Int64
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
		configured:      dsn != "",
		pool:            pool,
		lastHash:        chain.Genesis,
		durHash:         chain.Genesis,
		done:            make(map[int64]string),
		events:          make([]models.AuditEvent, 0, 256),
		maxMem:          500,
		checkpointEvery: DefaultCheckpointEvery,
		pageSize:        1000,
		retryDelay:      250 * time.Millisecond,
	}
	if k := strings.TrimSpace(os.Getenv(HMACKeyEnv)); k != "" {
		if len(k) < MinHMACKeyLen {
			// Fail closed at startup via CheckKeyEnv (the gateway refuses to start). If a caller
			// builds a Logger anyway, it stays unkeyed and Keyed() reports false.
			slog.Error("audit: "+HMACKeyEnv+" is shorter than the minimum; chain is UNKEYED", "min", MinHMACKeyLen, "got_len", len(k))
		} else {
			l.key = []byte(k)
		}
	}
	l.resumeChain()
	return l
}

// resumeChain continues a persisted chain after a restart instead of starting a second
// chain at the genesis hash. With the chain registry it claims the first registered chain
// no other gateway holds; if every chain is held, or anything goes wrong, it starts a new
// chain, which never forks an existing one.
func (l *Logger) resumeChain() {
	if l.pool == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var refs bool
	if err := l.pool.QueryRow(ctx, `SELECT to_regclass('aegis_audit_chains') IS NOT NULL
		AND to_regclass('aegis_audit_checkpoints') IS NOT NULL`).Scan(&refs); err != nil {
		slog.Error("audit: could not inspect the ledger schema", "err", err)
		return
	}
	l.refs = refs
	if !refs {
		slog.Warn("audit: aegis_audit_chains/aegis_audit_checkpoints missing; apply deploy/init.sql. " +
			"Verification will not have stored checkpoints and replicas may fork the chain")
		l.resumeLegacy(ctx)
		return
	}

	// Ledgers written before the registry existed: adopt their chains once.
	if _, err := l.pool.Exec(ctx, `
		INSERT INTO aegis_audit_chains (root_hash)
		SELECT a.record_hash FROM aegis_audit_log a
		WHERE a.prev_hash = $1 AND NOT EXISTS (SELECT 1 FROM aegis_audit_chains)
		ORDER BY a.id
		ON CONFLICT DO NOTHING`, chain.Genesis); err != nil {
		slog.Error("audit: could not adopt existing chains", "err", err)
	}

	conn, err := l.pool.Acquire(ctx)
	if err != nil {
		slog.Error("audit: no connection for the chain lease; starting a new chain", "err", err)
		return
	}
	l.lease = conn

	rows, err := l.pool.Query(ctx, `SELECT root_hash FROM aegis_audit_chains ORDER BY created_at, root_hash`)
	if err != nil {
		slog.Error("audit: could not list chains; starting a new chain", "err", err)
		return
	}
	roots, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		slog.Error("audit: could not list chains; starting a new chain", "err", err)
		return
	}
	for _, root := range roots {
		var got bool
		if err := conn.QueryRow(ctx, leaseSQL, root).Scan(&got); err != nil {
			slog.Error("audit: chain lease query failed; starting a new chain", "err", err)
			return
		}
		if !got {
			continue
		}
		l.leased = root
		base, baseSeq := root, int64(1)
		var cpSeq int64
		var cpHash string
		err := l.pool.QueryRow(ctx, `SELECT seq, record_hash FROM aegis_audit_checkpoints
			WHERE root_hash = $1 ORDER BY seq DESC LIMIT 1`, root).Scan(&cpSeq, &cpHash)
		switch {
		case err == nil:
			base, baseSeq = cpHash, cpSeq
			l.lastCheckpoint = cpSeq
		case !errors.Is(err, pgx.ErrNoRows):
			slog.Error("audit: could not read checkpoints; starting a new chain", "err", err)
			l.releaseLease()
			return
		}
		head, seq, err := l.walkToHead(ctx, base, baseSeq)
		if err != nil {
			slog.Error("audit: could not find the chain head; starting a new chain", "root", root, "err", err)
			l.releaseLease()
			return
		}
		var present bool
		_ = l.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM aegis_audit_log WHERE record_hash = $1)`, base).Scan(&present)
		if !present {
			// The checkpointed record is gone. Continue from it anyway so the gap stays
			// visible to verification instead of being papered over by new records.
			slog.Error("audit: checkpointed record missing from the ledger; newest records may have been deleted",
				"root", root, "seq", baseSeq, "record_hash", base)
		}
		l.root, l.lastHash, l.seq = root, head, seq
		l.durSeq, l.durHash = seq, head
		slog.Info("audit: resumed hash chain", "root", root, "head", head, "position", seq)
		return
	}
	slog.Info("audit: every registered chain is held by another gateway; starting a new chain")
}

// resumeLegacy resumes the deepest chain from genesis when the registry tables are missing.
func (l *Logger) resumeLegacy(ctx context.Context) {
	head, seq, err := l.walkToHead(ctx, chain.Genesis, 0)
	if err != nil {
		slog.Error("audit: could not resume hash chain from PostgreSQL; starting a new chain", "err", err)
		return
	}
	if seq == 0 {
		return
	}
	var root string
	_ = l.pool.QueryRow(ctx, `WITH RECURSIVE c(h, p, d) AS (
			SELECT record_hash, prev_hash, 1::bigint FROM aegis_audit_log WHERE record_hash = $1
			UNION ALL
			SELECT a.record_hash, a.prev_hash, c.d + 1 FROM aegis_audit_log a JOIN c ON a.record_hash = c.p
			WHERE c.d <= $2)
		SELECT h FROM c WHERE p = $3 LIMIT 1`, head, seq, chain.Genesis).Scan(&root)
	l.root, l.lastHash, l.seq = root, head, seq
	l.durSeq, l.durHash = seq, head
	slog.Info("audit: resumed hash chain", "head", head, "position", seq)
}

// walkToHead follows prev_hash links from base (at position baseSeq) to the deepest record.
// A forged cycle would make this run until ctx expires, which falls back to a new chain.
func (l *Logger) walkToHead(ctx context.Context, base string, baseSeq int64) (string, int64, error) {
	var head string
	var seq int64
	tx, err := l.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, `SET LOCAL enable_hashjoin = off; SET LOCAL enable_mergejoin = off`); err != nil {
		return "", 0, err
	}
	err = tx.QueryRow(ctx, `WITH RECURSIVE c(h, d) AS (
			SELECT $1::text, $2::bigint
			UNION ALL
			SELECT a.record_hash, c.d + 1 FROM aegis_audit_log a JOIN c ON a.prev_hash = c.h)
		SELECT h, d FROM c ORDER BY d DESC LIMIT 1`, base, baseSeq).Scan(&head, &seq)
	return head, seq, err
}

// leaseSQL takes the session advisory lock for one chain. The key includes the schema so
// separate ledgers in one database do not share locks.
const leaseSQL = `SELECT pg_try_advisory_lock(hashtextextended('aegis_audit_chain:' || current_schema() || ':' || $1, 0))`

func (l *Logger) releaseLease() {
	l.leaseMu.Lock()
	defer l.leaseMu.Unlock()
	if l.lease == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = l.lease.Exec(ctx, `SELECT pg_advisory_unlock_all()`)
	l.lease.Release()
	l.lease = nil
	l.leased = ""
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

// CheckpointFailures reports how many chain registrations or checkpoints failed to reach PostgreSQL.
func (l *Logger) CheckpointFailures() int64 {
	return l.refFailures.Load()
}

// Close stores a checkpoint of the chain head, releases the chain lease and closes
// PostgreSQL connections.
func (l *Logger) Close() {
	if l.pool == nil {
		return
	}
	if l.refs {
		l.mu.Lock()
		root, seq, hash, last := l.root, l.durSeq, l.durHash, l.lastCheckpoint
		l.mu.Unlock()
		if root != "" && seq > last {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			l.writeCheckpoint(ctx, root, seq, hash)
			cancel()
		}
	}
	l.releaseLease()
	l.pool.Close()
}

// Record hashes and appends an audit event.
func (l *Logger) Record(ctx context.Context, ev models.AuditEvent, rawPayload string) models.AuditEvent {
	pSum := sha256.Sum256([]byte(rawPayload))
	ev.PayloadHash = hex.EncodeToString(pSum[:])

	l.mu.Lock()
	ev = chain.SealKey(ev, l.lastHash, l.key)
	l.lastHash = ev.RecordHash
	l.seq++
	seq := l.seq
	newRoot := ev.PrevHash == chain.Genesis
	if newRoot {
		l.root = ev.RecordHash
	}
	root := l.root

	if len(l.events) == 0 {
		l.firstSeq = seq
	}
	if len(l.events) >= l.maxMem {
		copy(l.events, l.events[1:])
		l.events[len(l.events)-1] = ev
		l.firstSeq++
	} else {
		l.events = append(l.events, ev)
	}
	if l.pool == nil {
		l.durSeq, l.durHash = seq, ev.RecordHash
	}
	l.mu.Unlock()

	if l.pool != nil {
		ok := l.persistPostgres(ctx, ev)
		if ok && l.refs && root != "" {
			if newRoot {
				l.registerChain(ctx, root)
			}
			if seq%l.checkpointEvery == 0 {
				l.writeCheckpoint(ctx, root, seq, ev.RecordHash)
			}
		}
		l.markDone(seq, ev.RecordHash)
	}
	return ev
}

// markDone advances the durable watermark past every record whose write has finished.
func (l *Logger) markDone(seq int64, hash string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if seq <= l.durSeq {
		return
	}
	l.done[seq] = hash
	for {
		h, ok := l.done[l.durSeq+1]
		if !ok {
			return
		}
		delete(l.done, l.durSeq+1)
		l.durSeq++
		l.durHash = h
	}
}

// registerChain records a new chain and leases it to this gateway.
func (l *Logger) registerChain(ctx context.Context, root string) {
	cctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	if _, err := l.pool.Exec(cctx, `INSERT INTO aegis_audit_chains (root_hash) VALUES ($1) ON CONFLICT DO NOTHING`, root); err != nil {
		l.refFailures.Add(1)
		slog.Error("audit: failed to register chain", "root", root, "err", err)
	}
	l.leaseMu.Lock()
	defer l.leaseMu.Unlock()
	if l.leased == root {
		return
	}
	if l.lease != nil {
		_, _ = l.lease.Exec(cctx, `SELECT pg_advisory_unlock_all()`)
	} else {
		conn, err := l.pool.Acquire(cctx)
		if err != nil {
			slog.Error("audit: no connection for the chain lease", "err", err)
			return
		}
		l.lease = conn
	}
	var got bool
	if err := l.lease.QueryRow(cctx, leaseSQL, root).Scan(&got); err != nil || !got {
		slog.Error("audit: could not lease the new chain", "root", root, "err", err)
		return
	}
	l.leased = root
}

// writeCheckpoint stores (root, seq, hash) and checks that this gateway still holds its
// chain lease. It is called only after the record at seq was written.
func (l *Logger) writeCheckpoint(ctx context.Context, root string, seq int64, hash string) {
	cctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	// Registration is repeated here in case the first attempt failed.
	_, err := l.pool.Exec(cctx, `WITH r AS (INSERT INTO aegis_audit_chains (root_hash) VALUES ($1) ON CONFLICT DO NOTHING)
		INSERT INTO aegis_audit_checkpoints (root_hash, seq, record_hash) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, root, seq, hash)
	if err != nil {
		l.refFailures.Add(1)
		slog.Error("audit: failed to store checkpoint", "root", root, "seq", seq, "err", err)
		return
	}
	l.mu.Lock()
	if seq > l.lastCheckpoint {
		l.lastCheckpoint = seq
	}
	l.mu.Unlock()
	l.leaseMu.Lock()
	defer l.leaseMu.Unlock()
	if l.lease != nil && l.leased == root {
		var held bool
		err := l.lease.QueryRow(cctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory'
			AND pid = pg_backend_pid() AND granted)`).Scan(&held)
		if err != nil || !held {
			slog.Error("audit: lost the chain lease (connection dropped?); another gateway may append to this chain",
				"root", root, "err", err)
		}
	}
}

func (l *Logger) persistPostgres(ctx context.Context, ev models.AuditEvent) bool {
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
		return false
	}
	return true
}

// Verify recomputes the hash chain over the in-memory window (oldest first). It does not
// read PostgreSQL; use VerifyLedger for the whole persisted chain.
func (l *Logger) Verify() chain.Result {
	l.mu.Lock()
	evs := make([]models.AuditEvent, len(l.events))
	copy(evs, l.events)
	l.mu.Unlock()
	return chain.VerifyKey(evs, l.key)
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
