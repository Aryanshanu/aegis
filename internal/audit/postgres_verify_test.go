package audit

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Aryanshanu/aegis/internal/audit/chain"
	"github.com/Aryanshanu/aegis/internal/models"
	"github.com/jackc/pgx/v5"
)

// pgLedger gives each test its own schema with deploy/init.sql applied, so tampering in
// one test cannot leak into another or into TestPostgresLedger's public schema.
func pgLedger(t *testing.T) (dsn string, admin *pgx.Conn) {
	t.Helper()
	base := os.Getenv("AEGIS_TEST_POSTGRES_DSN")
	if base == "" {
		t.Skip("AEGIS_TEST_POSTGRES_DSN not set")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("aegis_t_%d", time.Now().UnixNano())
	conn, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	ddl, err := os.ReadFile("../../deploy/init.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+schema+"; SET search_path TO "+schema); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, string(ddl)); err != nil {
		t.Fatalf("init.sql: %v", err)
	}
	t.Cleanup(func() {
		_, _ = conn.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		conn.Close(context.Background())
	})
	if strings.Contains(base, "://") {
		u, err := url.Parse(base)
		if err != nil {
			t.Fatal(err)
		}
		v := u.Query()
		v.Set("search_path", schema)
		u.RawQuery = v.Encode()
		dsn = u.String()
	} else {
		dsn = base + " search_path=" + schema
	}
	return dsn, conn
}

func pgRecord(t *testing.T, l *Logger, n int, prefix string) []models.AuditEvent {
	t.Helper()
	out := make([]models.AuditEvent, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, l.Record(context.Background(), models.AuditEvent{
			EventID: fmt.Sprintf("%s-%d", prefix, i+1), Timestamp: time.Now(), AgentID: "a", Tool: "read_doc",
			Target: "hr/handbook", RiskLevel: models.RiskLow, Verdict: models.VerdictAllow, StatusCode: 200, Reasons: []string{"r"},
		}, "{}"))
	}
	if f := l.PersistFailures() + l.CheckpointFailures(); f != 0 {
		t.Fatalf("%d writes failed", f)
	}
	return out
}

func newPGLogger(t *testing.T, dsn string) *Logger {
	t.Helper()
	l := NewLogger(dsn)
	if err := l.Ready(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !l.refs {
		t.Fatal("chain registry tables not found")
	}
	l.pageSize = 3 // force several pages
	l.retryDelay = time.Millisecond
	return l
}

func tamper(t *testing.T, admin *pgx.Conn, stmt string, args ...any) {
	t.Helper()
	ctx := context.Background()
	for _, tbl := range []string{"aegis_audit_log", "aegis_audit_checkpoints", "aegis_audit_chains"} {
		if _, err := admin.Exec(ctx, "ALTER TABLE "+tbl+" DISABLE TRIGGER USER"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := admin.Exec(ctx, stmt, args...); err != nil {
		t.Fatalf("%s: %v", stmt, err)
	}
}

func TestPostgresLedgerVerifiesWholeChainInPages(t *testing.T) {
	dsn, _ := pgLedger(t)
	l := newPGLogger(t, dsn)
	defer l.Close()
	l.checkpointEvery = 4
	evs := pgRecord(t, l, 10, "e")

	// Shrink the memory window so only PostgreSQL can vouch for the older records.
	l.mu.Lock()
	l.events = l.events[8:]
	l.firstSeq = 9
	l.mu.Unlock()

	rep := mustVerify(t, l)
	if !rep.Valid || rep.Scope != ScopeFullLedger || rep.Checked != 10 || rep.LedgerRecords != 10 || len(rep.Chains) != 1 {
		t.Fatalf("intact ledger: %+v", rep)
	}
	c := rep.Chains[0]
	// Checkpoints at 4 and 8 plus this gateway's durable head at 10.
	if c.FromPosition != 1 || c.ToPosition != 10 || c.HeadHash != evs[9].RecordHash || c.StartsAfter != chain.Genesis || c.References != 3 || !c.ThisGateway {
		t.Fatalf("range: %+v", c)
	}
	if w := l.VerifyWindow(nil); !w.Valid || w.Checked != 2 || w.Chains[0].FromPosition != 9 {
		t.Fatalf("window fast path: %+v", w)
	}
}

func TestPostgresLedgerTamperKinds(t *testing.T) {
	cases := []struct {
		name   string
		tamper func(t *testing.T, admin *pgx.Conn, evs []models.AuditEvent)
		kind   string
		pos    int64
	}{
		{"edit old row", func(t *testing.T, a *pgx.Conn, evs []models.AuditEvent) {
			tamper(t, a, `UPDATE aegis_audit_log SET target = 'finance/payroll' WHERE event_id = $1`, evs[1].EventID)
		}, BreakModified, 2},
		{"edit and re-hash old row", func(t *testing.T, a *pgx.Conn, evs []models.AuditEvent) {
			forged := evs[2]
			forged.Target = "finance/payroll"
			tamper(t, a, `UPDATE aegis_audit_log SET target = $2, record_hash = $3 WHERE event_id = $1`, forged.EventID, forged.Target, chain.RecordHash(forged))
		}, BreakMissing, 4},
		{"delete old row", func(t *testing.T, a *pgx.Conn, evs []models.AuditEvent) {
			tamper(t, a, `DELETE FROM aegis_audit_log WHERE event_id = $1`, evs[2].EventID)
		}, BreakMissing, 3},
		{"reorder two rows", func(t *testing.T, a *pgx.Conn, evs []models.AuditEvent) {
			// Swap what happened at positions 2 and 3, keeping the link columns in place.
			tamper(t, a, `UPDATE aegis_audit_log SET event_id = 'tmp', timestamp = $2 WHERE event_id = $1`, evs[1].EventID, evs[2].Timestamp)
			tamper(t, a, `UPDATE aegis_audit_log SET event_id = $2, timestamp = $3 WHERE event_id = $1`, evs[2].EventID, evs[1].EventID, evs[1].Timestamp)
			tamper(t, a, `UPDATE aegis_audit_log SET event_id = $1 WHERE event_id = 'tmp'`, evs[2].EventID)
		}, BreakModified, 2},
		{"insert forged row", func(t *testing.T, a *pgx.Conn, evs []models.AuditEvent) {
			f := chain.Seal(models.AuditEvent{EventID: "forged", Timestamp: time.Now(), AgentID: "a", Verdict: models.VerdictAllow}, evs[3].RecordHash)
			tamper(t, a, `INSERT INTO aegis_audit_log (event_id, timestamp, agent_id, tool, risk_level, verdict, status_code, latency_ms,
				payload_hash, prev_hash, record_hash) VALUES ($1, $2, $3, '', '', $4, 0, 0, '', $5, $6)`,
				f.EventID, f.Timestamp, f.AgentID, string(f.Verdict), f.PrevHash, f.RecordHash)
		}, BreakFork, 5},
		{"truncate newest rows", func(t *testing.T, a *pgx.Conn, evs []models.AuditEvent) {
			tamper(t, a, `DELETE FROM aegis_audit_log WHERE event_id IN ($1, $2)`, evs[5].EventID, evs[6].EventID)
		}, BreakMissing, 6},
		{"forged chain from genesis", func(t *testing.T, a *pgx.Conn, evs []models.AuditEvent) {
			f := chain.Seal(models.AuditEvent{EventID: "forged-root", Timestamp: time.Now(), AgentID: "a"}, chain.Genesis)
			tamper(t, a, `INSERT INTO aegis_audit_log (event_id, timestamp, agent_id, tool, risk_level, verdict, status_code, latency_ms,
				payload_hash, prev_hash, record_hash) VALUES ($1, $2, $3, '', '', '', 0, 0, '', $4, $5)`,
				f.EventID, f.Timestamp, f.AgentID, f.PrevHash, f.RecordHash)
		}, BreakUnknownRoot, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dsn, admin := pgLedger(t)
			l := newPGLogger(t, dsn)
			defer l.Close()
			evs := pgRecord(t, l, 7, "e")
			tc.tamper(t, admin, evs)
			rep := mustVerify(t, l)
			wantBreak(t, rep, tc.kind, tc.pos)
			if rep.Attempts != 2 {
				t.Errorf("a failed run should be repeated once: %+v", rep)
			}
		})
	}
}

// After a restart the gateway's memory is gone; the stored checkpoint still catches
// deletion of the newest records.
func TestPostgresLedgerTruncationAfterRestart(t *testing.T) {
	dsn, admin := pgLedger(t)
	l := newPGLogger(t, dsn)
	evs := pgRecord(t, l, 6, "e")
	l.Close() // stores a checkpoint at position 6

	tamper(t, admin, `DELETE FROM aegis_audit_log WHERE event_id IN ($1, $2)`, evs[4].EventID, evs[5].EventID)

	l2 := newPGLogger(t, dsn)
	defer l2.Close()
	rep := mustVerify(t, l2)
	wantBreak(t, rep, BreakMissing, 5)
	if !strings.Contains(rep.Broken.Problem, "checkpoint") {
		t.Fatalf("truncation should be reported against the checkpoint: %+v", rep.Broken)
	}
	// The restarted gateway continues from the checkpoint, so new records do not hide the gap.
	pgRecord(t, l2, 1, "after")
	wantBreak(t, mustVerify(t, l2), BreakMissing, 5)

	// An operator's external anchor is checked against the chain too.
	l3 := newPGLogger(t, dsn)
	defer l3.Close()
	wantBreak(t, mustVerify(t, l3, Anchor{Root: evs[0].RecordHash, Position: 4, Hash: evs[2].RecordHash}), BreakCheckpoint, 4)
}

func TestPostgresLedgerCheckpointRewriteDetected(t *testing.T) {
	dsn, admin := pgLedger(t)
	l := newPGLogger(t, dsn)
	l.checkpointEvery = 3
	evs := pgRecord(t, l, 4, "e")
	tamper(t, admin, `UPDATE aegis_audit_checkpoints SET record_hash = $1 WHERE seq = 3`, evs[1].RecordHash)
	wantBreak(t, mustVerify(t, l), BreakCheckpoint, 3)
	l.Close()
}

// Two gateways sharing one database write separate chains, so the ledger has no forks,
// and a restarted gateway takes over a chain nobody holds.
func TestPostgresLedgerReplicasDoNotFork(t *testing.T) {
	dsn, _ := pgLedger(t)
	a, b := newPGLogger(t, dsn), newPGLogger(t, dsn)
	var wg sync.WaitGroup
	for _, l := range []*Logger{a, b} {
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func(l *Logger, g int) {
				defer wg.Done()
				for i := 0; i < 15; i++ {
					l.Record(context.Background(), models.AuditEvent{EventID: fmt.Sprintf("%p-%d-%d", l, g, i), Timestamp: time.Now(), AgentID: "a"}, "")
				}
			}(l, g)
		}
	}
	wg.Wait()
	rep := mustVerify(t, a)
	if !rep.Valid || len(rep.Chains) != 2 || rep.Checked != 120 || rep.Attempts != 1 {
		t.Fatalf("two replicas: %+v", rep)
	}
	bHead := b.lastHash
	b.Close()
	c := newPGLogger(t, dsn)
	defer c.Close()
	next := c.Record(context.Background(), models.AuditEvent{EventID: "c-1", Timestamp: time.Now(), AgentID: "a"}, "")
	if next.PrevHash != bHead {
		t.Fatalf("new gateway should continue the released chain: prev=%s want %s", next.PrevHash, bHead)
	}
	if rep := mustVerify(t, a); !rep.Valid || rep.Checked != 121 {
		t.Fatalf("after takeover: %+v", rep)
	}
	a.Close()
}

// A ledger created before the chain registry existed keeps working, and applying the new
// init.sql adopts its chain.
func TestPostgresLedgerUpgradeFromLegacySchema(t *testing.T) {
	dsn, admin := pgLedger(t)
	ctx := context.Background()
	if _, err := admin.Exec(ctx, `DROP TABLE aegis_audit_chains, aegis_audit_checkpoints`); err != nil {
		t.Fatal(err)
	}
	old := NewLogger(dsn)
	if old.refs {
		t.Fatal("registry should be missing")
	}
	evs := pgRecord(t, old, 4, "legacy")
	if rep := mustVerify(t, old); !rep.Valid || rep.Checked != 4 || rep.Note == "" {
		t.Fatalf("legacy ledger: %+v", rep)
	}
	old.Close()

	ddl, err := os.ReadFile("../../deploy/init.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, string(ddl)); err != nil {
		t.Fatal(err)
	}
	l := newPGLogger(t, dsn)
	defer l.Close()
	next := pgRecord(t, l, 1, "new")[0]
	if next.PrevHash != evs[3].RecordHash || l.root != evs[0].RecordHash {
		t.Fatalf("upgraded gateway should continue the adopted chain: %+v", next)
	}
	if rep := mustVerify(t, l); !rep.Valid || rep.Checked != 5 || len(rep.Chains) != 1 {
		t.Fatalf("after upgrade: %+v", rep)
	}
}
