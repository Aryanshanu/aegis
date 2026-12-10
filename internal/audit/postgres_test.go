package audit

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Aryanshanu/aegis/internal/audit/chain"
	"github.com/Aryanshanu/aegis/internal/models"
)

// TestPostgresLedger runs against a real database when AEGIS_TEST_POSTGRES_DSN is set
// (CI's postgres-integration job applies deploy/init.sql first). It is skipped otherwise.
func TestPostgresLedger(t *testing.T) {
	dsn := os.Getenv("AEGIS_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("AEGIS_TEST_POSTGRES_DSN not set")
	}
	ctx := context.Background()
	run := fmt.Sprintf("it-%d", time.Now().UnixNano())

	l := NewLogger(dsn)
	if err := l.Ready(ctx); err != nil {
		t.Fatalf("ready: %v", err)
	}
	var last models.AuditEvent
	for i := 0; i < 3; i++ {
		last = l.Record(ctx, models.AuditEvent{EventID: fmt.Sprintf("%s-%d", run, i), Timestamp: time.Now(), AgentID: run, Tool: "read_doc", RiskLevel: models.RiskLow, Verdict: models.VerdictAllow, StatusCode: 200, Reasons: []string{"r"}}, "{}")
	}
	if n := l.PersistFailures(); n != 0 {
		t.Fatalf("%d records failed to persist", n)
	}
	l.Close()

	// A restarted gateway must continue the chain, not start a second one at genesis.
	l2 := NewLogger(dsn)
	defer l2.Close()
	next := l2.Record(ctx, models.AuditEvent{EventID: run + "-after-restart", Timestamp: time.Now(), AgentID: run, Verdict: models.VerdictAllow}, "{}")
	if next.PrevHash != last.RecordHash || next.PrevHash == chain.Genesis {
		t.Fatalf("chain not resumed: prev=%s want %s", next.PrevHash, last.RecordHash)
	}

	// Rows read back from the database must re-hash to the stored record hash.
	rows, err := l2.pool.Query(ctx, `SELECT event_id, timestamp, agent_id, session_id, tool, target, risk_level, verdict, status_code,
		latency_ms, sanitized, redactions_count, ipi_detected, policy_allowed, anomaly_flagged, council_invoked, council_vetoed,
		kill_switch_triggered, output_quarantined, reasons, council_votes, payload_hash, prev_hash, record_hash
		FROM aegis_audit_log WHERE agent_id = $1 ORDER BY id`, run)
	if err != nil {
		t.Fatal(err)
	}
	var stored []models.AuditEvent
	for rows.Next() {
		var ev models.AuditEvent
		var session, target *string
		if err := rows.Scan(&ev.EventID, &ev.Timestamp, &ev.AgentID, &session, &ev.Tool, &target, &ev.RiskLevel, &ev.Verdict, &ev.StatusCode,
			&ev.LatencyMs, &ev.Sanitized, &ev.RedactionsCount, &ev.IPIDetected, &ev.PolicyAllowed, &ev.AnomalyFlagged, &ev.CouncilInvoked, &ev.CouncilVetoed,
			&ev.KillSwitchTriggered, &ev.OutputQuarantined, &ev.Reasons, &ev.CouncilVotes, &ev.PayloadHash, &ev.PrevHash, &ev.RecordHash); err != nil {
			t.Fatal(err)
		}
		if session != nil {
			ev.SessionID = *session
		}
		if target != nil {
			ev.Target = *target
		}
		stored = append(stored, ev)
	}
	rows.Close()
	if res := chain.Verify(stored); !res.Valid || res.Checked != 4 {
		t.Fatalf("stored chain does not verify: %+v", res)
	}

	// The database itself must refuse edits, deletes and truncation.
	for _, stmt := range []string{
		`UPDATE aegis_audit_log SET target = 'tampered' WHERE agent_id = $1`,
		`DELETE FROM aegis_audit_log WHERE agent_id = $1`,
	} {
		if _, err := l2.pool.Exec(ctx, stmt, run); err == nil {
			t.Errorf("ledger accepted %q", stmt)
		}
	}
	if _, err := l2.pool.Exec(ctx, `TRUNCATE aegis_audit_log`); err == nil {
		t.Error("ledger accepted TRUNCATE")
	}
}
