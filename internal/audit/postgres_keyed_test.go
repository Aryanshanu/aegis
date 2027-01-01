package audit

import (
	"context"
	"testing"

	"github.com/Aryanshanu/aegis/internal/audit/chain"
	"github.com/jackc/pgx/v5"
)

// rewriteWholeLedgerUnkeyed is the attack the keyed chain exists for: someone with write
// access to the database (triggers disabled) who does not hold the HMAC key changes one
// record's target, then recomputes every hash link, the chain's registered root and its
// checkpoints with the public unkeyed algorithm.
func rewriteWholeLedgerUnkeyed(t *testing.T, admin *pgx.Conn, l *Logger) {
	t.Helper()
	ctx := context.Background()
	rows, err := admin.Query(ctx, `SELECT id, `+eventColumns+`, 0::bigint FROM aegis_audit_log ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	all, err := pgx.CollectRows(rows, scanWalked)
	if err != nil {
		t.Fatal(err)
	}
	tamper(t, admin, `SELECT 1`) // disables the immutability triggers
	oldRoot, newHash := all[0].ev.RecordHash, map[string]string{}
	prev := chain.Genesis
	for i, w := range all {
		ev := w.ev
		if i == 1 {
			ev.Target = "finance/forged"
		}
		ev = chain.Seal(ev, prev)
		newHash[w.ev.RecordHash] = ev.RecordHash
		if _, err := admin.Exec(ctx, `UPDATE aegis_audit_log SET target = $2, prev_hash = $3, record_hash = $4 WHERE id = $1`,
			w.id, ev.Target, ev.PrevHash, ev.RecordHash); err != nil {
			t.Fatal(err)
		}
		prev = ev.RecordHash
	}
	if _, err := admin.Exec(ctx, `UPDATE aegis_audit_chains SET root_hash = $2 WHERE root_hash = $1`, oldRoot, newHash[oldRoot]); err != nil {
		t.Fatal(err)
	}
	for old, nu := range newHash {
		if _, err := admin.Exec(ctx, `UPDATE aegis_audit_checkpoints SET record_hash = $2, root_hash = $3 WHERE record_hash = $1`, old, nu, newHash[oldRoot]); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPostgresKeyedLedgerRewrite(t *testing.T) {
	for _, keyed := range []bool{false, true} {
		name := "unkeyed"
		if keyed {
			name = "keyed"
		}
		t.Run(name, func(t *testing.T) {
			if keyed {
				t.Setenv(HMACKeyEnv, testKey)
			} else {
				t.Setenv(HMACKeyEnv, "")
			}
			dsn, admin := pgLedger(t)
			l := newPGLogger(t, dsn)
			l.checkpointEvery = 3
			pgRecord(t, l, 7, "e")
			if rep := mustVerify(t, l); !rep.Valid || rep.Checked != 7 {
				t.Fatalf("intact ledger must verify (keyed=%v): %+v", keyed, rep)
			}
			var anchor SignedAnchor
			if keyed {
				var err error
				if anchor, err = l.ExportAnchor(); err != nil {
					t.Fatal(err)
				}
			}
			l.Close()

			rewriteWholeLedgerUnkeyed(t, admin, l)

			l2 := newPGLogger(t, dsn)
			defer l2.Close()
			rep := mustVerify(t, l2)
			if !keyed {
				// The documented limit: without a key a consistent rewrite verifies.
				if !rep.Valid {
					t.Fatalf("unkeyed rewrite was expected to pass (that is the limit): %+v", rep)
				}
				return
			}
			wantBreak(t, rep, BreakModified, 1)
			// The signed anchor exported before the rewrite is also evidence on its own.
			if err := VerifyAnchorSignature([]byte(testKey), anchor); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Keyed records written by a gateway and re-read from PostgreSQL verify, across pages.
func TestPostgresKeyedLedgerEditsDetected(t *testing.T) {
	t.Setenv(HMACKeyEnv, testKey)
	dsn, admin := pgLedger(t)
	l := newPGLogger(t, dsn)
	defer l.Close()
	evs := pgRecord(t, l, 8, "k")
	if rep := mustVerify(t, l); !rep.Valid || rep.Checked != 8 {
		t.Fatalf("%+v", rep)
	}
	a, err := l.ExportAnchor()
	if err != nil {
		t.Fatal(err)
	}
	if rep := mustVerify(t, l, a.AsAnchor()); !rep.Valid {
		t.Fatalf("anchor: %+v", rep)
	}
	// Edit and re-hash one row with the unkeyed algorithm: the MAC no longer matches.
	forged := evs[3]
	forged.Target = "finance/payroll"
	tamper(t, admin, `UPDATE aegis_audit_log SET target = $2, record_hash = $3 WHERE event_id = $1`, forged.EventID, forged.Target, chain.RecordHash(forged))
	wantBreak(t, mustVerify(t, l), BreakModified, 4)
}
