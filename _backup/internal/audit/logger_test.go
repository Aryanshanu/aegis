package audit

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Aryanshanu/aegis/internal/audit/chain"
	"github.com/Aryanshanu/aegis/internal/models"
)

func TestInMemoryLedgerChainsAndVerifies(t *testing.T) {
	l := NewLogger("")
	defer l.Close()
	if err := l.Ready(context.Background()); err != nil {
		t.Fatalf("logger without DSN should be ready: %v", err)
	}
	var prev models.AuditEvent
	for i := 0; i < 3; i++ {
		ev := l.Record(context.Background(), models.AuditEvent{EventID: fmt.Sprintf("e%d", i), Timestamp: time.Now(), AgentID: "a", Verdict: models.VerdictAllow}, "raw payload")
		if i == 0 && ev.PrevHash != chain.Genesis {
			t.Fatalf("first record should link to genesis, got %s", ev.PrevHash)
		}
		if i > 0 && ev.PrevHash != prev.RecordHash {
			t.Fatal("records are not linked")
		}
		if ev.PayloadHash == "" || ev.PayloadHash == "raw payload" {
			t.Fatal("raw payload must be stored only as a hash")
		}
		prev = ev
	}
	if res := l.Verify(); !res.Valid || res.Checked != 3 {
		t.Fatalf("verify: %+v", res)
	}
	if recent := l.Recent(2); len(recent) != 2 || recent[0].EventID != "e2" {
		t.Fatalf("recent should be newest first: %+v", recent)
	}
}

func TestRingBufferWindowStillVerifies(t *testing.T) {
	l := NewLogger("")
	for i := 0; i < l.maxMem+25; i++ {
		l.Record(context.Background(), models.AuditEvent{EventID: fmt.Sprintf("e%d", i), Timestamp: time.Now()}, "")
	}
	res := l.Verify()
	if !res.Valid || res.Checked != l.maxMem || res.WindowPrefix == chain.Genesis {
		t.Fatalf("evicted window should still verify: %+v", res)
	}
}

func TestTamperingInMemoryIsDetected(t *testing.T) {
	l := NewLogger("")
	for i := 0; i < 3; i++ {
		l.Record(context.Background(), models.AuditEvent{EventID: fmt.Sprintf("e%d", i), Timestamp: time.Now(), Target: "hr/handbook"}, "")
	}
	l.events[1].Target = "finance/payroll"
	if res := l.Verify(); res.Valid || res.BrokenAt != 1 {
		t.Fatalf("tamper not detected: %+v", res)
	}
}
