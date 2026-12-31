package chain

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Aryanshanu/aegis/internal/models"
)

func buildChain(n int) []models.AuditEvent {
	prev := Genesis
	out := make([]models.AuditEvent, 0, n)
	base := time.Date(2026, 12, 7, 2, 0, 0, 123456789, time.UTC)
	for i := 0; i < n; i++ {
		ev := Seal(models.AuditEvent{
			EventID:   "evt-" + string(rune('a'+i)),
			Timestamp: base.Add(time.Duration(i) * time.Second),
			AgentID:   "finance-agent",
			Tool:      "read_doc",
			Target:    "finance/invoices",
			RiskLevel: models.RiskLow,
			Verdict:   models.VerdictAllow,
			Reasons:   []string{"r"},
		}, prev)
		prev = ev.RecordHash
		out = append(out, ev)
	}
	return out
}

func TestIntactChainVerifies(t *testing.T) {
	res := Verify(buildChain(5))
	if !res.Valid || res.Checked != 5 || res.HeadHash == "" {
		t.Fatalf("expected valid chain, got %+v", res)
	}
}

func TestEveryFieldIsCovered(t *testing.T) {
	// Tampering with fields the old hash ignored (target, reasons, risk) must be detected.
	mutations := map[string]func(*models.AuditEvent){
		"target":  func(e *models.AuditEvent) { e.Target = "hr/salary-2026" },
		"reasons": func(e *models.AuditEvent) { e.Reasons = nil },
		"risk":    func(e *models.AuditEvent) { e.RiskLevel = models.RiskCritical },
		"payload": func(e *models.AuditEvent) { e.PayloadHash = "deadbeef" },
		"verdict": func(e *models.AuditEvent) { e.Verdict = models.VerdictDenyPolicy },
	}
	for name, mutate := range mutations {
		evs := buildChain(4)
		mutate(&evs[2])
		res := Verify(evs)
		if res.Valid || res.BrokenAt != 2 {
			t.Errorf("%s tamper not detected at index 2: %+v", name, res)
		}
	}
}

func TestDeletionAndReorderDetected(t *testing.T) {
	evs := buildChain(4)
	deleted := append(append([]models.AuditEvent{}, evs[:1]...), evs[2:]...)
	if res := Verify(deleted); res.Valid || res.BrokenAt != 1 {
		t.Errorf("deletion not detected: %+v", res)
	}
	evs = buildChain(4)
	evs[1], evs[2] = evs[2], evs[1]
	if res := Verify(evs); res.Valid {
		t.Errorf("reorder not detected: %+v", res)
	}
}

func TestStorageRoundTripStillVerifies(t *testing.T) {
	// JSON round-trip with microsecond timestamps (as PostgreSQL returns them).
	evs := buildChain(3)
	raw, _ := json.Marshal(evs)
	var back []models.AuditEvent
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	for i := range back {
		back[i].Timestamp = back[i].Timestamp.Truncate(time.Microsecond).In(time.FixedZone("IST", 19800))
	}
	if res := Verify(back); !res.Valid {
		t.Fatalf("round-tripped chain should verify: %+v", res)
	}
}

func TestWindowFromMiddleVerifies(t *testing.T) {
	if res := Verify(buildChain(6)[2:]); !res.Valid {
		t.Fatalf("window should verify on its own: %+v", res)
	}
}
