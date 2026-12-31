package audit

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Aryanshanu/aegis/internal/models"
)

func memLedger(t *testing.T, n int) *Logger {
	t.Helper()
	l := NewLogger("")
	t.Cleanup(l.Close)
	for i := 0; i < n; i++ {
		l.Record(context.Background(), models.AuditEvent{EventID: fmt.Sprintf("e%d", i+1), Timestamp: time.Now(), AgentID: "a", Target: "hr/handbook", Verdict: models.VerdictAllow}, "")
	}
	return l
}

func mustVerify(t *testing.T, l *Logger, anchors ...Anchor) VerifyReport {
	t.Helper()
	rep, err := l.VerifyLedger(context.Background(), VerifyOptions{Anchors: anchors})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return rep
}

func wantBreak(t *testing.T, rep VerifyReport, kind string, pos int64) {
	t.Helper()
	if rep.Valid || rep.Broken == nil || rep.Broken.Kind != kind || rep.Broken.Position != pos {
		t.Fatalf("want %s at position %d, got valid=%v broken=%+v", kind, pos, rep.Valid, rep.Broken)
	}
}

func TestMemoryVerifyReportsRange(t *testing.T) {
	l := memLedger(t, 5)
	rep := mustVerify(t, l)
	if !rep.Valid || rep.Scope != ScopeMemoryWindow || rep.Checked != 5 || len(rep.Chains) != 1 {
		t.Fatalf("intact ledger: %+v", rep)
	}
	if c := rep.Chains[0]; c.FromPosition != 1 || c.ToPosition != 5 || c.HeadEventID != "e5" {
		t.Fatalf("range: %+v", c)
	}
}

func TestMemoryVerifyAfterEvictionSaysWhatItChecked(t *testing.T) {
	l := memLedger(t, 0)
	for i := 0; i < l.maxMem+25; i++ {
		l.Record(context.Background(), models.AuditEvent{EventID: fmt.Sprintf("e%d", i+1), Timestamp: time.Now()}, "")
	}
	rep := mustVerify(t, l)
	c := rep.Chains[0]
	if !rep.Valid || c.FromPosition != 26 || c.ToPosition != int64(l.maxMem+25) || rep.Note == "" {
		t.Fatalf("evicted window: %+v %+v", rep, c)
	}
}

func TestMemoryTamperKinds(t *testing.T) {
	cases := map[string]struct {
		tamper func(l *Logger)
		kind   string
		pos    int64
	}{
		"edit": {func(l *Logger) { l.events[2].Target = "finance/payroll" }, BreakModified, 3},
		"delete": {func(l *Logger) {
			l.events = append(l.events[:2], l.events[3:]...)
		}, BreakMissing, 3},
		"reorder":         {func(l *Logger) { l.events[1], l.events[2] = l.events[2], l.events[1] }, BreakMissing, 2},
		"truncate newest": {func(l *Logger) { l.events = l.events[:4] }, BreakMissing, 5},
		"replace newest": {func(l *Logger) {
			forged := l.events[5]
			forged.Target = "nothing/happened"
			l.events[5] = forged
		}, BreakModified, 6},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			l := memLedger(t, 6)
			tc.tamper(l)
			wantBreak(t, mustVerify(t, l), tc.kind, tc.pos)
		})
	}
}

func TestMemoryAnchor(t *testing.T) {
	l := memLedger(t, 4)
	good := Anchor{Position: 2, Hash: l.events[1].RecordHash}
	if rep := mustVerify(t, l, good); !rep.Valid || rep.Chains[0].References != 2 {
		t.Fatalf("good anchor: %+v", rep)
	}
	bad := Anchor{Position: 2, Hash: l.events[2].RecordHash}
	wantBreak(t, mustVerify(t, l, bad), BreakCheckpoint, 2)
}
