package anomaly

import (
	"context"
	"testing"
	"time"

	"github.com/Aryanshanu/aegis/internal/config"
)

func newTracker(mutate func(*config.Config)) *Tracker {
	c := config.Config{VelocityWindow: 10 * time.Second, MaxRequestsPerWindow: 3, MaxPayloadBytes: 100, MaxTokenBudget: 1000, DriftThreshold: 0.75, MaxDenialsPerWindow: 3}
	if mutate != nil {
		mutate(&c)
	}
	return NewTracker(c)
}

func TestVelocityKill(t *testing.T) {
	tr := newTracker(nil)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if r := tr.Evaluate(ctx, "a", "read", string(rune('a'+i)), 10, 1); r.TriggerKill {
			t.Fatalf("request %d killed early: %v", i, r.Reasons)
		}
	}
	if r := tr.Evaluate(ctx, "a", "read", "z", 10, 1); !r.TriggerKill {
		t.Fatal("4th request in window should trip velocity kill")
	}
}

func TestTokenBudgetAndPayload(t *testing.T) {
	tr := newTracker(func(c *config.Config) { c.MaxRequestsPerWindow = 100 })
	ctx := context.Background()
	if r := tr.Evaluate(ctx, "a", "read", "x", 500, 10); !r.Flagged || r.TriggerKill {
		t.Fatalf("oversized payload should flag without killing: %+v", r)
	}
	if r := tr.Evaluate(ctx, "a", "read", "y", 10, 5000); !r.TriggerKill {
		t.Fatalf("token budget exhaustion should kill: %+v", r)
	}
}

func TestLoopDetection(t *testing.T) {
	tr := newTracker(func(c *config.Config) { c.MaxRequestsPerWindow = 100 })
	var last bool
	for i := 0; i < 5; i++ {
		last = tr.Evaluate(context.Background(), "a", "read", "same", 10, 1).TriggerKill
	}
	if !last {
		t.Fatal("5 identical calls should be treated as a loop")
	}
}

func TestDenialsTripKillSwitchPerAgent(t *testing.T) {
	tr := newTracker(nil)
	ctx := context.Background()
	now := time.Now()
	for i := 0; i < 2; i++ {
		if _, kill, _ := tr.RecordDenial(ctx, "hr", now); kill {
			t.Fatalf("denial %d killed early", i)
		}
	}
	if _, kill, _ := tr.RecordDenial(ctx, "finance", now); kill {
		t.Fatal("denials must be counted per agent")
	}
	n, kill, why := tr.RecordDenial(ctx, "hr", now)
	if !kill || n != 3 || why == "" {
		t.Fatalf("3rd denial should kill: n=%d kill=%v", n, kill)
	}
	// Old denials age out of the window.
	if _, kill, _ := tr.RecordDenial(ctx, "late", now.Add(-time.Minute)); kill {
		t.Fatal("unexpected kill")
	}
	tr.RecordDenial(ctx, "late", now.Add(-time.Minute))
	if n, _, _ := tr.RecordDenial(ctx, "late", now); n != 1 {
		t.Fatalf("stale denials should expire, window count=%d", n)
	}
	tr.ResetAgent(ctx, "hr")
	if n, _, _ := tr.RecordDenial(ctx, "hr", now); n != 1 {
		t.Fatalf("reset should clear denials, got %d", n)
	}
}

func TestDenialKillDisabledAtZero(t *testing.T) {
	tr := newTracker(func(c *config.Config) { c.MaxDenialsPerWindow = 0 })
	for i := 0; i < 10; i++ {
		if _, kill, _ := tr.RecordDenial(context.Background(), "a", time.Now()); kill {
			t.Fatal("MaxDenialsPerWindow=0 must disable denial kills")
		}
	}
}

func TestTokenBudgetResetsEachWindow(t *testing.T) {
	tr := newTracker(func(c *config.Config) { c.MaxRequestsPerWindow = 1000; c.TokenBudgetWindow = time.Hour })
	clock := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	tr.now = func() time.Time { return clock }
	ctx := context.Background()
	if r := tr.Evaluate(ctx, "a", "read", "x1", 10, 900); r.TriggerKill {
		t.Fatalf("within budget: %v", r.Reasons)
	}
	clock = clock.Add(61 * time.Minute)
	if r := tr.Evaluate(ctx, "a", "read", "x2", 10, 900); r.TriggerKill || r.TokensUsed != 900 {
		t.Fatalf("budget should reset after the window: used=%d %v", r.TokensUsed, r.Reasons)
	}
	clock = clock.Add(time.Minute)
	if r := tr.Evaluate(ctx, "a", "read", "x3", 10, 200); !r.TriggerKill {
		t.Fatalf("budget exceeded inside one window should kill: used=%d", r.TokensUsed)
	}
}

func TestIdleAgentsAreEvicted(t *testing.T) {
	tr := newTracker(func(c *config.Config) { c.MaxRequestsPerWindow = 1000; c.TokenBudgetWindow = time.Minute })
	clock := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	tr.now = func() time.Time { return clock }
	for i := 0; i < 50; i++ {
		tr.Evaluate(context.Background(), "agent-"+string(rune('a'+i%26))+string(rune('a'+i/26)), "read", "x", 10, 1)
	}
	clock = clock.Add(10 * time.Minute)
	tr.Evaluate(context.Background(), "survivor", "read", "x", 10, 1)
	if n := len(tr.SnapshotAgents()); n != 1 {
		t.Fatalf("idle agents should be evicted, %d remain", n)
	}
}
