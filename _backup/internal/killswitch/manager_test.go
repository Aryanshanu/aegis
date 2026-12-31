package killswitch

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestTriggerRevokesAgentAndToken(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(dir, nil)
	ctx := context.Background()

	ev := m.Trigger(ctx, "agent", "jti-1", "velocity", map[string]any{"k": "v"})
	if ev.LatencyMs >= 50 {
		t.Fatalf("kill switch took %.2fms", ev.LatencyMs)
	}
	if _, err := os.Stat(ev.DumpPath); err != nil {
		t.Fatalf("forensic dump missing: %v", err)
	}
	if ok, _ := m.IsRevoked(ctx, "agent", "other-jti"); !ok {
		t.Fatal("agent should be revoked")
	}

	m.Restore(ctx, "agent")
	if ok, _ := m.IsRevoked(ctx, "agent", "jti-2"); ok {
		t.Fatal("restored agent with a fresh token should be allowed")
	}
	if ok, why := m.IsRevoked(ctx, "agent", "jti-1"); !ok || why == "" {
		t.Fatal("the token in use at kill time must stay revoked after restore")
	}
}

func TestDumpIsOwnerOnly(t *testing.T) {
	m := NewManager(t.TempDir(), nil)
	ev := m.Trigger(context.Background(), "a", "", "x", nil)
	st, err := os.Stat(ev.DumpPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		t.Fatalf("forensic dump readable by others: %v", st.Mode())
	}
}

func TestRedisOutageFailsClosed(t *testing.T) {
	rdb := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", DialTimeout: 100 * time.Millisecond, MaxRetries: -1})
	defer rdb.Close()
	m := NewManager(t.TempDir(), rdb)
	ok, why := m.IsRevoked(context.Background(), "agent", "jti")
	if !ok || why != "revocation_state_unavailable" {
		t.Fatalf("unreachable shared revocation state must deny, got %v %q", ok, why)
	}
}
