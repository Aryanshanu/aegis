package killswitch

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// Two managers sharing one Redis stand in for two gateway replicas.
func TestRestoreReachesEveryReplica(t *testing.T) {
	addr := os.Getenv("AEGIS_TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("AEGIS_TEST_REDIS_ADDR not set")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()
	ctx := context.Background()
	agent := fmt.Sprintf("replica-test-%d", time.Now().UnixNano())
	a, b := NewManager(t.TempDir(), rdb), NewManager(t.TempDir(), rdb)

	a.Trigger(ctx, agent, "jti-1", "velocity", nil)
	if ok, _ := b.IsRevoked(ctx, agent, "jti-2"); !ok {
		t.Fatal("revocation did not reach the second replica")
	}

	// A lost revocation key is not a restore.
	if err := rdb.Del(ctx, revokedKey(agent)).Err(); err != nil {
		t.Fatal(err)
	}
	if ok, _ := a.IsRevoked(ctx, agent, "jti-2"); !ok {
		t.Fatal("agent was freed without a restore")
	}

	b.Restore(ctx, agent)
	if ok, why := a.IsRevoked(ctx, agent, "jti-2"); ok {
		t.Fatalf("restore did not reach the replica that isolated the agent: %s", why)
	}
	if ok, _ := a.IsRevoked(ctx, agent, "jti-1"); !ok {
		t.Fatal("the token in use at kill time must stay revoked")
	}

	a.Trigger(ctx, agent, "", "again", nil)
	if ok, _ := b.IsRevoked(ctx, agent, "jti-2"); !ok {
		t.Fatal("a new kill after restore must apply again")
	}
}
