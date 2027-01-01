package audit

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Aryanshanu/aegis/internal/audit/chain"
	"github.com/Aryanshanu/aegis/internal/models"
)

const testKey = "test-audit-hmac-key-0123456789abcdef"

func keyedLedger(t *testing.T, key string, n int) *Logger {
	t.Helper()
	t.Setenv(HMACKeyEnv, key)
	return memLedger(t, n)
}

// rewriteUnkeyed is what an attacker without the key can do to a whole ledger: change a
// fact, then recompute every link from genesis with the public, unkeyed algorithm.
func rewriteUnkeyed(l *Logger) {
	l.mu.Lock()
	defer l.mu.Unlock()
	prev := chain.Genesis
	for i := range l.events {
		ev := l.events[i]
		if i == 1 {
			ev.Verdict, ev.Target = models.VerdictAllow, "finance/forged"
		}
		ev.RecordHash = ""
		ev = chain.Seal(ev, prev)
		l.events[i] = ev
		prev = ev.RecordHash
	}
	l.lastHash, l.root = prev, l.events[0].RecordHash
}

func TestKeyedChainVerifies(t *testing.T) {
	l := keyedLedger(t, testKey, 5)
	if !l.Keyed() {
		t.Fatal("key not picked up")
	}
	if rep := mustVerify(t, l); !rep.Valid || rep.Checked != 5 {
		t.Fatalf("keyed chain: %+v", rep)
	}
	if r := l.Verify(); !r.Valid {
		t.Fatalf("Verify: %+v", r)
	}
}

func TestFullRewriteFailsWithKeyButPassesWithout(t *testing.T) {
	// Without a key the documented limit holds: a consistent rewrite is not detected.
	u := memLedger(t, 5)
	rewriteUnkeyed(u)
	if rep := mustVerify(t, u); !rep.Valid {
		t.Fatalf("unkeyed chains cannot detect a consistent rewrite; got %+v", rep)
	}
	// With a key the same rewrite fails at the first record.
	k := keyedLedger(t, testKey, 5)
	rewriteUnkeyed(k)
	rep := mustVerify(t, k)
	wantBreak(t, rep, BreakModified, 1)
	if !strings.Contains(rep.Broken.Problem, "HMAC") {
		t.Fatalf("problem should mention the key: %q", rep.Broken.Problem)
	}
	if r := k.Verify(); r.Valid {
		t.Fatal("Verify() accepted a rewrite")
	}
}

func TestKeyedEditsAndWrongKey(t *testing.T) {
	l := keyedLedger(t, testKey, 5)
	l.mu.Lock()
	l.events[2].Target = "finance/x" // edit without rehash
	l.mu.Unlock()
	wantBreak(t, mustVerify(t, l), BreakModified, 3)

	// A gateway restarted with a different key cannot verify the old records.
	l2 := keyedLedger(t, testKey, 4)
	l2.mu.Lock()
	l2.key = []byte("a-different-key-0123456789")
	l2.mu.Unlock()
	wantBreak(t, mustVerify(t, l2), BreakModified, 1)

	// Guessing the record MAC with a wrong key on edit-and-rehash also fails.
	l3 := keyedLedger(t, testKey, 4)
	l3.mu.Lock()
	ev := l3.events[1]
	ev.Target = "finance/y"
	ev = chain.SealKey(ev, l3.events[0].RecordHash, []byte("attacker-guess-0123456789"))
	l3.events[1] = ev
	l3.mu.Unlock()
	wantBreak(t, mustVerify(t, l3), BreakModified, 2)
}

func TestShortKeyIsIgnored(t *testing.T) {
	l := keyedLedger(t, "short", 2)
	if l.Keyed() {
		t.Fatal("a key under the minimum length must not be used")
	}
	if _, err := l.ExportAnchor(); err == nil {
		t.Fatal("anchor export needs a key")
	}
}

func TestSignedAnchorRoundTripAndTamper(t *testing.T) {
	l := keyedLedger(t, testKey, 4)
	a, err := l.ExportAnchor()
	if err != nil {
		t.Fatal(err)
	}
	if a.Position != 4 || a.Hash != l.events[3].RecordHash || a.Root != l.events[0].RecordHash {
		t.Fatalf("anchor: %+v", a)
	}
	key := []byte(testKey)
	if err := VerifyAnchorSignature(key, a); err != nil {
		t.Fatalf("good anchor: %v", err)
	}
	if rep := mustVerify(t, l, a.AsAnchor()); !rep.Valid || rep.Chains[0].References < 2 {
		t.Fatalf("anchor against its chain: %+v", rep)
	}

	for name, mut := range map[string]func(*SignedAnchor){
		"position":  func(x *SignedAnchor) { x.Position-- },
		"hash":      func(x *SignedAnchor) { x.Hash = strings.Repeat("a", 64) },
		"root":      func(x *SignedAnchor) { x.Root = strings.Repeat("b", 64) },
		"timestamp": func(x *SignedAnchor) { x.Timestamp = time.Now().Add(time.Hour).UTC().Format(time.RFC3339) },
		"mac":       func(x *SignedAnchor) { x.MAC = strings.Repeat("0", 64) },
		"macjunk":   func(x *SignedAnchor) { x.MAC = "zz" },
		"version":   func(x *SignedAnchor) { x.Version = 2 },
	} {
		b := a
		mut(&b)
		if err := VerifyAnchorSignature(key, b); err == nil {
			t.Errorf("%s: tampered anchor accepted", name)
		}
	}
	if err := VerifyAnchorSignature([]byte("another-key-0123456789"), a); err == nil {
		t.Error("anchor accepted under another key")
	}
	if err := VerifyAnchorSignature(nil, a); err == nil {
		t.Error("anchor accepted with no key")
	}
}

func TestAnchorCatchesTruncationAndHistoryReplacement(t *testing.T) {
	l := keyedLedger(t, testKey, 6)
	a, err := l.ExportAnchor()
	if err != nil {
		t.Fatal(err)
	}
	// Append more, then the operator checks the old anchor: still in the chain.
	for i := 0; i < 3; i++ {
		l.Record(context.Background(), models.AuditEvent{EventID: fmt.Sprintf("late%d", i), Timestamp: time.Now()}, "")
	}
	if rep := mustVerify(t, l, a.AsAnchor()); !rep.Valid {
		t.Fatalf("later chain must still contain the anchor: %+v", rep)
	}
	// Someone with database and gateway-process access but not the key drops the tail back
	// before the anchor: the window no longer reaches the gateway's head.
	l.mu.Lock()
	l.events = l.events[:3]
	l.mu.Unlock()
	if rep := mustVerify(t, l, a.AsAnchor()); rep.Valid {
		t.Fatal("truncation passed")
	}

	// A history replaced by an anchor-aware forger who holds the key would still verify the
	// chain, but an anchor taken before the forgery names the old record.
	k := keyedLedger(t, testKey, 5)
	old, _ := k.ExportAnchor()
	k.mu.Lock()
	prev := chain.Genesis
	for i := range k.events {
		ev := k.events[i]
		if i == 2 {
			ev.Target = "finance/forged"
		}
		ev = chain.SealKey(ev, prev, k.key)
		k.events[i], prev = ev, ev.RecordHash
	}
	k.lastHash, k.root = prev, k.events[0].RecordHash
	k.mu.Unlock()
	rep := mustVerify(t, k)
	if !rep.Valid {
		t.Fatalf("a rewrite by a key holder verifies on its own (the limit): %+v", rep)
	}
	rep = mustVerify(t, k, old.AsAnchor())
	wantBreak(t, rep, BreakCheckpoint, 5)
}

func TestCheckKeyEnv(t *testing.T) {
	t.Setenv(HMACKeyEnv, "")
	if err := CheckKeyEnv(); err != nil {
		t.Fatalf("unset key must be allowed: %v", err)
	}
	t.Setenv(HMACKeyEnv, "short-key")
	err := CheckKeyEnv()
	if err == nil {
		t.Fatal("a key shorter than the minimum must be refused")
	}
	if strings.Contains(err.Error(), "short-key") {
		t.Fatal("error leaked the key value")
	}
	t.Setenv(HMACKeyEnv, "0123456789abcdef")
	if err := CheckKeyEnv(); err != nil {
		t.Fatalf("a long enough key must pass: %v", err)
	}
}
