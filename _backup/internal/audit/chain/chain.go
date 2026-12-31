// Package chain computes and verifies the SHA-256 hash chain that makes the Aegis
// audit trail tamper-evident. It has no storage dependencies so it can be used by
// the gateway, offline verification tools, and tests alike.
package chain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Aryanshanu/aegis/internal/models"
)

// Genesis is the PrevHash of the first record in a chain.
const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// Normalize puts the fields that a storage round-trip can change into canonical form:
// UTC timestamps at microsecond precision (PostgreSQL TIMESTAMPTZ resolution) and
// non-nil slices. Seal calls it, so stored and re-read events hash identically.
func Normalize(ev models.AuditEvent) models.AuditEvent {
	ev.Timestamp = ev.Timestamp.UTC().Truncate(time.Microsecond)
	if ev.Reasons == nil {
		ev.Reasons = []string{}
	}
	if ev.CouncilVotes == nil {
		ev.CouncilVotes = []models.CouncilVote{}
	}
	return ev
}

// RecordHash hashes every field of the event except RecordHash itself, so changing
// any recorded fact (target, reasons, risk, votes, payload hash, ...) breaks the chain.
func RecordHash(ev models.AuditEvent) string {
	ev = Normalize(ev)
	ev.RecordHash = ""
	canonical, err := json.Marshal(ev)
	if err != nil {
		// AuditEvent contains only JSON-safe types; this cannot happen in practice.
		canonical = []byte(fmt.Sprintf("%+v", ev))
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

// Seal links ev to prev and returns it with PrevHash and RecordHash set.
func Seal(ev models.AuditEvent, prev string) models.AuditEvent {
	ev = Normalize(ev)
	ev.PrevHash = prev
	ev.RecordHash = RecordHash(ev)
	return ev
}

// Result reports the outcome of verifying a sequence of audit events.
type Result struct {
	Valid        bool   `json:"valid"`
	Checked      int    `json:"checked"`
	BrokenAt     int    `json:"broken_at,omitempty"` // index of the first bad record, -1 if none
	BrokenID     string `json:"broken_event_id,omitempty"`
	Problem      string `json:"problem,omitempty"`
	HeadHash     string `json:"head_hash,omitempty"`
	WindowPrefix string `json:"window_starts_after,omitempty"` // PrevHash of the first record checked
}

// Verify checks events in chronological order (oldest first). Each record's hash must
// match its contents and each PrevHash must equal the previous RecordHash. The first
// record's PrevHash is accepted as given, so a window cut from the middle of a longer
// chain can be verified on its own.
func Verify(events []models.AuditEvent) Result {
	res := Result{Valid: true, BrokenAt: -1}
	if len(events) == 0 {
		return res
	}
	res.WindowPrefix = events[0].PrevHash
	for i, ev := range events {
		res.Checked = i + 1
		if i > 0 && ev.PrevHash != events[i-1].RecordHash {
			return broken(res, i, ev.EventID, "prev_hash does not match the preceding record_hash (record removed or reordered)")
		}
		if RecordHash(ev) != ev.RecordHash {
			return broken(res, i, ev.EventID, "record_hash does not match the record contents (record modified)")
		}
		res.HeadHash = ev.RecordHash
	}
	return res
}

func broken(res Result, i int, id, problem string) Result {
	res.Valid = false
	res.BrokenAt = i
	res.BrokenID = id
	res.Problem = problem
	res.HeadHash = ""
	return res
}
