package killswitch

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Aryanshanu/aegis/internal/models"
	"github.com/redis/go-redis/v9"
)

const PubSubChannel = "aegis:killswitch:events"

type revocationRecord struct {
	Reason    string
	RevokedAt time.Time
	DumpID    string
	// shared is true once Redis holds the revocation, so another replica can lift it.
	shared bool
}

func revokedKey(agentID string) string  { return "aegis:revoked:" + agentID }
func restoredKey(agentID string) string { return "aegis:restored:" + agentID }

// Manager performs sub-50ms agent credential revocation, isolation signaling, and forensic dumps.
type Manager struct {
	dumpDir string
	rdb     *redis.Client
	mu      sync.RWMutex
	revoked map[string]revocationRecord
	jtis    map[string]revocationRecord
}

// NewManager creates a KillSwitch Manager.
func NewManager(dumpDir string, rdb *redis.Client) *Manager {
	if dumpDir == "" {
		dumpDir = "forensics"
	}
	return &Manager{
		dumpDir: dumpDir,
		rdb:     rdb,
		revoked: make(map[string]revocationRecord),
		jtis:    make(map[string]revocationRecord),
	}
}

// IsRevoked reports whether an agent, or the specific JWT (by jti) it presented, has been isolated.
// A revoked jti stays revoked after the agent is restored, so a token that was
// in use when the kill switch fired can never be replayed; restored agents need a fresh token.
func (m *Manager) IsRevoked(ctx context.Context, agentID, tokenID string) (bool, string) {
	m.mu.RLock()
	rec, ok := m.revoked[agentID]
	jrec, jok := m.jtis[tokenID]
	m.mu.RUnlock()
	if tokenID != "" && jok {
		return true, "token_revoked: " + jrec.Reason
	}
	if ok && (m.rdb == nil || !rec.shared) {
		return true, rec.Reason
	}

	if m.rdb != nil {
		keys := []string{revokedKey(agentID), restoredKey(agentID)}
		if tokenID != "" {
			keys = append(keys, fmt.Sprintf("aegis:revoked_jti:%s", tokenID))
		}
		vals, err := m.rdb.MGet(ctx, keys...).Result()
		if err != nil {
			// Another replica may have isolated this agent and we cannot tell: fail closed.
			slog.Error("killswitch: revocation state unavailable, denying", "agent_id", agentID, "err", err)
			return true, "revocation_state_unavailable"
		}
		if v, found := vals[0].(string); found && v != "" {
			return true, v
		}
		if len(vals) > 2 {
			if v, found := vals[2].(string); found && v != "" {
				return true, "token_revoked: " + v
			}
		}
		if ok {
			// Lift the local record only on an explicit restore, never merely because
			// the revocation key is gone (a flushed Redis must not free an agent).
			if vals[1] == nil {
				return true, rec.Reason
			}
			m.mu.Lock()
			if cur, still := m.revoked[agentID]; still && cur.DumpID == rec.DumpID {
				delete(m.revoked, agentID)
			}
			m.mu.Unlock()
		}
	}
	return false, ""
}

// Trigger instantly revokes an agent's credentials, broadcasts isolation, and dumps forensic state.
func (m *Manager) Trigger(ctx context.Context, agentID, tokenID, reason string, snapshot map[string]any) models.KillSwitchEvent {
	start := time.Now()
	dumpID := fmt.Sprintf("ks-%s-%d", SafeFileName(agentID), start.UnixNano())

	// 1. Immediate in-memory revocation (<1ms)
	m.mu.Lock()
	rec := revocationRecord{
		Reason:    reason,
		RevokedAt: start,
		DumpID:    dumpID,
	}
	m.revoked[agentID] = rec
	if tokenID != "" {
		m.jtis[tokenID] = rec
	}
	m.mu.Unlock()

	// 2. Persist revocation & broadcast isolation signal to standalone killswitch daemons via Redis
	if m.rdb != nil {
		pipe := m.rdb.TxPipeline()
		pipe.Del(ctx, restoredKey(agentID))
		pipe.Set(ctx, revokedKey(agentID), reason, 0)
		if _, err := pipe.Exec(ctx); err != nil {
			slog.Error("killswitch: could not share revocation with other replicas", "agent_id", agentID, "err", err)
		} else {
			m.mu.Lock()
			if cur, ok := m.revoked[agentID]; ok && cur.DumpID == dumpID {
				cur.shared = true
				m.revoked[agentID] = cur
			}
			m.mu.Unlock()
		}
		if tokenID != "" {
			_ = m.rdb.Set(ctx, fmt.Sprintf("aegis:revoked_jti:%s", tokenID), reason, 0).Err()
		}
	}

	// 3. Write forensic dump to disk asynchronously or synchronously (fast local write)
	dumpPath := filepath.Join(m.dumpDir, dumpID+".json")
	event := models.KillSwitchEvent{
		DumpID:       dumpID,
		AgentID:      agentID,
		Reason:       reason,
		TriggeredAt:  start,
		RevokedToken: tokenID,
		DumpPath:     dumpPath,
		Snapshot:     snapshot,
	}

	_ = os.MkdirAll(m.dumpDir, 0o700)
	if payload, err := json.MarshalIndent(event, "", "  "); err == nil {
		_ = os.WriteFile(dumpPath, payload, 0o600)
	}

	if m.rdb != nil {
		if raw, err := json.Marshal(event); err == nil {
			_ = m.rdb.Publish(ctx, PubSubChannel, string(raw)).Err()
		}
	}

	event.LatencyMs = float64(time.Since(start).Microseconds()) / 1000.0
	return event
}

// SafeFileName reduces an agent ID to characters that are safe in a file name, so an
// ID such as "../../etc/x" can never place a forensic file outside the dump directory.
func SafeFileName(id string) string {
	b := []byte(id)
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			b[i] = '_'
		}
	}
	if len(b) == 0 {
		return "unknown"
	}
	if len(b) > 64 {
		b = b[:64]
	}
	return string(b)
}

// Restore lifts isolation on an agent after manual security review.
func (m *Manager) Restore(ctx context.Context, agentID string) {
	m.mu.Lock()
	delete(m.revoked, agentID)
	m.mu.Unlock()

	if m.rdb != nil {
		pipe := m.rdb.TxPipeline()
		pipe.Set(ctx, restoredKey(agentID), "1", 0)
		pipe.Del(ctx, revokedKey(agentID))
		if _, err := pipe.Exec(ctx); err != nil {
			slog.Error("killswitch: could not share restore with other replicas", "agent_id", agentID, "err", err)
		}
	}
}

// RevokedAgents returns a snapshot of currently isolated agents.
func (m *Manager) RevokedAgents() map[string]revocationRecord {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make(map[string]revocationRecord, len(m.revoked))
	for k, v := range m.revoked {
		out[k] = v
	}
	return out
}
