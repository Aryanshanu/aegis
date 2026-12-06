package killswitch

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/aegis-ai/aegis/internal/models"
	"github.com/redis/go-redis/v9"
)

const PubSubChannel = "aegis:killswitch:events"

type revocationRecord struct {
	Reason    string
	RevokedAt time.Time
	DumpID    string
}

// Manager performs sub-50ms agent credential revocation, isolation signaling, and forensic dumps.
type Manager struct {
	dumpDir string
	rdb     *redis.Client
	mu      sync.RWMutex
	revoked map[string]revocationRecord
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
	}
}

// IsRevoked reports whether an agent (or its specific JWT ID) has been isolated.
func (m *Manager) IsRevoked(ctx context.Context, agentID string) (bool, string) {
	m.mu.RLock()
	rec, ok := m.revoked[agentID]
	m.mu.RUnlock()
	if ok {
		return true, rec.Reason
	}

	if m.rdb != nil {
		if val, err := m.rdb.Get(ctx, fmt.Sprintf("aegis:revoked:%s", agentID)).Result(); err == nil && val != "" {
			return true, val
		}
	}
	return false, ""
}

// Trigger instantly revokes an agent's credentials, broadcasts isolation, and dumps forensic state.
func (m *Manager) Trigger(ctx context.Context, agentID, tokenID, reason string, snapshot map[string]any) models.KillSwitchEvent {
	start := time.Now()
	dumpID := fmt.Sprintf("ks-%s-%d", agentID, start.UnixNano())

	// 1. Immediate in-memory revocation (<1ms)
	m.mu.Lock()
	m.revoked[agentID] = revocationRecord{
		Reason:    reason,
		RevokedAt: start,
		DumpID:    dumpID,
	}
	m.mu.Unlock()

	// 2. Persist revocation & broadcast isolation signal to standalone killswitch daemons via Redis
	if m.rdb != nil {
		_ = m.rdb.Set(ctx, fmt.Sprintf("aegis:revoked:%s", agentID), reason, 24*time.Hour).Err()
		if tokenID != "" {
			_ = m.rdb.Set(ctx, fmt.Sprintf("aegis:revoked_jti:%s", tokenID), reason, 24*time.Hour).Err()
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

	_ = os.MkdirAll(m.dumpDir, 0o755)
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

// Restore lifts isolation on an agent after manual security review.
func (m *Manager) Restore(ctx context.Context, agentID string) {
	m.mu.Lock()
	delete(m.revoked, agentID)
	m.mu.Unlock()

	if m.rdb != nil {
		_ = m.rdb.Del(ctx, fmt.Sprintf("aegis:revoked:%s", agentID)).Err()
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
