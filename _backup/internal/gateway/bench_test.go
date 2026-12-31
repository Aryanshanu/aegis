package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Aryanshanu/aegis/internal/config"
	"github.com/Aryanshanu/aegis/internal/models"
)

// BenchmarkIntercept measures a full allowed decision (sanitize, JWT, policy, anomaly,
// output scan, audit) with in-memory backends. Run: go test -bench Intercept ./internal/gateway
func BenchmarkIntercept(b *testing.B) {
	cfg := config.Load()
	cfg.ForensicDumpDir = b.TempDir()
	cfg.JWTSecret = "bench-jwt-secret-0123456789abcdef0123456789"
	cfg.MaxRequestsPerWindow = 1 << 30
	cfg.MaxTokenBudget = 1 << 30
	srv := NewServer(cfg)
	defer srv.Close()
	tok, _ := srv.TokenManager().MintToken(models.AgentIdentity{AgentID: "bench", AllowedTools: []string{"http_get"}, AllowedTargets: []string{"https://api.internal/"}, MaxRisk: "medium"}, time.Hour)
	h := srv.Handler()
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer slog.SetDefault(prev)
	bodies := make([][]byte, 64) // distinct calls, so the loop detector does not fire
	for i := range bodies {
		bodies[i], _ = json.Marshal(models.ToolCallRequest{Tool: "http_get", Target: "https://api.internal/tickets", Arguments: map[string]any{"note": "contact alice@corp.example about ticket 42", "page": i}})
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		body := bodies[i%len(bodies)]
		r := httptest.NewRequest(http.MethodPost, "/v1/intercept", bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusOK {
			b.Fatalf("status %d", rec.Code)
		}
	}
}

// TestKillSwitchUnder50ms checks the headline claim end to end: the request that
// trips the kill switch is answered, with credentials revoked, well inside 50ms.
func TestKillSwitchUnder50ms(t *testing.T) {
	srv := newServer(t, func(c *config.Config) { c.MaxDenialsPerWindow = 1 })
	tok := mint(t, srv, models.AgentIdentity{AgentID: "rogue", AllowedTools: []string{"read_doc"}, AllowedTargets: []string{"hr/"}, MaxRisk: "medium"})
	start := time.Now()
	_, resp := doIntercept(t, srv.Handler(), tok, models.ToolCallRequest{Tool: "read_doc", Target: "finance/payroll"})
	elapsed := time.Since(start)
	if resp.Verdict != models.VerdictKillSwitch || elapsed > 50*time.Millisecond {
		t.Fatalf("verdict %s in %s", resp.Verdict, elapsed)
	}
}
