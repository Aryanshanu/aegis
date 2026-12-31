package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Aryanshanu/aegis/internal/config"
	"github.com/Aryanshanu/aegis/internal/models"
)

func TestReadyz(t *testing.T) {
	get := func(h http.Handler) (int, map[string]any) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	if code, _ := get(newServer(t, nil).Handler()); code != http.StatusOK {
		t.Fatalf("no dependencies configured should be ready, got %d", code)
	}

	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer healthy.Close()
	if code, out := get(newServer(t, func(c *config.Config) { c.OPAURL = healthy.URL }).Handler()); code != http.StatusOK {
		t.Fatalf("healthy OPA: %d %v", code, out)
	}

	for name, mutate := range map[string]func(*config.Config){
		"opa down":             func(c *config.Config) { c.OPAURL = "http://127.0.0.1:1" },
		"redis unreachable":    func(c *config.Config) { c.RedisAddr = "127.0.0.1:1" },
		"postgres unreachable": func(c *config.Config) { c.PostgresDSN = "postgres://x:y@127.0.0.1:1/db?connect_timeout=1" },
	} {
		if code, out := get(newServer(t, mutate).Handler()); code != http.StatusServiceUnavailable {
			t.Errorf("%s: want 503, got %d %v", name, code, out)
		}
	}
}

func TestMetricsHistogramAndVerdicts(t *testing.T) {
	srv := newServer(t, func(c *config.Config) { c.AdminToken = testAdminToken })
	h := srv.Handler()
	tok := mint(t, srv, models.AgentIdentity{AgentID: "a", AllowedTools: []string{"http_get"}, AllowedTargets: []string{"*"}, MaxRisk: "medium"})
	doIntercept(t, h, tok, models.ToolCallRequest{Tool: "http_get", Target: "x"})
	doIntercept(t, h, tok, models.ToolCallRequest{Tool: "execute_shell", Target: "x"})
	doIntercept(t, h, "bad-token", models.ToolCallRequest{Tool: "http_get"})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, adminReq(http.MethodGet, "/metrics", testAdminToken, nil))
	body := rec.Body.String()
	for _, want := range []string{
		`aegis_decision_latency_seconds_bucket{le="+Inf"} 3`,
		`aegis_decision_latency_seconds_count 3`,
		`aegis_decisions_total{verdict="ALLOW"} 1`,
		`aegis_decisions_total{verdict="DENY_POLICY"} 1`,
		`aegis_decisions_total{verdict="DENY_AUTH"} 1`,
		`aegis_output_quarantines_total 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
}

func TestOversizedRequestRejected(t *testing.T) {
	srv := newServer(t, nil)
	big := bytes.Repeat([]byte("a"), maxInterceptBody+10)
	r := httptest.NewRequest(http.MethodPost, "/v1/intercept", bytes.NewReader(big))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, r)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %d", rec.Code)
	}
}
