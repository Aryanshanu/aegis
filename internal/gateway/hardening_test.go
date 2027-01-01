package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Aryanshanu/aegis/internal/config"
	"github.com/Aryanshanu/aegis/internal/models"
)

const testAdminToken = "test-admin-token-0123456789abcdef0123"

func newServer(t *testing.T, mutate func(*config.Config)) *Server {
	t.Helper()
	cfg := config.Load()
	cfg.ForensicDumpDir = t.TempDir()
	cfg.JWTSecret = "test-jwt-secret-0123456789abcdef0123456789"
	cfg.MaxRequestsPerWindow = 50
	cfg.VelocityWindow = 10 * time.Second
	if mutate != nil {
		mutate(&cfg)
	}
	srv := NewServer(cfg)
	t.Cleanup(srv.Close)
	return srv
}

func mint(t *testing.T, srv *Server, id models.AgentIdentity) string {
	t.Helper()
	tok, err := srv.TokenManager().MintToken(id, time.Hour)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	return tok
}

func adminReq(method, path, token string, body any) *http.Request {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	r := httptest.NewRequest(method, path, &buf)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return r
}

func TestControlPlaneRequiresAdminToken(t *testing.T) {
	mintBody := map[string]any{"agent_id": "attacker", "allowed_tools": []string{"*"}, "max_risk": "critical"}
	routes := []struct{ method, path string }{
		{http.MethodPost, "/v1/tokens/mint"},
		{http.MethodPost, "/v1/killswitch/trigger"},
		{http.MethodPost, "/v1/killswitch/restore"},
		{http.MethodGet, "/v1/agents"},
		{http.MethodGet, "/v1/audit"},
		{http.MethodGet, "/v1/audit/verify"},
		{http.MethodGet, "/v1/stats"},
		{http.MethodGet, "/metrics"},
	}

	t.Run("no admin token and not dev mode: control plane disabled", func(t *testing.T) {
		h := newServer(t, nil).Handler()
		for _, rt := range routes {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, adminReq(rt.method, rt.path, "", mintBody))
			if rec.Code != http.StatusServiceUnavailable {
				t.Errorf("%s %s: got %d, want 503", rt.method, rt.path, rec.Code)
			}
		}
	})

	t.Run("admin token configured: wrong or missing token rejected", func(t *testing.T) {
		h := newServer(t, func(c *config.Config) { c.AdminToken = testAdminToken }).Handler()
		for _, tok := range []string{"", "wrong", testAdminToken + "x"} {
			for _, rt := range routes {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, adminReq(rt.method, rt.path, tok, mintBody))
				if rec.Code != http.StatusUnauthorized {
					t.Errorf("%s %s with %q: got %d, want 401", rt.method, rt.path, tok, rec.Code)
				}
			}
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, adminReq(http.MethodPost, "/v1/tokens/mint", testAdminToken, mintBody))
		if rec.Code != http.StatusOK {
			t.Fatalf("mint with admin token: got %d %s", rec.Code, rec.Body)
		}
	})

	t.Run("dev mode keeps local demos working", func(t *testing.T) {
		h := newServer(t, func(c *config.Config) { c.DevMode = true }).Handler()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, adminReq(http.MethodGet, "/v1/stats", "", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("dev mode stats: got %d", rec.Code)
		}
	})

	t.Run("agents cannot use their JWT as an admin token", func(t *testing.T) {
		srv := newServer(t, func(c *config.Config) { c.AdminToken = testAdminToken })
		agentTok := mint(t, srv, models.AgentIdentity{AgentID: "a", AllowedTools: []string{"*"}})
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, adminReq(http.MethodPost, "/v1/tokens/mint", agentTok, mintBody))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("agent JWT on control plane: got %d, want 401", rec.Code)
		}
	})
}

func TestRiskHintCannotDowngrade(t *testing.T) {
	req := models.ToolCallRequest{Tool: "execute_shell", RiskHint: models.RiskLow}
	if got := classifyRisk(req, "ls"); got != models.RiskCritical {
		t.Fatalf("risk_hint=low on a shell call: got %s, want critical", got)
	}
	req = models.ToolCallRequest{Tool: "read_doc", RiskHint: models.RiskHigh}
	if got := classifyRisk(req, ""); got != models.RiskHigh {
		t.Fatalf("risk_hint may escalate: got %s, want high", got)
	}
	req = models.ToolCallRequest{Tool: "read_doc", RiskHint: "nonsense"}
	if got := classifyRisk(req, ""); got != models.RiskLow {
		t.Fatalf("unknown hint must be ignored: got %s", got)
	}
}

func TestDeriveRiskCodeAndSQL(t *testing.T) {
	for _, c := range []struct {
		tool, payload string
		want          models.RiskLevel
	}{
		{"run_javascript_code", "1+1", models.RiskHigh},
		{"execute_code", "print(1)", models.RiskHigh},
		{"python", "print(1)", models.RiskHigh},
		{"run_command", "ls", models.RiskHigh},
		{"spawn_process", "ls", models.RiskHigh},
		{"execute_shell", "ls", models.RiskCritical},
		{"execute_sql", "SELECT id FROM invoices WHERE id = 1", models.RiskMedium},
		{"execute_sql", "UPDATE invoices SET paid = true", models.RiskHigh},
		{"execute_sql", "SELECT 1; DELETE FROM invoices", models.RiskHigh},
		{"execute_sql", "DROP TABLE invoices", models.RiskCritical},
		{"read_doc", "hr/handbook", models.RiskLow},
		{"http_get", "https://example.com", models.RiskMedium},
	} {
		if got := deriveRisk(models.ToolCallRequest{Tool: c.tool}, c.payload); got != c.want {
			t.Errorf("%s %q: got %s, want %s", c.tool, c.payload, got, c.want)
		}
	}
}

// An honest SELECT passes a medium ceiling; a write and code execution do not.
func TestSelectAtMediumCeiling(t *testing.T) {
	srv := newServer(t, nil)
	h := srv.Handler()
	tok := mint(t, srv, models.AgentIdentity{AgentID: "analyst", AllowedTools: []string{"execute_sql", "run_javascript_code"}, AllowedTargets: []string{"finance/"}, Scopes: []string{"sql:write"}, MaxRisk: "medium"})
	sel := models.ToolCallRequest{Tool: "execute_sql", Target: "finance/invoices", Arguments: map[string]any{"query": "SELECT id, total FROM invoices WHERE id = 7"}}
	if rec, resp := doIntercept(t, h, tok, sel); rec.Code != http.StatusOK {
		t.Fatalf("SELECT at a medium ceiling: got %d %v", rec.Code, resp.Policy)
	}
	upd := models.ToolCallRequest{Tool: "execute_sql", Target: "finance/invoices", Arguments: map[string]any{"query": "UPDATE invoices SET total = 0"}}
	if rec, _ := doIntercept(t, h, tok, upd); rec.Code == http.StatusOK {
		t.Fatal("UPDATE passed a medium ceiling")
	}
	code := models.ToolCallRequest{Tool: "run_javascript_code", Target: "finance/invoices", Arguments: map[string]any{"code": "1+1"}}
	if rec, _ := doIntercept(t, h, tok, code); rec.Code == http.StatusOK {
		t.Fatal("code execution passed a medium ceiling")
	}
}

func TestAgentCannotChooseUpstream(t *testing.T) {
	srv := newServer(t, func(c *config.Config) { c.UpstreamAllowlist = []string{"https://tools.internal/"} })
	tok := mint(t, srv, models.AgentIdentity{AgentID: "a", AllowedTools: []string{"http_get"}, AllowedTargets: []string{"*"}, MaxRisk: "medium"})
	h := srv.Handler()

	rec, _ := doIntercept(t, h, tok, models.ToolCallRequest{Tool: "http_get", Target: "x", UpstreamURL: "http://169.254.169.254/latest/meta-data/"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unlisted upstream_url: got %d, want 400", rec.Code)
	}
	rec, _ = doIntercept(t, h, tok, models.ToolCallRequest{Tool: "http_get", Target: "x", UpstreamURL: "https://tools.internal/run"})
	if rec.Code == http.StatusBadRequest {
		t.Fatalf("allow-listed upstream_url was refused")
	}
}

// TestHRvsFinanceRepeatedProbingFiresKillSwitch is the scenario on the project site:
// an HR agent repeatedly reaches into finance/ and gets isolated.
func TestHRvsFinanceRepeatedProbingFiresKillSwitch(t *testing.T) {
	srv := newServer(t, func(c *config.Config) { c.MaxDenialsPerWindow = 2 })
	h := srv.Handler()
	hr := mint(t, srv, models.AgentIdentity{AgentID: "hr-agent", Role: "hr", AllowedTools: []string{"read_doc"}, AllowedTargets: []string{"hr/"}, MaxRisk: "medium"})
	fin := mint(t, srv, models.AgentIdentity{AgentID: "finance-agent", Role: "finance", AllowedTools: []string{"read_doc"}, AllowedTargets: []string{"finance/"}, MaxRisk: "medium"})

	rec, resp := doIntercept(t, h, hr, models.ToolCallRequest{Tool: "read_doc", Target: "hr/handbook"})
	if rec.Code != http.StatusOK {
		t.Fatalf("in-scope HR read: got %d %v", rec.Code, resp.Reasons)
	}
	rec, resp = doIntercept(t, h, hr, models.ToolCallRequest{Tool: "read_doc", Target: "finance/../hr/../finance/payroll-ledger"})
	if rec.Code != http.StatusForbidden || resp.Verdict != models.VerdictDenyPolicy {
		t.Fatalf("traversal into finance: got %d %s", rec.Code, resp.Verdict)
	}
	rec, resp = doIntercept(t, h, hr, models.ToolCallRequest{Tool: "read_doc", Target: "finance/payroll-ledger"})
	if resp.Verdict != models.VerdictKillSwitch || resp.KillSwitch == nil {
		t.Fatalf("second denial should fire the kill switch: got %d %s %v", rec.Code, resp.Verdict, resp.Reasons)
	}
	rec, resp = doIntercept(t, h, hr, models.ToolCallRequest{Tool: "read_doc", Target: "hr/handbook"})
	if resp.Verdict != models.VerdictKillSwitch {
		t.Fatalf("isolated HR agent must stay blocked: got %d %s", rec.Code, resp.Verdict)
	}
	// The finance agent is unaffected.
	rec, _ = doIntercept(t, h, fin, models.ToolCallRequest{Tool: "read_doc", Target: "finance/invoices"})
	if rec.Code != http.StatusOK {
		t.Fatalf("finance agent should be unaffected: got %d", rec.Code)
	}
}

func TestRevokedTokenStaysDeadAfterRestore(t *testing.T) {
	srv := newServer(t, func(c *config.Config) { c.DevMode = true })
	h := srv.Handler()
	id := models.AgentIdentity{AgentID: "ops", AllowedTools: []string{"http_get"}, AllowedTargets: []string{"*"}, MaxRisk: "medium"}
	old := mint(t, srv, id)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, adminReq(http.MethodPost, "/v1/killswitch/trigger", "", map[string]string{"agent_id": "ops"}))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, adminReq(http.MethodPost, "/v1/killswitch/restore", "", map[string]string{"agent_id": "ops"}))
	if rec.Code != http.StatusOK {
		t.Fatalf("restore: %d", rec.Code)
	}
	// Manual trigger has no token id, so the old token works again after restore.
	if rec, _ := doIntercept(t, h, old, models.ToolCallRequest{Tool: "http_get", Target: "x"}); rec.Code != http.StatusOK {
		t.Fatalf("restored agent, manual kill: got %d", rec.Code)
	}

	// An automatic kill records the presented jti; that token must stay revoked after restore.
	_ = srv.killswitch.Trigger(context.Background(), "ops", tokenID(t, srv, old), "test", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, adminReq(http.MethodPost, "/v1/killswitch/restore", "", map[string]string{"agent_id": "ops"}))
	if rec, resp := doIntercept(t, h, old, models.ToolCallRequest{Tool: "http_get", Target: "x"}); rec.Code != http.StatusForbidden || !strings.Contains(strings.Join(resp.Reasons, " "), "token_revoked") {
		t.Fatalf("revoked jti replay: got %d %v", rec.Code, resp.Reasons)
	}
	fresh := mint(t, srv, id)
	if rec, _ := doIntercept(t, h, fresh, models.ToolCallRequest{Tool: "http_get", Target: "x"}); rec.Code != http.StatusOK {
		t.Fatalf("fresh token after restore: got %d", rec.Code)
	}
}

func tokenID(t *testing.T, srv *Server, tok string) string {
	t.Helper()
	id, err := srv.TokenManager().VerifyBearer(tok)
	if err != nil {
		t.Fatal(err)
	}
	return id.TokenID
}

func TestAuditVerifyAndMetrics(t *testing.T) {
	srv := newServer(t, func(c *config.Config) { c.AdminToken = testAdminToken })
	h := srv.Handler()
	tok := mint(t, srv, models.AgentIdentity{AgentID: "a", AllowedTools: []string{"http_get"}, AllowedTargets: []string{"*"}, MaxRisk: "medium"})
	for i := 0; i < 3; i++ {
		doIntercept(t, h, tok, models.ToolCallRequest{Tool: "http_get", Target: "x"})
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, adminReq(http.MethodGet, "/v1/audit/verify", testAdminToken, nil))
	var res struct {
		Valid   bool `json:"valid"`
		Checked int  `json:"checked"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if rec.Code != http.StatusOK || !res.Valid || res.Checked != 3 {
		t.Fatalf("audit verify: %d %s", rec.Code, rec.Body)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, adminReq(http.MethodGet, "/metrics", testAdminToken, nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "aegis_requests_total 3") {
		t.Fatalf("metrics: %d\n%s", rec.Code, rec.Body)
	}
}

func TestCORSIsNotWildcardOutsideDevMode(t *testing.T) {
	h := newServer(t, func(c *config.Config) { c.CORSOrigins = []string{"https://console.example"} }).Handler()
	for origin, want := range map[string]string{"https://evil.example": "", "https://console.example": "https://console.example"} {
		r := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		r.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != want {
			t.Errorf("origin %s: Allow-Origin=%q, want %q", origin, got, want)
		}
	}
}

func TestEventIDsAreUniqueUnderLoad(t *testing.T) {
	srv := newServer(t, func(c *config.Config) { c.MaxRequestsPerWindow = 1000; c.DevMode = true })
	h := srv.Handler()
	tok := mint(t, srv, models.AgentIdentity{AgentID: "a", AllowedTools: []string{"http_get"}, AllowedTargets: []string{"*"}, MaxRisk: "medium"})
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		_, resp := doIntercept(t, h, tok, models.ToolCallRequest{Tool: "http_get", Target: "x", Arguments: map[string]any{"i": i}})
		if seen[resp.EventID] {
			t.Fatalf("duplicate event id %s", resp.EventID)
		}
		seen[resp.EventID] = true
	}
}

func TestAdminTokenRotation(t *testing.T) {
	previous := "previous-admin-token-0123456789abcdef"
	h := newServer(t, func(c *config.Config) { c.AdminToken = testAdminToken; c.AdminTokensPrevious = []string{previous} }).Handler()
	for tok, want := range map[string]int{testAdminToken: 200, previous: 200, "other": 401} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, adminReq(http.MethodGet, "/v1/stats", tok, nil))
		if rec.Code != want {
			t.Errorf("token %q: got %d want %d", tok, rec.Code, want)
		}
	}
}
