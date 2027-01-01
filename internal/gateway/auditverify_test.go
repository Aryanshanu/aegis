package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Aryanshanu/aegis/internal/audit"
	"github.com/Aryanshanu/aegis/internal/config"
	"github.com/Aryanshanu/aegis/internal/models"
)

func TestAuditVerifyScopesAndAnchors(t *testing.T) {
	srv := newServer(t, func(c *config.Config) { c.AdminToken = testAdminToken })
	h := srv.Handler()
	tok := mint(t, srv, models.AgentIdentity{AgentID: "a", AllowedTools: []string{"http_get"}, AllowedTargets: []string{"*"}, MaxRisk: "medium"})
	for i := 0; i < 3; i++ {
		doIntercept(t, h, tok, models.ToolCallRequest{Tool: "http_get", Target: "x"})
	}
	get := func(path string) (int, audit.VerifyReport, string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, adminReq(http.MethodGet, path, testAdminToken, nil))
		var rep audit.VerifyReport
		_ = json.Unmarshal(rec.Body.Bytes(), &rep)
		return rec.Code, rep, rec.Body.String()
	}

	code, full, body := get("/v1/audit/verify")
	if code != http.StatusOK || !full.Valid || full.Checked != 3 || len(full.Chains) != 1 || full.Chains[0].ToPosition != 3 {
		t.Fatalf("full: %d %s", code, body)
	}
	head := full.Chains[0].HeadHash

	if code, rep, body := get("/v1/audit/verify?scope=window"); code != http.StatusOK || rep.Scope != audit.ScopeMemoryWindow || rep.Checked != 3 {
		t.Fatalf("window: %d %s", code, body)
	}
	if code, _, body := get("/v1/audit/verify?anchor=3:" + head); code != http.StatusOK {
		t.Fatalf("good anchor: %d %s", code, body)
	}
	wrong := strings.Repeat("ab", 32)
	if code, rep, body := get("/v1/audit/verify?anchor=3:" + wrong); code != http.StatusConflict || rep.Broken == nil || rep.Broken.Kind != audit.BreakCheckpoint {
		t.Fatalf("wrong anchor: %d %s", code, body)
	}
	for _, bad := range []string{"?scope=everything", "?anchor=x:" + head, "?anchor=3:short", "?anchor=0:" + head} {
		if code, _, body := get("/v1/audit/verify" + bad); code != http.StatusBadRequest {
			t.Errorf("%s: want 400, got %d %s", bad, code, body)
		}
	}
}

func TestAuditAnchorEndpoint(t *testing.T) {
	get := func(h http.Handler) (int, string) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, adminReq(http.MethodGet, "/v1/audit/anchor", testAdminToken, nil))
		return rec.Code, rec.Body.String()
	}
	t.Run("no key: 409", func(t *testing.T) {
		t.Setenv(audit.HMACKeyEnv, "")
		srv := newServer(t, func(c *config.Config) { c.AdminToken = testAdminToken })
		if code, body := get(srv.Handler()); code != http.StatusConflict {
			t.Fatalf("%d %s", code, body)
		}
	})
	t.Run("key set: signed head; admin only", func(t *testing.T) {
		const key = "gateway-test-audit-key-0123456789"
		t.Setenv(audit.HMACKeyEnv, key)
		srv := newServer(t, func(c *config.Config) { c.AdminToken = testAdminToken })
		h := srv.Handler()
		tok := mint(t, srv, models.AgentIdentity{AgentID: "a", AllowedTools: []string{"http_get"}, AllowedTargets: []string{"*"}, MaxRisk: "medium"})
		doIntercept(t, h, tok, models.ToolCallRequest{Tool: "http_get", Target: "x"})
		code, body := get(h)
		var a audit.SignedAnchor
		if err := json.Unmarshal([]byte(body), &a); err != nil || code != http.StatusOK {
			t.Fatalf("%d %s %v", code, body, err)
		}
		if err := audit.VerifyAnchorSignature([]byte(key), a); err != nil || a.Position != 1 {
			t.Fatalf("anchor: %+v %v", a, err)
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/v1/audit/anchor", nil)
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusOK {
			t.Fatal("anchor served without the admin token")
		}
	})
}
