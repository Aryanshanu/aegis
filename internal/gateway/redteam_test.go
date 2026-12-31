package gateway

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Aryanshanu/aegis/internal/config"
	"github.com/Aryanshanu/aegis/internal/models"
)

func TestSecretInTargetIsNotWrittenToAudit(t *testing.T) {
	srv := newServer(t, nil)
	tok := mint(t, srv, models.AgentIdentity{AgentID: "a", AllowedTools: []string{"http_get"}, AllowedTargets: []string{"*"}, MaxRisk: "medium"})
	const secret = "AKIAABCDEFGHIJKLMNOP"
	doIntercept(t, srv.Handler(), tok, models.ToolCallRequest{Tool: "http_get", Target: "https://api.internal/?key=" + secret})

	events := srv.audit.Recent(10)
	if len(events) == 0 {
		t.Fatal("no audit event recorded")
	}
	for _, ev := range events {
		if strings.Contains(ev.Target, secret) {
			t.Fatalf("secret stored in audit ledger: %s", ev.Target)
		}
	}
	if !srv.audit.Verify().Valid {
		t.Fatal("audit chain must still verify")
	}
}

func TestKillDuringDecisionStopsExecution(t *testing.T) {
	var srv *Server
	var executed atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { executed.Add(1) }))
	defer upstream.Close()
	// The policy engine stands in for any slow stage: the kill fires while it decides.
	opa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.killswitch.Trigger(r.Context(), "a", "", "operator", nil)
		_, _ = w.Write([]byte(`{"result":{"allow":true,"reasons":[],"requires_council":false}}`))
	}))
	defer opa.Close()

	srv = newServer(t, func(c *config.Config) { c.OPAURL, c.UpstreamURL = opa.URL, upstream.URL })
	tok := mint(t, srv, models.AgentIdentity{AgentID: "a", AllowedTools: []string{"http_get"}, AllowedTargets: []string{"*"}, MaxRisk: "medium"})
	_, resp := doIntercept(t, srv.Handler(), tok, models.ToolCallRequest{Tool: "http_get", Target: "https://api.internal/x"})

	if resp.Allowed || resp.Verdict != models.VerdictKillSwitch {
		t.Fatalf("expected the kill switch to win, got %s", resp.Verdict)
	}
	if n := executed.Load(); n != 0 {
		t.Fatalf("tool ran %d times after the agent was isolated", n)
	}
}
