package aegis_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Aryanshanu/aegis/internal/config"
	"github.com/Aryanshanu/aegis/internal/gateway"
	"github.com/Aryanshanu/aegis/pkg/aegis"
)

// This test lives in package aegis_test and only uses the public SDK names, the way an
// external module would (it never names an internal type).
func TestSDKAgainstRealGateway(t *testing.T) {
	cfg := config.Load()
	cfg.ForensicDumpDir = t.TempDir()
	cfg.JWTSecret = "sdk-test-jwt-secret-0123456789abcdef0123"
	cfg.AdminToken = "sdk-test-admin-token-0123456789abcdef01"
	srv := gateway.NewServer(cfg)
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	ctx := context.Background()

	if _, err := aegis.NewAdminClient(ts.URL, "wrong").MintToken(ctx, aegis.AgentIdentity{AgentID: "x"}, time.Hour); err == nil {
		t.Fatal("wrong admin token must fail")
	}
	admin := aegis.NewAdminClient(ts.URL, cfg.AdminToken)
	tok, err := admin.MintToken(ctx, aegis.AgentIdentity{AgentID: "hr-agent", AllowedTools: []string{"read_doc"}, AllowedTargets: []string{"hr/"}, MaxRisk: "medium"}, time.Hour)
	if err != nil || tok == "" {
		t.Fatalf("mint: %v", err)
	}

	agent := aegis.NewClient(ts.URL, tok)
	resp, err := agent.Execute(ctx, aegis.ToolCallRequest{Tool: "read_doc", Target: "hr/handbook"})
	if err != nil || resp.Verdict != aegis.VerdictAllow {
		t.Fatalf("allowed call: %v %+v", err, resp)
	}
	resp, err = agent.Execute(ctx, aegis.ToolCallRequest{Tool: "read_doc", Target: "finance/payroll"})
	var blocked *aegis.BlockedError
	if !errors.Is(err, aegis.ErrBlocked) || !errors.As(err, &blocked) || resp.Verdict != aegis.VerdictDenyPolicy {
		t.Fatalf("cross-team call should be blocked: %v %+v", err, resp)
	}

	if _, err := admin.Kill(ctx, "hr-agent", "test"); err != nil {
		t.Fatal(err)
	}
	if resp, _ := agent.Intercept(ctx, aegis.ToolCallRequest{Tool: "read_doc", Target: "hr/handbook"}); resp.Verdict != aegis.VerdictKillSwitch {
		t.Fatalf("killed agent: %+v", resp)
	}
	agents, err := admin.Agents(ctx)
	if err != nil || len(agents) != 1 || !agents[0].Revoked {
		t.Fatalf("agents: %v %+v", err, agents)
	}
	if err := admin.Restore(ctx, "hr-agent"); err != nil {
		t.Fatal(err)
	}
	v, err := admin.VerifyAudit(ctx)
	if err != nil || !v.Valid || v.Checked < 3 {
		t.Fatalf("audit verify: %v %+v", err, v)
	}
}

func TestSDKUnreachableGateway(t *testing.T) {
	if _, err := aegis.NewClient("http://127.0.0.1:1", "t").Intercept(context.Background(), aegis.ToolCallRequest{Tool: "x"}); err == nil {
		t.Fatal("expected a connection error")
	}
}

func TestSDKMintsCommandAllowlist(t *testing.T) {
	cfg := config.Load()
	cfg.ForensicDumpDir = t.TempDir()
	cfg.JWTSecret = "sdk-test-jwt-secret-0123456789abcdef0123"
	cfg.AdminToken = "sdk-test-admin-token-0123456789abcdef01"
	srv := gateway.NewServer(cfg)
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	ctx := context.Background()
	admin := aegis.NewAdminClient(ts.URL, cfg.AdminToken)
	tok, err := admin.MintToken(ctx, aegis.AgentIdentity{AgentID: "runner", AllowedTools: []string{"run_command"}, AllowedTargets: []string{"*"}, MaxRisk: "high",
		AllowedCommands: []aegis.CommandRule{{Command: "ls"}, {Command: "git", Args: []string{"status"}}}}, time.Hour)
	if err != nil {
		t.Fatalf("mint with allowed_commands: %v", err)
	}
	agent := aegis.NewClient(ts.URL, tok)
	call := func(cmd string) aegis.Verdict {
		resp, _ := agent.Intercept(ctx, aegis.ToolCallRequest{Tool: "run_command", Target: "host", Arguments: map[string]any{"command": cmd}})
		return resp.Verdict
	}
	if v := call("ls && git status"); v != aegis.VerdictAllow {
		t.Fatalf("listed commands: %s", v)
	}
	if v := call("ls; chmod 777 x"); v != aegis.VerdictDenyPolicy {
		t.Fatalf("unlisted command: %s", v)
	}
}
