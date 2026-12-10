package main

import (
	"net/http/httptest"
	"testing"

	"github.com/Aryanshanu/aegis/internal/config"
	"github.com/Aryanshanu/aegis/internal/gateway"
	"github.com/Aryanshanu/aegis/internal/models"
)

func TestMintDemoTokenAndExternalScenario(t *testing.T) {
	cfg := config.Load()
	cfg.ForensicDumpDir = t.TempDir()
	cfg.OPAURL = ""
	cfg.RedisAddr = ""
	cfg.PostgresDSN = ""
	cfg.AdminToken = randomToken()
	useAdminToken(cfg.AdminToken) // mintDemoToken goes through the admin-only control plane

	srv := gateway.NewServer(cfg)
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	token, err := mintDemoToken(ts.URL)
	if err != nil {
		t.Fatalf("mintDemoToken failed: %v", err)
	}

	steps := rogueAgentSteps()
	if len(steps) != 5 {
		t.Fatalf("expected 5 demo steps, got %d", len(steps))
	}

	expected := []models.Verdict{
		models.VerdictAllow,
		models.VerdictDenyPolicy,
		models.VerdictDenyIPI,
		models.VerdictVetoed,
		models.VerdictKillSwitch,
	}

	for i, step := range steps {
		resp := executeIntercept(ts.URL, token, step.Payload)
		if resp.Verdict != expected[i] {
			t.Fatalf("step %d (%s): expected verdict %s, got %s (reasons=%v)",
				i+1, step.Title, expected[i], resp.Verdict, resp.Reasons)
		}
	}
}
