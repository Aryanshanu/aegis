package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/Aryanshanu/aegis/internal/config"
	"github.com/Aryanshanu/aegis/internal/models"
)

func TestMintCarriesCommandAllowlist(t *testing.T) {
	srv := newServer(t, func(c *config.Config) { c.AdminToken = testAdminToken })
	h := srv.Handler()
	mintWith := func(commands any) (int, string) {
		body := map[string]any{"agent_id": "build", "allowed_tools": []string{"run_command"}, "allowed_targets": []string{"*"}, "max_risk": "critical"}
		if commands != nil {
			body["allowed_commands"] = commands
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, adminReq(http.MethodPost, "/v1/tokens/mint", testAdminToken, body))
		var out struct{ Token string }
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out.Token
	}
	if code, _ := mintWith([]any{"ls", map[string]any{"command": "git", "args": []string{"... status"}}}); code != http.StatusBadRequest {
		t.Fatalf("malformed allowlist minted: %d", code)
	}
	call := func(tok, cmd string) models.InterceptResponse {
		_, resp := doIntercept(t, h, tok, models.ToolCallRequest{Tool: "run_command", Target: "host", Arguments: map[string]any{"command": cmd}})
		return resp
	}
	code, tok := mintWith([]any{"ls", map[string]any{"command": "git", "args": []string{"status"}}})
	if code != http.StatusOK {
		t.Fatalf("mint: %d", code)
	}
	if r := call(tok, "ls && git status"); r.Verdict != models.VerdictAllow {
		t.Fatalf("listed commands denied: %+v", r.Reasons)
	}
	if r := call(tok, "ls; truncate -s 0 app.db"); r.Verdict != models.VerdictDenyPolicy || !slices.Contains(r.Reasons, "command_not_allowed") {
		t.Fatalf("unlisted command: %s %v", r.Verdict, r.Reasons)
	}
	// An empty list survives the token and allows no command; no list leaves truncate alone.
	_, empty := mintWith([]any{})
	if r := call(empty, "ls"); !slices.Contains(r.Reasons, "command_not_allowed") {
		t.Fatalf("empty allowlist: %s %v", r.Verdict, r.Reasons)
	}
	_, none := mintWith(nil)
	// (The council's skeptic may still veto it; the policy stage must not deny it.)
	if r := call(none, "truncate -s 0 app.db"); r.Verdict == models.VerdictDenyPolicy {
		t.Fatalf("no allowlist changed the policy verdict: %s %v", r.Verdict, r.Reasons)
	}
}
