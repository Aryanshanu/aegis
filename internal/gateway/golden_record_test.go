package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/Aryanshanu/aegis/internal/config"
	"github.com/Aryanshanu/aegis/internal/models"
)

// Re-records site/testdata/gateway-golden.json from the real gateway. Skipped unless
// AEGIS_GOLDEN_SCENARIOS names a JSON dump of site/scenarios.js, made with
//
//	node -e "const s=require('./site/scenarios.js');console.log(JSON.stringify(s))" > /tmp/scenarios.json
//
// and AEGIS_GOLDEN_OUT names the file to write.
func TestRecordSiteGolden(t *testing.T) {
	in, out := os.Getenv("AEGIS_GOLDEN_SCENARIOS"), os.Getenv("AEGIS_GOLDEN_OUT")
	if in == "" || out == "" {
		t.Skip("AEGIS_GOLDEN_SCENARIOS and AEGIS_GOLDEN_OUT not set")
	}
	raw, err := os.ReadFile(in)
	if err != nil {
		t.Fatal(err)
	}
	var dump struct {
		Agents map[string]struct {
			models.AgentIdentity
			ID string `json:"agent_id"`
		} `json:"agents"`
		Scenarios []struct {
			ID         string                   `json:"id"`
			Agent      string                   `json:"agent"`
			Req        *models.ToolCallRequest  `json:"req"`
			Burst      []models.ToolCallRequest `json:"burst"`
			ToolOutput any                      `json:"toolOutput"`
		} `json:"scenarios"`
	}
	if err := json.Unmarshal(raw, &dump); err != nil {
		t.Fatal(err)
	}
	golden := map[string][]map[string]any{}
	for _, s := range dump.Scenarios {
		var upURL string
		mutate := func(*config.Config) {}
		if s.ToolOutput != nil {
			body, _ := json.Marshal(s.ToolOutput)
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(body)
			}))
			defer up.Close()
			upURL = up.URL
			mutate = func(c *config.Config) { c.UpstreamAllowlist = []string{up.URL} }
		}
		srv := newServer(t, mutate)
		tok := ""
		if s.Agent != "" {
			a := dump.Agents[s.Agent]
			a.AgentID = a.ID
			tok = mint(t, srv, a.AgentIdentity)
		}
		reqs := s.Burst
		if s.Req != nil {
			reqs = []models.ToolCallRequest{*s.Req}
		}
		for _, req := range reqs {
			req.UpstreamURL = upURL
			rec, resp := doIntercept(t, srv.Handler(), tok, req)
			g := map[string]any{"verdict": resp.Verdict, "status_code": rec.Code, "risk_level": resp.RiskLevel, "reasons": resp.Reasons,
				"output_quarantined": nil, "output_redactions": nil, "ipi_findings": nil, "redactions": nil, "sanitized_arguments": nil}
			if resp.Quarantined {
				g["output_quarantined"] = true
			}
			if resp.Output != nil {
				g["output_redactions"] = resp.Output.TotalRedactions
			}
			if resp.Sanitization != nil {
				g["redactions"] = resp.Sanitization.Redactions
				g["sanitized_arguments"] = resp.Sanitization.SanitizedArguments
				if len(resp.Sanitization.IPIFindings) > 0 {
					g["ipi_findings"] = resp.Sanitization.IPIFindings
				}
			}
			golden[s.ID] = append(golden[s.ID], g)
		}
	}
	b, _ := json.MarshalIndent(golden, "", " ")
	if err := os.WriteFile(out, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
