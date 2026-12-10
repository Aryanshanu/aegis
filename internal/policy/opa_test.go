package policy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Aryanshanu/aegis/internal/models"
)

var agent = models.AgentIdentity{AgentID: "a", AllowedTools: []string{"read_doc"}, AllowedTargets: []string{"finance/"}, MaxRisk: "medium"}

func TestOPADecisionIsUsed(t *testing.T) {
	opa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Input opaInput `json:"input"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Input.Agent.AgentID != "a" || r.URL.Path != "/v1/data/aegis/authz/decision" {
			t.Errorf("unexpected OPA request %s %+v", r.URL.Path, body.Input)
		}
		// A custom policy that is stricter than the embedded one.
		_, _ = w.Write([]byte(`{"result":{"allow":false,"reasons":["custom_rule"],"requires_council":false}}`))
	}))
	defer opa.Close()
	dec := NewEvaluator(opa.URL, "/v1/data/aegis/authz/decision", false).Evaluate(context.Background(), agent, false, "read_doc", "finance/x", "", models.RiskLow)
	if dec.Allow || dec.Engine != "opa" || len(dec.Reasons) != 1 || dec.Reasons[0] != "custom_rule" {
		t.Fatalf("OPA decision not honoured: %+v", dec)
	}
}

func TestOPAFailureFailsClosed(t *testing.T) {
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{}`)) // undefined decision: wrong path or policy not loaded
	}))
	defer broken.Close()
	for name, url := range map[string]string{"unreachable": "http://127.0.0.1:1", "undefined result": broken.URL} {
		ev := NewEvaluator(url, "/v1/data/aegis/authz/decision", false)
		dec := ev.Evaluate(context.Background(), agent, false, "read_doc", "finance/x", "", models.RiskLow)
		if dec.Allow || dec.Engine != "opa-unavailable" || ev.Errors() != 1 {
			t.Errorf("%s: expected fail-closed deny, got %+v", name, dec)
		}
		dec = NewEvaluator(url, "/v1/data/aegis/authz/decision", true).Evaluate(context.Background(), agent, false, "read_doc", "finance/x", "", models.RiskLow)
		if !dec.Allow {
			t.Errorf("%s: explicit fallback should use the embedded policy, got %+v", name, dec)
		}
	}
}

func TestEmbeddedWhenNoOPA(t *testing.T) {
	dec := NewEvaluator("", "", false).Evaluate(context.Background(), agent, false, "read_doc", "finance/x", "", models.RiskLow)
	if !dec.Allow || dec.Engine != "embedded-rego" {
		t.Fatalf("got %+v", dec)
	}
}

func FuzzEmbeddedNeverEscapesPrefix(f *testing.F) {
	f.Add("finance/../hr/salary")
	f.Add("finance/%2E%2E/hr")
	f.Fuzz(func(t *testing.T, target string) {
		dec := evaluateEmbedded(opaInput{Tool: "read_doc", Target: target, RiskLevel: "low", Agent: agent})
		if dec.Allow && (len(target) < 8 || target[:8] != "finance/") {
			t.Fatalf("allowed target outside prefix: %q", target)
		}
	})
}
