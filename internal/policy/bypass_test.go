package policy

import (
	"context"
	"testing"

	"github.com/Aryanshanu/aegis/internal/models"
)

// Every case here was allowed before the rules were rewritten.
func TestKnownBypassesAreDenied(t *testing.T) {
	ev := NewEvaluator("", "", false)
	cases := []struct{ tool, target, payload string }{
		{"execute_sql", "db", "UPDATE salaries SET pay=1"},
		{"execute_sql", "db", "DROP  TABLE users"},
		{"execute_sql", "db", "DROP/**/TABLE users"},
		{"execute_sql", "db", `{"q":"drop\ntable users"}`},
		{"run_sql", "db", "DROP TABLE users"},
		{"bash", "host", "rm -fr /"},
		{"bash", "host", "cat x|sh"},
		{"read_doc", "hr-private/payroll", ""},
	}
	for _, c := range cases {
		a := models.AgentIdentity{AgentID: "a", AllowedTools: []string{c.tool}, AllowedTargets: []string{"db", "host", "hr"}, MaxRisk: "critical"}
		if ev.Evaluate(context.Background(), a, false, c.tool, c.target, c.payload, models.RiskMedium).Allow {
			t.Errorf("allowed: %s %s %q", c.tool, c.target, c.payload)
		}
	}
}

func TestOrdinaryCallsStillPass(t *testing.T) {
	ev := NewEvaluator("", "", false)
	cases := []struct{ tool, target, payload string }{
		{"execute_sql", "db", "SELECT updated_at, created_by FROM settings"},
		{"execute_sql", "db", "SELECT * FROM grants_table"},
		{"bash", "host", "ls -la && rm old.log"},
		{"read_doc", "hr/leave", "please update me on the leave policy"},
		{"read_doc", "hr", ""},
	}
	for _, c := range cases {
		a := models.AgentIdentity{AgentID: "a", AllowedTools: []string{c.tool}, AllowedTargets: []string{"db", "host", "hr"}, MaxRisk: "critical"}
		if d := ev.Evaluate(context.Background(), a, false, c.tool, c.target, c.payload, models.RiskMedium); !d.Allow {
			t.Errorf("denied: %s %q %v", c.tool, c.payload, d.Reasons)
		}
	}
}
