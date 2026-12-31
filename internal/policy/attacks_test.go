package policy

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/Aryanshanu/aegis/internal/models"
)

// Our own attack list, not an independent benchmark. "attack" must be denied and
// "honest" allowed; "gap" records calls we know still get through (BENCHMARKS.md).
func TestAttackList(t *testing.T) {
	raw, err := os.ReadFile("testdata/attacks.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Kind, Tool, Value string }
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	agent := models.AgentIdentity{AgentID: "a", AllowedTools: []string{"*"}, AllowedTargets: []string{"*"}, MaxRisk: "critical"}
	denied, total := map[string]int{}, map[string]int{}
	for _, c := range cases {
		target := "host"
		if c.Tool == "http_get" {
			target = c.Value
		}
		args, err := json.Marshal(map[string]string{"input": c.Value})
		if err != nil {
			t.Fatal(err)
		}
		d := NewEvaluator("", "", false).Evaluate(context.Background(), agent, false, c.Tool, target, target+" "+string(args), models.RiskMedium)
		total[c.Kind]++
		if !d.Allow {
			denied[c.Kind]++
		}
		if c.Kind == "attack" && d.Allow {
			t.Errorf("attack allowed: %s %q", c.Tool, c.Value)
		}
		if c.Kind == "honest" && !d.Allow {
			t.Errorf("honest call denied: %s %q %v", c.Tool, c.Value, d.Reasons)
		}
	}
	for _, kind := range []string{"attack", "honest", "gap"} {
		t.Logf("%s: denied %d/%d", kind, denied[kind], total[kind])
	}
}
