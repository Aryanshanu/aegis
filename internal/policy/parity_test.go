package policy

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
)

type parityCase struct {
	Name  string   `json:"name"`
	Input opaInput `json:"input"`
	Want  struct {
		Allow           bool     `json:"allow"`
		Reasons         []string `json:"reasons"`
		RequiresCouncil bool     `json:"requires_council"`
	} `json:"want"`
}

func parityCases(t *testing.T) []parityCase {
	t.Helper()
	raw, err := os.ReadFile("../../policies/testdata/parity/data.json")
	if err != nil {
		t.Fatalf("read parity fixture: %v", err)
	}
	var fx struct {
		Cases []parityCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse parity fixture: %v", err)
	}
	if len(fx.Cases) == 0 {
		t.Fatal("parity fixture has no cases")
	}
	return fx.Cases
}

// TestEmbeddedMatchesRegoFixture runs the same cases as test_parity_fixture in
// policies/aegis_test.rego, so a change to one engine that is not mirrored in
// the other fails CI.
func TestEmbeddedMatchesRegoFixture(t *testing.T) {
	for _, c := range parityCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			got := evaluateEmbedded(c.Input)
			reasons := slices.Clone(got.Reasons)
			slices.Sort(reasons)
			if reasons == nil {
				reasons = []string{}
			}
			if got.Allow != c.Want.Allow || got.RequiresCouncil != c.Want.RequiresCouncil || !slices.Equal(reasons, c.Want.Reasons) {
				t.Errorf("got allow=%v council=%v reasons=%v; want allow=%v council=%v reasons=%v",
					got.Allow, got.RequiresCouncil, reasons, c.Want.Allow, c.Want.RequiresCouncil, c.Want.Reasons)
			}
		})
	}
}
