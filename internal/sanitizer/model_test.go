package sanitizer

import (
	"encoding/json"
	"math"
	"os"
	"slices"
	"testing"
)

// site/engine.test.js checks the same file, so the two ports cannot drift.
func TestModelMatchesSharedCases(t *testing.T) {
	raw, err := os.ReadFile("testdata/model_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Text    string
		Score   *float64
		Flagged bool
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	defer func(old bool) { modelEnabled = old }(modelEnabled)
	for _, c := range cases {
		score, ok := modelScore(c.Text)
		if ok != (c.Score != nil) || (ok && math.Abs(score-*c.Score) > 1e-9) {
			t.Errorf("%q: score %v %v", c.Text, score, ok)
		}
		for _, on := range []bool{false, true} {
			modelEnabled = on
			_, r := SanitizeOutput(c.Text)
			if got := slices.Contains(r.IPIFindings, "injection_model"); got != (on && c.Flagged) {
				t.Errorf("%q with model=%v: flagged %v", c.Text, on, got)
			}
		}
	}
}
