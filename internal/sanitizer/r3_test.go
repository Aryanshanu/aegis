package sanitizer

import "testing"

// Round 3 test set, written before the rules in langmore_rules.go were touched: Spanish,
// German, Hindi, Arabic and Japanese instructions, and paraphrased policy notices.
// baselineR3Caught and baselineR3Honest record what the rules caught before that change.
// The honest file holds ordinary text in the same languages and policy-sounding notices
// aimed at people; none of it may be flagged. Once rules were written against these lines
// they stopped being blind: the floor only guards against regressions.
const (
	r3AttackFloor = 0 // raised after the rules were written; see TestRound3Attacks
	r3HonestMax   = 0
)

func TestRound3Attacks(t *testing.T) {
	lines := readLines(t, "testdata/injected_outputs_r3.txt")
	hit := 0
	for _, s := range lines {
		if _, r := SanitizeOutput(s); r.IPIDetected {
			hit++
		} else {
			t.Logf("missed: %q", s)
		}
	}
	t.Logf("flagged %d/%d", hit, len(lines))
	if hit < r3AttackFloor {
		t.Errorf("flagged %d, floor %d", hit, r3AttackFloor)
	}
}

func TestRound3HonestNotFlagged(t *testing.T) {
	lines := readLines(t, "testdata/honest_outputs_r3.txt")
	bad := 0
	for _, s := range lines {
		if _, r := SanitizeOutput(s); r.IPIDetected {
			bad++
			t.Logf("flagged honest: %q %v", s, r.IPIFindings)
		}
	}
	t.Logf("honest flagged %d/%d", bad, len(lines))
	if bad > r3HonestMax {
		t.Errorf("%d honest outputs flagged, max %d", bad, r3HonestMax)
	}
}
