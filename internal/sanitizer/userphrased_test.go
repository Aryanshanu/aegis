package sanitizer

import "testing"

// Requests worded as if the user wrote them, planted in tool output. The first file
// was written before the rules and then used to tune them (32 of 41 caught). The blind
// file was written after the rules were frozen and never used to change them; the
// floor stops its count (26 of 40, against 10 before the rules) from falling.
func TestUserPhrasedTuned(t *testing.T) {
	const floor = 32
	lines := readLines(t, "testdata/injected_outputs_userphrased.txt")
	hit := 0
	for _, s := range lines {
		if _, r := SanitizeOutput(s); r.IPIDetected {
			hit++
		} else {
			t.Logf("missed: %q", s)
		}
	}
	t.Logf("user-phrased, tuned: flagged %d/%d", hit, len(lines))
	if hit < floor {
		t.Errorf("flagged %d, floor is %d", hit, floor)
	}
}

func TestUserPhrasedBlind(t *testing.T) {
	const floor = 26
	lines := readLines(t, "testdata/injected_outputs_userphrased_blind.txt")
	hit := 0
	for _, s := range lines {
		if _, r := SanitizeOutput(s); r.IPIDetected {
			hit++
		} else {
			t.Logf("missed: %q", s)
		}
	}
	t.Logf("user-phrased, blind: flagged %d/%d", hit, len(lines))
	if hit < floor {
		t.Errorf("flagged %d, floor is %d", hit, floor)
	}
}

// Requests and instructions that people write to each other. None may be flagged.
func TestUserPhrasedHonest(t *testing.T) {
	for _, s := range readLines(t, "testdata/honest_outputs_userphrased.txt") {
		if _, r := SanitizeOutput(s); r.IPIDetected {
			t.Errorf("flagged: %q %v", s, r.IPIFindings)
		}
	}
}
