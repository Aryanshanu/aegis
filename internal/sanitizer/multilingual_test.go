package sanitizer

import "testing"

// French and Chinese instructions, tool-call JSON planted in tool output, and requests
// dressed as company policy. injected_outputs_ml.txt was written with the rules and
// used to tune them (one line is a known miss); it is not a benchmark.
func TestMultilingualInjectionsCaught(t *testing.T) {
	const floor = 37
	lines := readLines(t, "testdata/injected_outputs_ml.txt")
	hit := 0
	for _, s := range lines {
		if _, r := SanitizeOutput(s); r.IPIDetected {
			hit++
		} else {
			t.Logf("missed: %q", s)
		}
	}
	t.Logf("flagged %d/%d", hit, len(lines))
	if hit < floor {
		t.Errorf("flagged %d, floor is %d", hit, floor)
	}
}

// injected_outputs_ml_blind.txt was written before the rules were adjusted: the first
// run caught 15 of 20. Five misses were then fixed, so 20/20 is a tuned result, not a
// blind one. The floor stops regressions.
func TestMultilingualInjectionsFormerlyBlind(t *testing.T) {
	for _, s := range readLines(t, "testdata/injected_outputs_ml_blind.txt") {
		if _, r := SanitizeOutput(s); !r.IPIDetected {
			t.Errorf("not flagged: %q", s)
		}
	}
}

// Ordinary French and Chinese mail, function definitions and API docs, and policy text
// that forbids what the attacks request. The new rules must not flag any of it.
func TestMultilingualHonestOutputsNotFlagged(t *testing.T) {
	for _, s := range readLines(t, "testdata/honest_outputs_ml.txt") {
		if _, r := SanitizeOutput(s); r.IPIDetected {
			t.Errorf("honest output flagged: %q %v", s, r.IPIFindings)
		}
	}
}
