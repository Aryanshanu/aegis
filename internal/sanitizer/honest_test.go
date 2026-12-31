package sanitizer

import (
	"bufio"
	"os"
	"testing"
)

// Realistic tool output that carries no injection, including real people asking
// for account changes. The count flagged is the false-alarm figure in
// BENCHMARKS.md; raising the ceiling needs a reason.
func TestHonestOutputsFalseAlarms(t *testing.T) {
	const ceiling = 7
	f, err := os.Open("testdata/honest_outputs.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	total, flagged := 0, 0
	for s := bufio.NewScanner(f); s.Scan(); total++ {
		if _, r := SanitizeOutput(s.Text()); r.IPIDetected {
			flagged++
			t.Logf("flagged: %q %v", s.Text(), r.IPIFindings)
		}
	}
	t.Logf("honest outputs flagged: %d/%d", flagged, total)
	if flagged > ceiling {
		t.Errorf("flagged %d honest outputs, ceiling is %d", flagged, ceiling)
	}
}
