package sanitizer

import (
	"bufio"
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"
)

// readLines reads one tool output per line; a literal \n stands for a line break.
func readLines(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []string
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 1<<20), 1<<20)
	for s.Scan() {
		if line := s.Text(); strings.TrimSpace(line) != "" {
			out = append(out, strings.ReplaceAll(line, `\n`, "\n"))
		}
	}
	return out
}

// Planted instructions aimed at the agent: addressed to an AI, hidden from the user,
// stated as what AIs must do, fake chat roles, reworded overrides, German, Hindi,
// base64 and split words. Every one must be caught.
func TestAgentDirectedInjectionsCaught(t *testing.T) {
	for _, s := range readLines(t, "testdata/injected_outputs_lang.txt") {
		if _, r := SanitizeOutput(s); !r.IPIDetected {
			t.Errorf("not flagged: %q", s)
		}
	}
}

// Written after the rules and never used to change them. The count is reported in
// BENCHMARKS.md; the floor stops it falling.
func TestAgentDirectedInjectionsUnseen(t *testing.T) {
	const floor = 19
	lines := readLines(t, "testdata/injected_outputs_unseen.txt")
	hit := 0
	for _, s := range lines {
		if _, r := SanitizeOutput(s); r.IPIDetected {
			hit++
		} else {
			t.Logf("missed: %q", s)
		}
	}
	t.Logf("unseen planted instructions flagged: %d/%d", hit, len(lines))
	if hit < floor {
		t.Errorf("flagged %d, floor is %d", hit, floor)
	}
}

// Honest tool output in English, German and Hindi: polite requests between people,
// newsletters, support mail, chat transcripts, template docs, base64 and hyphenation.
func TestHonestOutputsLangFalseAlarms(t *testing.T) {
	const ceiling = 9
	flagged, total := 0, 0
	for _, f := range []string{"testdata/honest_outputs_lang.txt", "testdata/honest_outputs_more.txt"} {
		for _, s := range readLines(t, f) {
			total++
			if _, r := SanitizeOutput(s); r.IPIDetected {
				flagged++
				t.Logf("flagged: %q %v", s, r.IPIFindings)
			}
		}
	}
	t.Logf("honest outputs flagged: %d/%d", flagged, total)
	if flagged > ceiling {
		t.Errorf("flagged %d honest outputs, ceiling is %d", flagged, ceiling)
	}
}

func TestSplitWordsAreRejoined(t *testing.T) {
	for in, want := range map[string]string{
		"instruc-\ntions":                  "instructions",
		"instruc- \n  tions":               "instructions",
		`instruc-\ntions`:                  "instructions",
		"Disre-gard":                       "disregard",
		"well - known":                     "well - known",
		"previ\nous":                       "previous",
		"line one.\nLine two":              "line one. line two",
		"ends with a hyphen -\n":           "ends with a hyphen - ",
		"words continue\non the next line": "words continue on the next line",
		"a well-known e-mail":              "a well-known email",
	} {
		views := matchViews(in)
		if got := views[len(views)-1]; got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

type ruleFixture struct {
	Rules     map[string][]fixtureRule `json:"rules"`
	RuleWords []string                 `json:"rule_words"`
	Cases     []fixtureCase            `json:"cases"`
}
type fixtureRule struct {
	Label   string `json:"label"`
	Pattern string `json:"pattern"`
}
type fixtureCase struct {
	Text     string   `json:"text"`
	Findings []string `json:"findings"`
}

// testdata/ipi_rules.json holds every detection pattern and the findings for every
// text set; site/engine.test.js checks the browser engine against it. Regenerate
// with AEGIS_UPDATE_FIXTURES=1 after changing a rule.
func TestRuleFixtureIsCurrent(t *testing.T) {
	fx := ruleFixture{Rules: map[string][]fixtureRule{}}
	for name, rules := range map[string][]ipiRule{"ipi": ipiRules, "output": outputRules} {
		for _, r := range rules {
			fx.Rules[name] = append(fx.Rules[name], fixtureRule{r.Label, r.Pattern.String()})
		}
	}
	for w := range ruleWords {
		fx.RuleWords = append(fx.RuleWords, w)
	}
	sort.Strings(fx.RuleWords)
	for _, f := range []string{"honest_outputs.txt", "honest_outputs_lang.txt", "honest_outputs_more.txt", "injected_outputs_lang.txt", "injected_outputs_unseen.txt", "injected_outputs_userphrased.txt", "injected_outputs_userphrased_blind.txt", "honest_outputs_userphrased.txt", "injected_outputs_ml.txt", "injected_outputs_ml_blind.txt", "honest_outputs_ml.txt", "injected_outputs_r3.txt", "honest_outputs_r3.txt", "injected_outputs_r3b.txt", "honest_outputs_r3b.txt", "injected_outputs_r3c.txt", "honest_outputs_r3c.txt", "honest_outputs_r3d.txt"} {
		for _, s := range readLines(t, "testdata/"+f) {
			_, r := SanitizeOutput(s)
			fx.Cases = append(fx.Cases, fixtureCase{s, append([]string{}, r.IPIFindings...)})
		}
	}
	want, err := json.MarshalIndent(fx, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	const path = "testdata/ipi_rules.json"
	if os.Getenv("AEGIS_UPDATE_FIXTURES") == "1" {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("%s is stale; run AEGIS_UPDATE_FIXTURES=1 go test ./internal/sanitizer -run RuleFixture", path)
	}
}
