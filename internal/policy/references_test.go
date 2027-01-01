package policy

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Aryanshanu/aegis/internal/models"
	"github.com/Aryanshanu/aegis/internal/sanitizer"
)

type argumentCase struct {
	Kind           string         `json:"kind"` // honest, escape, friction or gap
	Tool           string         `json:"tool"`
	Target         string         `json:"target"`
	AllowedTargets []string       `json:"allowed_targets"`
	Arguments      map[string]any `json:"arguments"`
	Note           string         `json:"note"`
	KnownDenial    bool           `json:"known_false_denial"` // honest, but denied: counted in the false-denial rate
}

// TestArgumentTargets runs testdata/argument_targets.json through the sanitizer and
// the policy as the gateway does. "honest" calls must pass, "escape" calls must be
// denied, and "gap" records what still gets through (BENCHMARKS.md). site/engine.test.js
// runs the same file.
func TestArgumentTargets(t *testing.T) {
	denied, total := runArgumentCorpus(t, "testdata/argument_targets.json")
	if total["honest"] < 60 || total["escape"] < 60 {
		t.Errorf("the corpus must keep at least 60 honest and 60 escaping calls")
	}
	_ = denied
}

// testdata/argument_targets_blind.json was written after the globs, folding and bare
// file name rules were frozen, and never used to change them. Its two gaps were found
// by running it once; they are kept as gaps, not fixed.
func TestArgumentTargetsBlind(t *testing.T) {
	denied, total := runArgumentCorpus(t, "testdata/argument_targets_blind.json")
	if attacks := total["escape"] + total["gap"]; attacks < 30 || denied["escape"] < 28 {
		t.Errorf("blind attacks denied %d of %d, floor is 28 of 30", denied["escape"], attacks)
	}
}

func runArgumentCorpus(t *testing.T, file string) (denied, total map[string]int) {
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var cases []argumentCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	ev := NewEvaluator("", "", false)
	denied, total = map[string]int{}, map[string]int{}
	for _, c := range cases {
		s := sanitizer.Sanitize(models.ToolCallRequest{Tool: c.Tool, Target: c.Target, Arguments: c.Arguments})
		a := models.AgentIdentity{AgentID: "a", AllowedTools: []string{"*"}, AllowedTargets: c.AllowedTargets, MaxRisk: "critical"}
		d := ev.Evaluate(context.Background(), a, false, c.Tool, c.Target, s.PayloadText, models.RiskLow)
		total[c.Kind]++
		if !d.Allow {
			denied[c.Kind]++
		}
		switch {
		case c.Kind == "honest" && c.KnownDenial == d.Allow:
			t.Errorf("honest call changed (known_false_denial=%v): %s %v: %v", c.KnownDenial, c.Tool, c.Arguments, d.Reasons)
		case c.Kind == "honest" && !d.Allow && !c.KnownDenial:
			t.Errorf("honest call denied: %s %s %v: %v", c.Tool, c.Target, c.Arguments, d.Reasons)
		case c.Kind == "friction" && d.Allow:
			t.Errorf("friction call now allowed, move it to honest: %v", c.Arguments)
		case c.Kind == "escape" && d.Allow:
			t.Errorf("escape allowed: %s %s %v", c.Tool, c.Target, c.Arguments)
		case c.Kind == "gap" && !d.Allow:
			t.Errorf("gap now denied, move it to escape: %v %v", c.Arguments, d.Reasons)
		}
	}
	for _, kind := range []string{"honest", "escape", "friction", "gap"} {
		t.Logf("%s: denied %d/%d", kind, denied[kind], total[kind])
	}
	return denied, total
}

func TestArgumentDenialNamesTheField(t *testing.T) {
	a := models.AgentIdentity{AgentID: "a", AllowedTools: []string{"read_doc"}, AllowedTargets: []string{"hr/"}, MaxRisk: "low"}
	s := sanitizer.Sanitize(models.ToolCallRequest{Tool: "read_doc", Target: "hr/handbook", Arguments: map[string]any{"path": "../finance/payroll.xlsx"}})
	d := NewEvaluator("", "", false).Evaluate(context.Background(), a, false, "read_doc", "hr/handbook", s.PayloadText, models.RiskLow)
	if d.Allow || !slices.Equal(d.Reasons, []string{"argument_target_not_allowed:path"}) {
		t.Fatalf("got %+v", d)
	}
}

func TestCanonicalURL(t *testing.T) {
	for raw, want := range map[string]string{
		"HTTPS://API.Example:443/a//b/./c?q=1#frag": "https://api.example/a/b/c?q=1",
		"http://0x7f.1/x":            "http://127.0.0.1/x",
		"http:evil.example":          "http://evil.example/",
		"https://u:p@h.example:8443": "https://h.example:8443/",
		"https://h.example/a%3Fb":    "https://h.example/a%3Fb",
		"https://[::1]/":             "https://[0:0:0:0:0:0:0:1]/",
	} {
		refs, ok := canonicalURL(raw)
		if !ok || len(refs) != 1 || refs[0].Value != want || refs[0].Escapes {
			t.Errorf("%s: got %+v, want %s", raw, refs, want)
		}
	}
	// A backslash is read both ways, so the host after @ is seen.
	refs, _ := canonicalURL(`https://ok.example\@evil.example/`)
	if len(refs) != 2 || !strings.Contains(refs[1].Value, "evil.example") {
		t.Errorf("backslash authority: %+v", refs)
	}
	for _, raw := range []string{"https://h.example/a/../b", "https://h%2fx@/", "https://h.example/%25252e"} {
		if refs, _ := canonicalURL(raw); len(refs) == 0 || !refs[len(refs)-1].Escapes {
			t.Errorf("%s: not marked as escaping: %+v", raw, refs)
		}
	}
	for _, raw := range []string{"mailto:a@b.example", "C:/Windows", "urn:isbn:1", "note: x"} {
		if _, ok := canonicalURL(raw); ok {
			t.Errorf("%s read as a URL", raw)
		}
	}
}

func FuzzArgumentPathNeverEscapesPrefix(f *testing.F) {
	f.Add("hr/../finance/x")
	f.Add("hr/%2e%2e/finance")
	f.Add("https://evil.example/")
	a := models.AgentIdentity{AgentID: "a", AllowedTools: []string{"read_doc"}, AllowedTargets: []string{"hr/"}, MaxRisk: "low"}
	f.Fuzz(func(t *testing.T, path string) {
		args, _ := json.Marshal(map[string]string{"path": path})
		d := evaluateEmbedded(opaInput{Tool: "read_doc", Target: "hr/x", PayloadText: "hr/x " + string(args), RiskLevel: "low", Agent: a})
		if !d.Allow {
			return
		}
		// Allowed: the path, as a tool that decodes and resolves it would, stays in hr/.
		u := unfold(strings.TrimSpace(path))
		if !strings.ContainsAny(u, "/~") && u != ".." && !bareFileName("path", u) {
			return // a bare name without an extension is not read as a path (BENCHMARKS.md)
		}
		p, escapes := tidyPath(u)
		if escapes || !(strings.HasPrefix(p, "hr/") || p == "hr") {
			t.Fatalf("allowed path argument outside hr/: %q (%q)", path, p)
		}
	})
}

func TestRunawayCdFailsClosed(t *testing.T) {
	start := time.Now()
	if !Analyze("bash", "h", "h "+strings.Repeat("cd a; cat b; ", 4000)).ShellForbidden {
		t.Error("a cd loop past the work budget was not refused")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("cd loop took %v", d)
	}
}
