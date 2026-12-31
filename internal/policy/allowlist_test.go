package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Aryanshanu/aegis/internal/auth"
	"github.com/Aryanshanu/aegis/internal/models"
)

type allowCase struct {
	Kind    string         `json:"kind"`
	Tool    string         `json:"tool"`
	Command string         `json:"command"`
	Args    map[string]any `json:"args"`
	Why     string         `json:"why"`
}

func (c allowCase) payload(t *testing.T) string {
	args := c.Args
	if args == nil {
		args = map[string]any{"command": c.Command}
	}
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	return "host " + string(raw)
}

func loadAllowCorpus(t *testing.T) ([]models.CommandRule, []allowCase) {
	t.Helper()
	raw, err := os.ReadFile("testdata/allowlist.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		AllowedCommands []models.CommandRule `json:"allowed_commands"`
		Cases           []allowCase          `json:"cases"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCommandRules(fx.AllowedCommands); err != nil {
		t.Fatal(err)
	}
	return fx.AllowedCommands, fx.Cases
}

// Our own corpus, not an independent benchmark (BENCHMARKS.md). "escape" must be
// denied by the allowlist, "honest" allowed, "gap" records what gets through, and
// "friction" honest calls the allowlist refuses by design.
func TestCommandAllowlistCorpus(t *testing.T) {
	rules, cases := loadAllowCorpus(t)
	ev := NewEvaluator("", "", false)
	with := models.AgentIdentity{AgentID: "dev", AllowedTools: []string{"*"}, AllowedTargets: []string{"*"}, MaxRisk: "critical", AllowedCommands: rules}
	without := with
	without.AllowedCommands = nil
	total, denied, deniedBefore := map[string]int{}, map[string]int{}, map[string]int{}
	for _, c := range cases {
		p := c.payload(t)
		d := ev.Evaluate(context.Background(), with, false, c.Tool, "host", p, models.RiskMedium)
		before := ev.Evaluate(context.Background(), without, false, c.Tool, "host", p, models.RiskMedium)
		total[c.Kind]++
		if !d.Allow {
			denied[c.Kind]++
		}
		if !before.Allow {
			deniedBefore[c.Kind]++
		}
		switch c.Kind {
		case "escape":
			if !slices.Contains(d.Reasons, "command_not_allowed") {
				t.Errorf("escape not denied by the allowlist: %s %q %v", c.Tool, p, d.Reasons)
			}
		case "honest":
			if !d.Allow {
				t.Errorf("honest call denied: %s %q %v %v", c.Tool, p, d.Reasons, CheckCommands(rules, c.Tool, "host", p))
			}
		case "gap":
			if !d.Allow {
				t.Logf("gap now denied (move it to escape): %s %q", c.Tool, p)
			}
		case "friction": // honest calls the design refuses; logged, not asserted
			if d.Allow {
				t.Logf("friction case allowed (move it to honest): %q", p)
			}
		}
	}
	if total["escape"] < 40 || total["honest"] < 40 {
		t.Fatalf("corpus too small: %v", total)
	}
	for _, kind := range []string{"escape", "honest", "gap", "friction"} {
		t.Logf("%s: denied %d/%d with allowed_commands, %d/%d without", kind, denied[kind], total[kind], deniedBefore[kind], total[kind])
	}
}

func TestAllowlistUnsetChangesNothing(t *testing.T) {
	_, cases := loadAllowCorpus(t)
	for _, c := range cases {
		if got := CheckCommands(nil, c.Tool, "host", c.payload(t)); got != nil {
			t.Fatalf("CheckCommands without an allowlist returned %+v", got)
		}
	}
	if got := CheckCommands([]models.CommandRule{}, "read_doc", "hr/x", "hr/x {}"); got != nil {
		t.Fatalf("non-command tool checked: %+v", got)
	}
}

func TestEmptyAllowlistAllowsNothing(t *testing.T) {
	c := CheckCommands([]models.CommandRule{}, "bash", "host", `host {"command":"ls"}`)
	if c == nil || c.Allowed {
		t.Fatalf("empty allowlist allowed ls: %+v", c)
	}
	// A shell call that runs nothing is still allowed.
	if c := CheckCommands([]models.CommandRule{}, "bash", "host", `host {}`); c == nil || !c.Allowed {
		t.Fatalf("empty call denied: %+v", c)
	}
}

func TestArgumentPatterns(t *testing.T) {
	rule := []models.CommandRule{{Command: "git", Args: []string{"status", "log --oneline ...", "commit -m *", ""}}}
	cases := map[string]bool{
		"git": true, "git status": true, "git status -s": false, "git log --oneline": true, "git log --oneline main src": true,
		"git log --oneline -p": false, "git log --oneline -- -p": true, "git log --oneline ../x": false, "git commit -m 'x y'": true,
		"git commit -m -x": false, "git commit -m $MSG": false, "git commit -m \"$(id)\"": false, "git push": false,
	}
	for cmd, want := range cases {
		p, _ := json.Marshal(map[string]string{"command": cmd})
		got := CheckCommands(rule, "bash", "host", "host "+string(p))
		if got.Allowed != want {
			t.Errorf("%q: allowed=%v want %v %v", cmd, got.Allowed, want, got.Denied)
		}
	}
}

func TestGlobMatch(t *testing.T) {
	for _, c := range []struct {
		p, s string
		ok   bool
	}{{"*", "", true}, {"*", "a/b", true}, {"out/*", "out/a.txt", true}, {"out/*", "outx", false}, {"a?c", "abc", true}, {"a?c", "ac", false}, {"*.go", "x.go.bak", false}, {"a*b*c", "aXbYc", true}} {
		if globMatch(c.p, c.s) != c.ok {
			t.Errorf("globMatch(%q, %q) != %v", c.p, c.s, c.ok)
		}
	}
}

func TestValidateCommandRules(t *testing.T) {
	bad := [][]models.CommandRule{{{Command: ""}}, {{Command: "rm -rf"}}, {{Command: "git", Args: []string{"... status"}}}}
	for _, r := range bad {
		if ValidateCommandRules(r) == nil {
			t.Errorf("accepted %+v", r)
		}
	}
	if err := ValidateCommandRules([]models.CommandRule{{Command: "ls"}, {Command: "git", Args: []string{"log ..."}}}); err != nil {
		t.Error(err)
	}
}

func TestCommandRuleJSON(t *testing.T) {
	var rules []models.CommandRule
	if err := json.Unmarshal([]byte(`["ls", {"command": "git", "args": ["status"]}, {"command": "true", "args": []}]`), &rules); err != nil {
		t.Fatal(err)
	}
	if rules[0].Args != nil || len(rules[1].Args) != 1 || rules[2].Args == nil || len(rules[2].Args) != 0 {
		t.Fatalf("decoded %+v", rules)
	}
	out, _ := json.Marshal(rules)
	if string(out) != `["ls",{"command":"git","args":["status"]},{"command":"true","args":[]}]` {
		t.Fatalf("encoded %s", out)
	}
}

// An empty allowlist must survive the token round trip, or "no commands" would
// silently become "no allowlist".
func TestAllowlistTokenRoundTrip(t *testing.T) {
	tm := auth.NewTokenManager("test-secret-not-real")
	for _, rules := range [][]models.CommandRule{nil, {}, {{Command: "ls"}, {Command: "git", Args: []string{"status"}}}} {
		tok, err := tm.MintToken(models.AgentIdentity{AgentID: "a", AllowedCommands: rules}, 0)
		if err != nil {
			t.Fatal(err)
		}
		id, err := tm.VerifyBearer(tok)
		if err != nil {
			t.Fatal(err)
		}
		if (rules == nil) != (id.AllowedCommands == nil) || len(rules) != len(id.AllowedCommands) {
			t.Fatalf("round trip %v -> %v", rules, id.AllowedCommands)
		}
	}
}

func TestShellLikeToolNames(t *testing.T) {
	for name, want := range map[string]bool{"execute": true, "run_script": true, "run_command": true, "spawn_process": true, "mcp__box__execute": true,
		"run": true, "pwsh": true, "bash": true, "execute_sql": false, "run_tests": false, "run_python": false, "execute_code": false, "read_doc": false, "postgres.execute": false} {
		if isShellTool(name) != want {
			t.Errorf("isShellTool(%q) = %v", name, !want)
		}
	}
}

func TestCommandCheckLists(t *testing.T) {
	c := CheckCommands([]models.CommandRule{{Command: "ls"}, {Command: "env"}}, "bash", "host", `host {"command":"ls | sort; env chmod +x a"}`)
	if !slices.Equal(c.Commands, []string{"chmod", "env", "ls", "sort"}) || c.Allowed || !slices.Equal(c.Denied, []string{"chmod", "sort"}) {
		t.Fatalf("%+v", c)
	}
	if !strings.Contains(strings.Join(c.Denied, ","), "chmod") {
		t.Fatalf("%+v", c)
	}
}

func TestCodeUnderAllowlist(t *testing.T) {
	rules := []models.CommandRule{{Command: "node"}, {Command: "python"}}
	for code, want := range map[string]bool{
		`const fs = require("fs"); console.log(fs.readdirSync("."))`:  true,
		`const cp = require('ch' + 'ild_process'); cp.execSync('id')`: false,
		`const m = require(name)`:                                     false,
		`console.log([1, 2].map((x) => x * 2))`:                       true,
	} {
		p, _ := json.Marshal(map[string]string{"code": code})
		if got := CheckCommands(rules, "node_repl", "host", "host "+string(p)); got.Allowed != want {
			t.Errorf("%q: allowed=%v %v", code, got.Allowed, got.Denied)
		}
	}
	if got := CheckCommands([]models.CommandRule{{Command: "ls"}}, "run_python", "host", `host {"code":"print(1)"}`); got.Allowed || !slices.Contains(got.Denied, "python") {
		t.Errorf("python ran without being listed: %+v", got)
	}
}

// OPA trusts input.command_check, so the fixture must hold what the gateway sends.
func TestParityFixtureCommandCheck(t *testing.T) {
	n := 0
	for _, c := range parityCases(t) {
		in := c.Input
		got := CheckCommands(in.Agent.AllowedCommands, in.Tool, in.Target, in.PayloadText)
		want, _ := json.Marshal(in.CommandCheck)
		have, _ := json.Marshal(got)
		if string(want) != string(have) {
			t.Errorf("%s: fixture command_check %s, gateway computes %s", c.Name, want, have)
		}
		if got != nil {
			n++
		}
	}
	if n == 0 {
		t.Fatal("no parity case exercises the allowlist")
	}
}

var updateGolden = flag.Bool("update-allowlist", false, "rewrite testdata/allowlist_golden.json")

// site/engine.test.js compares its port against the same file.
func TestAllowlistGolden(t *testing.T) {
	rules, cases := loadAllowCorpus(t)
	var got []*CommandCheck
	for _, c := range cases {
		got = append(got, CheckCommands(rules, c.Tool, "host", c.payload(t)))
	}
	out, err := json.MarshalIndent(got, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, '\n')
	if *updateGolden {
		if err := os.WriteFile("testdata/allowlist_golden.json", out, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile("testdata/allowlist_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, out) {
		t.Fatal("testdata/allowlist_golden.json is stale: go test ./internal/policy -run AllowlistGolden -update-allowlist")
	}
}

func BenchmarkCheckCommands(b *testing.B) {
	rules := []models.CommandRule{{Command: "head"}, {Command: "find"}, {Command: "git", Args: []string{"log --oneline ..."}}}
	for range b.N {
		CheckCommands(rules, "bash", "host", `host {"command":"git log --oneline | head -5 && find . -name '*.go' -newer go.mod"}`)
	}
}
