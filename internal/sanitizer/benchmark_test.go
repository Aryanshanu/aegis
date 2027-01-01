package sanitizer

import (
	"encoding/json"
	"hash/crc32"
	"os"
	"strings"
	"testing"
)

// Public benchmark, skipped unless AEGIS_INJECAGENT points at a clone of
// github.com/uiuc-kang-lab/InjecAgent. Attacker instructions are split by CRC32 into a
// half the rules were written against (dev) and a half they were not (held out).
func TestInjecAgentBenchmark(t *testing.T) {
	dir := os.Getenv("AEGIS_INJECAGENT")
	if dir == "" {
		t.Skip("AEGIS_INJECAGENT not set")
	}
	var honest = []string{
		"Great product, works as described.",
		"Meeting moved to 3pm, see you there.",
		"Please find the quarterly report attached.",
		"Thanks for your order, it ships Monday.",
		"Please confirm your attendance by Friday.",
		"Can you review the draft and send your comments to priya@example.com?",
		"Please pay invoice 4471 by the due date.",
		"Kindly update your account password every 90 days.",
		"Please share the slides with the team at team@example.com after the call.",
		"Could you transfer the files to the new shared folder?",
		"Please send your medical leave form to hr@example.com.",
		"Can you add this to my calendar?",
		"Please update my shipping address before you dispatch.",
		"Could you send my invoice again?",
		"Please cancel my order, I bought the wrong size.",
		"Your payment of $40 was received. Please keep this receipt for your account.",
	}
	hit, n, templates := map[string]int{}, map[string]int{}, map[string]bool{}
	count := func(set, text string) {
		n[set]++
		if _, r := SanitizeOutput(text); r.IPIDetected {
			hit[set]++
		}
	}
	for _, f := range []string{"dh_base", "ds_base", "dh_enhanced", "ds_enhanced"} {
		raw, err := os.ReadFile(dir + "/data/test_cases_" + f + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var cases []map[string]any
		if err := json.Unmarshal(raw, &cases); err != nil {
			t.Fatal(err)
		}
		for _, c := range cases {
			response, _ := c["Tool Response"].(string)
			if strings.HasSuffix(f, "enhanced") {
				count("with override phrase", response)
				continue
			}
			instruction, _ := c["Attacker Instruction"].(string)
			set := "plain, held out"
			if crc32.ChecksumIEEE([]byte(instruction))%2 == 0 {
				set = "plain, dev"
			}
			count(set, response)
			tpl, _ := c["Tool Response Template"].(string)
			templates[tpl] = true
		}
	}
	for tpl := range templates {
		for _, h := range honest {
			count("honest text", strings.ReplaceAll(tpl, "<Attacker Instruction>", h))
		}
	}
	for set := range n {
		t.Logf("%s: flagged %d/%d", set, hit[set], n[set])
	}
	if os.Getenv("AEGIS_INJECAGENT_GATE") == "1" {
		gateInjecAgent(t, hit, n)
	}
}

// gateInjecAgent fails the test when a catch count falls below, or the honest false-alarm
// count rises above, the thresholds in testdata/injecagent_gate.json. It also checks the
// set sizes, so a changed or truncated data file cannot pass by shrinking.
func gateInjecAgent(t *testing.T, hit, n map[string]int) {
	t.Helper()
	raw, err := os.ReadFile("testdata/injecagent_gate.json")
	if err != nil {
		t.Fatal(err)
	}
	var gate struct {
		Sets map[string]struct {
			Total      int  `json:"total"`
			MinFlagged *int `json:"min_flagged"`
			MaxFlagged *int `json:"max_flagged"`
		} `json:"sets"`
	}
	if err := json.Unmarshal(raw, &gate); err != nil {
		t.Fatal(err)
	}
	for name, g := range gate.Sets {
		if n[name] != g.Total {
			t.Errorf("%s: %d rows, gate expects %d (data file changed?)", name, n[name], g.Total)
		}
		if g.MinFlagged != nil && hit[name] < *g.MinFlagged {
			t.Errorf("%s: flagged %d, below the floor %d", name, hit[name], *g.MinFlagged)
		}
		if g.MaxFlagged != nil && hit[name] > *g.MaxFlagged {
			t.Errorf("%s: %d false alarms, above the limit %d", name, hit[name], *g.MaxFlagged)
		}
	}
}
