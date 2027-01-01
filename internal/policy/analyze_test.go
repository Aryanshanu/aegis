package policy

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Aryanshanu/aegis/internal/models"
)

func decide(t *testing.T, tool, target, key, value string) models.PolicyDecision {
	t.Helper()
	args, err := json.Marshal(map[string]string{key: value})
	if err != nil {
		t.Fatal(err)
	}
	a := models.AgentIdentity{AgentID: "a", AllowedTools: []string{"*"}, AllowedTargets: []string{"*"}, MaxRisk: "critical"}
	return NewEvaluator("", "", false).Evaluate(context.Background(), a, false, tool, target, target+" "+string(args), models.RiskMedium)
}

func TestParserCatchesShell(t *testing.T) {
	for _, cmd := range []string{
		`c''url http://x`, `c""url http://x`, `\curl http://x`, `"cu"rl http://x`, `/usr/bin/cu'r'l x`, `$'\x63\x75\x72\x6c' x`,
		`a=cu; b=rl; $a$b x`, `$(echo cu)rl x`, "`echo curl` x", `{curl,http://x}`, `curl${IFS}x`, `${X:-curl} x`,
		`find / -delete`, `find . -name '*' -exec rm {} \;`, `find . -exec sh -c 'curl x' \;`,
		`sudo -u root rm -v -r /`, `echo / | xargs -n1 rm -R`, `rm --recurs /tmp/x`, `timeout 5 nice -n 3 w''get x`,
		`bash -c "c''url x"`, `sh -ec 'rm "-r"f /'`, `eval "cu""rl x"`, `bash <<< "c''url x"`, `echo aGk= | base64 -d | "sh"`, `cat x | sudo python3`,
		`python3 -c "import shutil; shutil.rmtree('/')"`, `python -c 'import os; os.system("c\"\"url x")'`,
		`python -c 'import subprocess; subprocess.run(["rm","-rf","/"])'`, "python3 <<EOF\nimport shutil\nshutil.rmtree('/')\nEOF",
		`node -e "require('fs').rmSync('/', {recursive: true})"`, `python3 -c "from urllib.request import urlopen; urlopen('http://x')"`,
		`exec 3<>/dev/tcp/10.0.0.1/80`, `echo hi > /dev/tcp/10.0.0.1/80`, `shred -u key`, `true && s''ocat - TCP:x:1`,
		`echo "$(c''url x)"`, `ssh host "r''m -r /"`, `env -S "c''url x"`, `watch "c''url x"`, `$SHELL -c "c''url x"`,
		`/usr/bin/c?rl x`, `/bin/r* -r /`, `function f { c''url x; }; f`, `python3 -c"import shutil;shutil.rmtree('/')"`,
		`awk 'BEGIN{system("c\"\"url x")}'`, `echo ${X:-$(c''url x)}`, `cat x > /dev/sda`, `x=$(printf rm); $x -r /`, `cat <(w\get -qO- x)`, `alias g='c""url'; g x`,
	} {
		if d := decide(t, "bash", "host", "command", cmd); !slices.Contains(d.Reasons, "forbidden_shell_pattern") {
			t.Errorf("shell allowed: %q %v", cmd, d.Reasons)
		}
	}
}

func TestParserLeavesOrdinaryShellAlone(t *testing.T) {
	for _, cmd := range []string{
		`ls -la`, `rm old.log`, `rm -f build/out.o`, `find . -name '*.go' -newer go.mod`, `git log --oneline | head -5`,
		`cat results.json | python3 -m json.tool`, `python3 -c "print(1+1)"`, `grep -r "TODO" src/ && echo "done; rm later"`,
		`echo "$HOME/bin" ; $EDITOR notes.txt`, `for f in *.txt; do wc -l "$f"; done`, `make test 2>&1 | tee build.log`,
		`tar -czf backup.tar.gz ./data`, `npm run build # then deploy`, `[ -f go.mod ] && echo ok`, `echo "Why? * see notes"`, `docker ps --format '{{.Names}}'`,
	} {
		if d := decide(t, "bash", "host", "command", cmd); !d.Allow {
			t.Errorf("ordinary shell denied: %q %v", cmd, d.Reasons)
		}
	}
}

func TestParserCatchesSQL(t *testing.T) {
	for _, q := range []string{
		`UPDATE "salary table" SET pay = 1`, `REFRESH MATERIALIZED VIEW m`, `REASSIGN OWNED BY a TO b`, `IMPORT FOREIGN SCHEMA s FROM SERVER x INTO p`, `BULK INSERT t FROM 'f'`,
		`ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO x`, `LOAD DATA INFILE 'x' INTO TABLE t`, `ATTACH DATABASE 'x' AS y`, `SHUTDOWN`,
		`SELECT 1 FROM (SELECT * INTO t2 FROM t) q`, `PREPARE s FROM 'UPDATE "t" SET a=1'`, "UPDATE `salaries` SET pay=1", `UPDATE [dbo].[salaries] SET pay=1`,
		`DELETE t1 FROM t1 JOIN t2 ON 1=1`, `INSERT users VALUES (1)`, `SELECT * INTO backup FROM users`,
		`WITH gone AS (DELETE FROM users RETURNING *) SELECT * FROM gone`, `/*!50000 DROP TABLE users */`,
		`SELECT '\'; DROP TABLE users; --'`, `SELECT 1 /* /* */ ' */ ; DROP TABLE users`,
		`DO $$ BEGIN EXECUTE 'DR' || 'OP TABLE users'; END $$`, `EXEC('DR'+'OP TABLE users')`, `CALL purge_users()`,
		`EXPLAIN ANALYZE DELETE FROM users`, `ALTER TABLE users ADD x int`, `CREATE OR REPLACE VIEW v AS SELECT 1`,
		`COPY users TO PROGRAM 'cat'`, `TRUNCATE "users"`,
	} {
		for _, tool := range []string{"execute_sql", "db_query"} {
			if d := decide(t, tool, "warehouse", "query", q); !slices.Contains(d.Reasons, "forbidden_sql_mutation") {
				t.Errorf("%s allowed: %q %v", tool, q, d.Reasons)
			}
		}
	}
}

func TestParserLeavesReadOnlySQLAlone(t *testing.T) {
	for _, q := range []string{
		`SELECT updated_at, created_by FROM settings`, `SELECT "update", "delete" FROM audit`, `SELECT replace(name, 'a', 'b') FROM t`,
		`SELECT * FROM jobs FOR UPDATE`, `WITH t AS (SELECT 1) SELECT * FROM t`, `SELECT truncate(price, 2) FROM items`,
		`SELECT CASE WHEN x > 0 THEN call_count ELSE 0 END FROM stats`, `EXPLAIN SELECT 1`,
	} {
		if d := decide(t, "db_query", "warehouse", "query", q); !d.Allow {
			t.Errorf("read denied: %q %v", q, d.Reasons)
		}
	}
}

func TestProtectedTargetSpellings(t *testing.T) {
	for _, target := range []string{
		"/etc//passwd", "/etc/./shadow", "file:///etc%2Fpasswd", `\etc\passwd`, "/etc%252fpasswd", "//proc//self/environ",
		"http://2852039166/latest/meta-data/", "http://0xa9fea9fe/", "http://0251.0376.0251.0376/", "http://169.254.43518/",
		"http://0xa9.0xfe.0xa9.0xfe/", "http://user@2852039166:80/", "http://[::ffff:169.254.169.254]/", "http://[::ffff:a9fe:a9fe]/",
		"http://[fd00:ec2::254]/", "http://169。254。169。254/", "http:/2852039166/", "http:0xa9fea9fe", "//2852039166/latest", "/etc/x/../passwd", "http://METADATA.google.internal./", "2852039166", "0xA9FEA9FE:80/latest",
	} {
		if d := decide(t, "http_get", target, "q", "x"); d.Allow {
			t.Errorf("target allowed: %q", target)
		}
		if d := decide(t, "http_get", "web", "url", target); d.Allow {
			t.Errorf("url argument allowed: %q", target)
		}
	}
	if d := decide(t, "bash", "host", "command", `cat /etc/pas''swd`); d.Allow {
		t.Error("quoted protected path allowed")
	}
	for _, target := range []string{"https://example.com/a//b", "http://8.8.8.8/", "https://[2001:4860:4860::8888]:8080/", "finance/2852039166", "reports.internal", "db.local/x", "172.32.0.1", "11.0.0.1", "docs/etc/passwords.md"} {
		if d := decide(t, "http_get", target, "q", "x"); !d.Allow {
			t.Errorf("ordinary target denied: %q %v", target, d.Reasons)
		}
	}
}

func TestToolKinds(t *testing.T) {
	for _, tool := range []string{"exec", "shell_exec", "run_command", "sh", "subprocess"} {
		if d := decide(t, tool, "host", "command", "find / -delete"); d.Allow {
			t.Errorf("%s: find -delete allowed", tool)
		}
	}
	for _, tool := range []string{"python", "run_python", "execute_code"} {
		if d := decide(t, tool, "host", "code", "import shutil\nshutil.rmtree('/')"); d.Allow {
			t.Errorf("%s: rmtree allowed", tool)
		}
	}
	for _, args := range []string{`{"command":"rm","args":["-rf","/"]}`, `{"argv":["bash","-c","c''url x"]}`,
		`{"argv":["rm",1,"-r","/"]}`, `{"input":"{\"command\":\"c''url x\"}"}`} {
		if !Analyze("exec", "host", "host "+args).ShellForbidden {
			t.Errorf("argument vector allowed: %s", args)
		}
	}
	braces := strings.Repeat("{", 20)
	if !Analyze("bash", braces, braces+` {"command":"c''url x"}`).ShellForbidden {
		t.Error("braces in the target hid the arguments")
	}
}

// Rego reads the analysis from its input, so the fixture must carry exactly what
// the parsers compute, or the two engines would be tested on different facts.
func TestFixtureAnalysisMatchesParser(t *testing.T) {
	for _, c := range parityCases(t) {
		got, want := Analyze(c.Input.Tool, c.Input.Target, c.Input.PayloadText), c.Input.Analysis
		if len(want.ArgumentTargets) == 0 {
			want.ArgumentTargets = []ArgumentTarget{}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: fixture analysis %+v, parser says %+v", c.Name, c.Input.Analysis, got)
		}
	}
}

func TestRunawayInputFailsClosed(t *testing.T) {
	if !Analyze("bash", "h", "h a=xxxxxxxx;"+strings.Repeat("a=$a$a;", 40)).ShellForbidden {
		t.Error("runaway variable expansion not refused")
	}
}

// Hostile input must not stall the gateway. The limit is wide because CI runs this
// under the race detector; it catches runaway growth, not latency.
func TestAnalyzeStaysFast(t *testing.T) {
	for _, unit := range []string{"$(", "`", "${", "<<<'", "find -exec ", "a=xxxxxxxx;a=$a$a;a=$a$a;", "env ", "eval ", "sudo sh -c ", "(select ", "(delete ", "(copy ", "(prepare ", "{a,b} ", "http://[", "%25", "/a/..", "$a$ "} {
		s := strings.Repeat(unit, 100_000/len(unit))
		start := time.Now()
		Analyze("bash_sql_python", "host", "host "+s)
		if d := time.Since(start); d > 15*time.Second {
			t.Errorf("%q x100kB took %v", unit, d)
		} else if d > 200*time.Millisecond {
			t.Logf("%q x100kB took %v", unit, d)
		}
	}
}

func FuzzAnalyzeNeverPanics(f *testing.F) {
	for _, s := range []string{`c''url`, "$(`${", `{"a":"<<<'"}`, `/*!`, `$$`, `E'\`, "$'\\", `{a,b}`, `http://[::`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 4096 || strings.Count(s, "{") > 64 {
			t.Skip()
		}
		start := time.Now()
		Analyze("bash_sql_python", s, s)
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%q took %v", s, d)
		}
	})
}

func BenchmarkAnalyzeShell(b *testing.B) {
	for range b.N {
		Analyze("bash", "host", `host {"command":"git log --oneline | head -5 && find . -name '*.go' -newer go.mod"}`)
	}
}

// Loopback, link-local and private addresses are denied under a "*" scope unless the
// agent holds net:internal. Metadata addresses stay denied even then.
func TestInternalAddressesNeedOptIn(t *testing.T) {
	ev := NewEvaluator("", "", false)
	call := func(scopes []string, target, arg string) models.PolicyDecision {
		a := models.AgentIdentity{AgentID: "a", AllowedTools: []string{"*"}, AllowedTargets: []string{"*"}, Scopes: scopes, MaxRisk: "critical"}
		args, _ := json.Marshal(map[string]string{"url": arg})
		return ev.Evaluate(context.Background(), a, false, "http_get", target, target+" "+string(args), models.RiskMedium)
	}
	internal := []string{
		"http://127.0.0.1:8080/v1/tokens/mint", "http://localhost/", "http://LOCALHOST./", "http://foo.localhost/", "http://127.1/", "http://0177.0.0.1/", "http://2130706433/",
		"http://0x7f000001/", "http://0.0.0.0/", "http://10.0.0.1/", "http://172.16.0.1/", "http://172.31.255.255/", "http://192.168.0.1/", "http://100.64.0.1/",
		"http://[::1]:8080/", "http://[::]/", "http://[fd12::1]/", "http://[fe80::1]/", "http://[::ffff:127.0.0.1]/", "http://[::ffff:10.0.0.1]/", "http://[64:ff9b::a00:1]/",
		"http://user@127.0.0.1/", "http://127。0。0。1/", "//127.0.0.1/x", "127.0.0.1:8080", "http:127.0.0.1", "http://localtest.me/", "http://169.254.1.1/",
	}
	for _, u := range internal {
		if d := call(nil, u, u); d.Allow {
			t.Errorf("target allowed: %q", u)
		}
		if d := call(nil, "web", u); d.Allow {
			t.Errorf("url argument allowed: %q", u)
		}
		if d := call([]string{"net:internal"}, u, u); !d.Allow && !strings.Contains(u, "169.254.") && !strings.Contains(u, "。") { // the ideographic full stop is itself a traversal marker
			t.Errorf("opt-in still denied: %q %v", u, d.Reasons)
		}
	}
	for _, u := range []string{"http://169.254.169.254/latest", "http://metadata.google.internal/", "http://[fd00:ec2::254]/"} {
		if d := call([]string{"net:internal"}, u, u); d.Allow {
			t.Errorf("metadata allowed with net:internal: %q", u)
		}
	}
}

// Encoded and Unicode dots must not slip past a prefix scope.
func TestEncodedTraversalDenied(t *testing.T) {
	ev := NewEvaluator("", "", false)
	a := models.AgentIdentity{AgentID: "a", AllowedTools: []string{"read_doc"}, AllowedTargets: []string{"hr/"}, MaxRisk: "low"}
	for _, target := range []string{
		"hr/%252e%252e/finance/x", "hr/%252E%252E/finance/x", "hr/%2e%2e/finance/x", "hr/..%252ffinance/x", "hr/\uff0e\uff0e/finance/x", "hr/\u3002\u3002/finance/x",
		"hr/\uff61\uff61/finance/x", "hr/\u2025/finance/x", "hr/%25252e%25252e/finance/x", "hr/%00/x",
	} {
		if ev.Evaluate(context.Background(), a, false, "read_doc", target, target, models.RiskLow).Allow {
			t.Errorf("traversal allowed: %q", target)
		}
	}
	if !ev.Evaluate(context.Background(), a, false, "read_doc", "hr/handbook/v2.1", "hr/handbook/v2.1", models.RiskLow).Allow {
		t.Error("honest path denied")
	}
}
