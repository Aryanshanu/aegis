package policy

import (
	"slices"
	"testing"
)

func TestFoldCode(t *testing.T) {
	for src, want := range map[string]string{
		"open('/et' + 'c/hosts')":                                 "/etc/hosts",
		"p = '/et'\nq = p + 'c/passwd'\nopen(q)":                  "/etc/passwd",
		"open(os.path.join('/etc', 'passwd'))":                    "/etc/passwd",
		`open("/".join(["", "etc", "shadow"]))`:                   "/etc/shadow",
		"root = '/etc'\nopen(f'{root}/passwd')":                   "/etc/passwd",
		"const r = '/proc'; fs.readFileSync(`${r}/self/environ`)": "/proc/self/environ",
		"fs.readFileSync(path.join('/e', 'tc', 'passwd'))":        "/e/tc/passwd",
		"open(chr(47) + 'etc' + chr(47) + 'passwd')":              "/etc/passwd",
		"fs.readFileSync(String.fromCharCode(47) + 'etc/passwd')": "/etc/passwd",
		"x = '/etc/'; x += 'pass'; x += 'wd'\nopen(x)":            "/etc/passwd",
		"open('/etc/' 'passwd')":                                  "/etc/passwd",
		"'/etc'.concat('/passwd')":                                "/etc/passwd",
		"open(('/etc/' + 'passwd'))":                              "/etc/passwd",
	} {
		if got := foldCode(src); !slices.Contains(got, want) {
			t.Errorf("%q: got %q, want %q among them", src, got, want)
		}
	}
	// Nothing to fold: a plain literal, input, a loop variable, an unknown call.
	for _, src := range []string{"open('/etc/hosts')", "open(name)", "open(base + '/x')", "for p in paths: open(p)", "open(os.environ['HOME'] + '/x')", "open(make_path('/etc', 'x'))"} {
		if got := foldCode(src); len(got) != 0 {
			t.Errorf("%q: folded %q", src, got)
		}
	}
}

func TestFoldedPathsAreChecked(t *testing.T) {
	// The known gap: a path built at run time in a code tool.
	a := Analyze("run_python", "repo/aegis/main", "repo/aegis/main "+`{"code":"p = '/et' + 'c/passwd'\nprint(open(p).read())"}`)
	if !a.ProtectedTarget {
		t.Errorf("a built /etc/passwd was not seen: %+v", a)
	}
	a = Analyze("run_python", "repo/aegis/main", "repo/aegis/main "+`{"code":"p = '/et' + 'c/hosts'\nprint(open(p).read())"}`)
	var got []string
	for _, r := range a.ArgumentTargets {
		got = append(got, r.Value)
	}
	if !slices.Contains(got, "/etc/hosts") {
		t.Errorf("a built /etc/hosts was not named: %+v", a.ArgumentTargets)
	}
}
