package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Mirrors sentinel/launchers.py: package launchers that download whatever version is current.
var (
	launchers = map[string][]string{
		"npx": nil, "pnpx": nil, "bunx": nil, "uvx": nil,
		"pipx": {"run"}, "npm": {"exec", "x"}, "pnpm": {"dlx"}, "yarn": {"dlx"}, "bun": {"x"}, "uv": {"tool run"},
	}
	exactVersionRE = regexp.MustCompile(`(?:@|==)v?\d+\.\d+\.\d+[\w.+\-]*$`)
	launcherExtRE  = regexp.MustCompile(`\.(?:cmd|exe|ps1)$`)
)

func floatingPackageIssue(command []string) string {
	if len(command) == 0 {
		return ""
	}
	base := command[0][strings.LastIndexAny(command[0], `/\`)+1:]
	subs, ok := launchers[launcherExtRE.ReplaceAllString(strings.ToLower(base), "")]
	if !ok {
		return ""
	}
	args := command[1:]
	if subs != nil {
		matched := false
		for _, s := range subs {
			if want := strings.Fields(s); len(args) >= len(want) && strings.Join(args[:len(want)], " ") == s {
				args, matched = args[len(want):], true
				break
			}
		}
		if !matched {
			return ""
		}
	}
	var specs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if (a == "-p" || a == "--package" || a == "--from" || a == "--spec") && i+1 < len(args) {
			i++
			specs = append(specs, args[i])
		} else if strings.HasPrefix(a, "--package=") || strings.HasPrefix(a, "--from=") || strings.HasPrefix(a, "--spec=") {
			specs = append(specs, a[strings.IndexByte(a, '=')+1:])
		} else if !strings.HasPrefix(a, "-") {
			if len(specs) == 0 {
				specs = append(specs, a)
			}
			break
		}
	}
	for _, s := range specs {
		if !exactVersionRE.MatchString(s) {
			return fmt.Sprintf("package '%s' has no exact version, so it can run different code on every start", s)
		}
	}
	return ""
}

func refuseFloating(command []string, allow bool) bool {
	issue := floatingPackageIssue(command)
	if issue == "" {
		return false
	}
	if allow {
		fmt.Fprintf(os.Stderr, "[mcp-sentinel] WARNING: %s (allowed by --allow-floating)\n", issue)
		return false
	}
	fmt.Fprintf(os.Stderr, "[mcp-sentinel] REFUSED: %s. Use name@1.2.3, or install it and run its entry file. Override with --allow-floating.\n", issue)
	return true
}

// --- Code files of the server's own package ---

const maxCodeFiles = 20000

var (
	codeSuffixes = set(".py", ".pyw", ".pyd", ".pth", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".node",
		".wasm", ".so", ".dll", ".dylib", ".exe", ".jar", ".class", ".rb", ".php", ".pl", ".lua", ".sh", ".ps1", ".bat", ".cmd")
	skipDirs = set(".git", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", "node_modules")
)

// packageCodeFiles lists the code files next to and below a script: under the nearest folder (up to 3 levels) that has a
// manifest or lockfile, otherwise under the script's own folder. Installed dependencies are not included.
func packageCodeFiles(script string) []string {
	shared := map[string]bool{filepath.Clean(os.TempDir()): true, filepath.VolumeName(script) + string(filepath.Separator): true}
	if home, err := os.UserHomeDir(); err == nil {
		shared[filepath.Clean(home)] = true
	}
	root := filepath.Dir(script)
search:
	for dir, i := root, 0; i < 3 && !shared[dir]; dir, i = filepath.Dir(dir), i+1 {
		for _, lf := range lockfiles {
			if fi, err := os.Stat(filepath.Join(dir, lf)); err == nil && !fi.IsDir() {
				root = dir
				break search
			}
		}
	}
	var files []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != root && (skipDirs[d.Name()] || shared[root]) {
				return filepath.SkipDir
			}
			return nil
		}
		if codeSuffixes[strings.ToLower(filepath.Ext(p))] {
			if len(files) >= maxCodeFiles {
				fmt.Fprintf(os.Stderr, "[mcp-sentinel] WARNING: more than %d code files under %s; the rest are NOT pinned\n", maxCodeFiles, root)
				return filepath.SkipAll
			}
			files = append(files, p)
		}
		return nil
	})
	return files
}
