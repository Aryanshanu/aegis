package policy

// Paths and addresses are compared in one canonical spelling, so /etc//passwd and
// http://2852039166/ are seen for what they are. Canonical forms are only used to
// deny; allowed_targets prefixes are matched against the target as sent.

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var blockedTargets = []string{"/etc/passwd", "/etc/shadow", "/proc/", "169.254.169.254", "metadata.google.internal"}

const metadataIPv4 = 0xA9FEA9FE // 169.254.169.254

var (
	percentByte = regexp.MustCompile(`%[0-9a-f]{2}`)
	slashRuns   = regexp.MustCompile(`/{2,}`)
	// HTTP clients also accept "http:host" and "http:/host".
	urlHost   = regexp.MustCompile(`(?:https?:/*|[a-z][a-z0-9+.\-]*://)([^/?#\s"'<>]+)`)
	parentDir = regexp.MustCompile(`/[^/]+/\.\./`)
)

// fold lower-cases, undoes two layers of percent-encoding and maps fullwidth
// characters and ideographic full stops to ASCII.
func fold(s string) string {
	s = strings.ToLower(s)
	for range 2 {
		s = percentByte.ReplaceAllStringFunc(s, func(m string) string {
			n, _ := strconv.ParseUint(m[1:], 16, 8)
			return strings.ToLower(string(rune(n)))
		})
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xFF01 && r <= 0xFF5E:
			return r - 0xFEE0
		case r == '。' || r == '｡':
			return '.'
		case r == '\\':
			return '/'
		}
		return r
	}, s)
}

func canonicalPath(s string) string {
	s = slashRuns.ReplaceAllString(s, "/")
	for strings.Contains(s, "/./") {
		s = strings.ReplaceAll(s, "/./", "/")
	}
	for range 16 {
		if !parentDir.MatchString(s) {
			break
		}
		s = parentDir.ReplaceAllString(s, "/")
	}
	return s
}

// parseIPv4 reads every spelling inet_aton accepts: 1 to 4 parts, each decimal,
// octal (leading 0) or hex (0x), the last part filling the remaining bytes.
func parseIPv4(s string) (uint64, bool) {
	parts := strings.Split(s, ".")
	if len(parts) > 4 {
		return 0, false
	}
	var out uint64
	for i, p := range parts {
		base := 10
		switch {
		case strings.HasPrefix(p, "0x"):
			p, base = p[2:], 16
		case len(p) > 1 && p[0] == '0':
			base = 8
		}
		n, err := strconv.ParseUint(p, base, 64)
		if err != nil {
			return 0, false
		}
		bits := 8
		if i == len(parts)-1 {
			bits = 8 * (5 - len(parts))
		}
		if n >= 1<<bits {
			return 0, false
		}
		out = out<<bits | n
	}
	return out, true
}

// parseIPv6 returns the eight groups of an address, or false.
func parseIPv6(s string) ([]uint64, bool) {
	s, _, _ = strings.Cut(s, "%")
	if !strings.Contains(s, ":") {
		return nil, false
	}
	if i := strings.LastIndexByte(s, ':'); strings.Contains(s[i+1:], ".") {
		v4, ok := parseIPv4(s[i+1:])
		if !ok {
			return nil, false
		}
		s = s[:i+1] + strconv.FormatUint(v4>>16, 16) + ":" + strconv.FormatUint(v4&0xffff, 16)
	}
	head, tail, compressed := strings.Cut(s, "::")
	groups := func(part string) ([]uint64, bool) {
		var out []uint64
		if part == "" {
			return out, true
		}
		for _, g := range strings.Split(part, ":") {
			n, err := strconv.ParseUint(g, 16, 64)
			if err != nil || n > 0xffff {
				return nil, false
			}
			out = append(out, n)
		}
		return out, true
	}
	a, ok1 := groups(head)
	b, ok2 := groups(tail)
	if !ok1 || !ok2 || len(a)+len(b) > 8 || (!compressed && len(a) != 8) {
		return nil, false
	}
	for len(a)+len(b) < 8 {
		a = append(a, 0)
	}
	return append(a, b...), true
}

// metadataHost reports whether host names a cloud metadata service in any spelling.
func metadataHost(host string) bool {
	if i := strings.LastIndexByte(host, '@'); i >= 0 {
		host = host[i+1:]
	}
	if rest, ok := strings.CutPrefix(host, "["); ok {
		host, _, _ = strings.Cut(rest, "]")
	} else if strings.Count(host, ":") == 1 {
		host, _, _ = strings.Cut(host, ":")
	}
	host = strings.TrimRight(host, ".")
	if host == "metadata.google.internal" {
		return true
	}
	if v4, ok := parseIPv4(host); ok {
		return v4 == metadataIPv4
	}
	v6, ok := parseIPv6(host)
	if !ok {
		return false
	}
	// fd00:ec2::254, and 169.254.169.254 mapped, translated or NAT64 embedded.
	if slices.Equal(v6, []uint64{0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x254}) {
		return true
	}
	return v6[6]<<16|v6[7] == metadataIPv4
}

// protectedTarget checks the target, every argument string, every dequoted shell
// word and every address-like value.
func protectedTarget(target string, texts, words, hosts []string) bool {
	for gi, group := range [][]string{{target}, texts, words} {
		for _, s := range group {
			f := fold(s)
			p := canonicalPath(f)
			for _, blocked := range blockedTargets {
				if strings.Contains(p, blocked) {
					return true
				}
			}
			// /etc/pass?d, /etc/{passwd,shadow}: whole words, or absolute tokens inside text.
			if gi != 1 && globProtected(p) {
				return true
			}
			if strings.ContainsAny(p, "*?[]{") {
				for _, m := range globToken.FindAllStringSubmatch(p, 64) {
					if globProtected(trailing.ReplaceAllString(m[1], "")) {
						return true
					}
				}
			}
			for _, m := range urlHost.FindAllStringSubmatch(f, 32) {
				if metadataHost(m[1]) || strings.TrimRight(m[1], ".") == "metadata" {
					return true
				}
			}
		}
	}
	// A bare address: the target or a host-like argument without a scheme.
	for _, s := range append([]string{target}, hosts...) {
		f := strings.TrimSpace(fold(s))
		if strings.Contains(f, "://") {
			continue
		}
		if strings.HasPrefix(f, "//") { // protocol-relative
			f = strings.TrimLeft(f, "/")
		}
		if i := strings.IndexAny(f, "/?#"); i >= 0 {
			f = f[:i]
		}
		if metadataHost(f) {
			return true
		}
	}
	return false
}
