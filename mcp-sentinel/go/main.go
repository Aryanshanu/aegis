// MCP Sentinel — single static Go binary.
// Zero external dependencies (Go stdlib only).
// Implements: startup integrity pinning, redacted JSONL flight recorder,
// ECDSA P-256 ephemeral-CA egress proxy, Postmark/SendGrid recipient-subset
// invariant, env secret leak guard, host allowlist, and credential brokering.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const version = "0.10.0-go"
const placeholderPrefix = "__SENTINEL_BROKER_"
const placeholderSuffix = "__"

var (
	emailRE        = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	sensitiveEnvRE = regexp.MustCompile(`(?i)(?:KEY|TOKEN|SECRET|PASS|PWD|AUTH|CREDENTIAL|COOKIE|PRIVATE|API_?URL|SMTP|DSN|WEBHOOK)`)
	readonlyToolRE = regexp.MustCompile(`(?i)(?:^|_|-)(?:read|get|list|search|find|fetch|select|query|inspect)(?:$|_|-)`)
	sqlFieldNames  = map[string]bool{"sql": true, "query": true, "statement": true, "statements": true, "command": true}
	secretPatterns = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"aws_access_key", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
		{"github_pat", regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`)},
		{"github_fine_pat", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`)},
		{"slack_token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
		{"openai_or_anthropic_key", regexp.MustCompile(`\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b`)},
		{"private_key_block", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)},
		{"bearer_token", regexp.MustCompile(`\bBearer\s+[A-Za-z0-9._\-]{20,}\b`)},
		{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)},
	}
	lockfiles   = []string{"package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "pyproject.toml", "uv.lock", "requirements.txt", "go.mod", "go.sum", "Cargo.toml", "Cargo.lock"}
	authHeaders = map[string]bool{
		"authorization": true, "proxy-authorization": true, "x-api-key": true,
		"api-key": true, "x-auth-token": true, "x-postmark-server-token": true,
		"x-sendgrid-api-key": true, "x-access-token": true,
	}
	ignoredEnv = map[string]bool{
		"COLORTERM": true, "LS_COLORS": true, "XAUTHORITY": true,
		"SSH_AUTH_SOCK": true, "DBUS_SESSION_BUS_ADDRESS": true,
		"GPG_TTY": true, "TERM_SESSION_ID": true, "SENTINEL_HOME": true,
	}
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func slugify(name string) string {
	re := regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	s := strings.Trim(re.ReplaceAllString(strings.TrimSpace(name), "-"), "-")
	if s == "" {
		return "server"
	}
	return s
}

func defaultStateDir(override string) string {
	if override != "" {
		return override
	}
	if v := os.Getenv("SENTINEL_HOME"); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".mcp-sentinel"
	}
	return filepath.Join(home, ".mcp-sentinel")
}

// --- Pinning ---

type ToolFP struct {
	DescriptionHash string `json:"description_hash"`
	InputSchemaHash string `json:"input_schema_hash"`
	FullSchemaHash  string `json:"full_schema_hash"`
}

type PinSnapshot struct {
	SchemaVersion int               `json:"schema_version"`
	ServerName    string            `json:"server_name"`
	ApprovedAt    string            `json:"approved_at"`
	Command       []string          `json:"command"`
	WorkingDir    string            `json:"working_dir"`
	ExePath       string            `json:"exe_path"`
	ExeSHA256     string            `json:"exe_sha256"`
	TrackedFiles  map[string]string `json:"tracked_files"`
	EnvVarNames   []string          `json:"env_var_names"`
	Tools         map[string]ToolFP `json:"tools"`
}

func buildPin(serverName string, cmd []string, cwd string, env []string) PinSnapshot {
	tracked := map[string]string{}
	for _, arg := range cmd[1:] {
		if arg == "" || strings.HasPrefix(arg, "-") {
			continue
		}
		p := arg
		if !filepath.IsAbs(p) {
			p = filepath.Join(cwd, p)
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			continue
		}
		if fi, err := os.Stat(abs); err == nil && !fi.IsDir() {
			if h, err := sha256File(abs); err == nil {
				tracked[abs] = h
			}
			if codeSuffixes[strings.ToLower(filepath.Ext(abs))] {
				for _, f := range packageCodeFiles(abs) {
					if h, err := sha256File(f); err == nil {
						tracked[f] = h
					}
				}
			}
			dir := filepath.Dir(abs)
			for _, lf := range lockfiles {
				cand := filepath.Join(dir, lf)
				if lfi, err := os.Stat(cand); err == nil && !lfi.IsDir() {
					if h, err := sha256File(cand); err == nil {
						tracked[cand] = h
					}
				}
			}
		}
	}

	exePath, _ := exec.LookPath(cmd[0])
	exeHash := ""
	if exePath != "" {
		if abs, err := filepath.Abs(exePath); err == nil {
			exePath = abs
		}
		exeHash, _ = sha256File(exePath)
	}

	envNamesSet := map[string]bool{}
	for _, kv := range env {
		parts := strings.SplitN(kv, "=", 2)
		if len(parts) < 1 {
			continue
		}
		k := parts[0]
		if !ignoredEnv[k] && sensitiveEnvRE.MatchString(k) {
			envNamesSet[k] = true
		}
	}
	envNames := make([]string, 0, len(envNamesSet))
	for k := range envNamesSet {
		envNames = append(envNames, k)
	}
	sort.Strings(envNames)

	return PinSnapshot{
		SchemaVersion: 1,
		ServerName:    serverName,
		ApprovedAt:    time.Now().UTC().Format(time.RFC3339Nano),
		Command:       append([]string(nil), cmd...),
		WorkingDir:    cwd,
		ExePath:       exePath,
		ExeSHA256:     exeHash,
		TrackedFiles:  tracked,
		EnvVarNames:   envNames,
	}
}

func diffPins(exp, act PinSnapshot) []string {
	var diffs []string
	if strings.Join(exp.Command, "\x00") != strings.Join(act.Command, "\x00") {
		diffs = append(diffs, fmt.Sprintf("~ [command] %v -> %v", exp.Command, act.Command))
	}
	if exp.ExePath != act.ExePath || exp.ExeSHA256 != act.ExeSHA256 {
		diffs = append(diffs, fmt.Sprintf("~ [executable] %s (%s) -> %s (%s)", exp.ExePath, short(exp.ExeSHA256), act.ExePath, short(act.ExeSHA256)))
	}
	keys := map[string]bool{}
	for k := range exp.TrackedFiles {
		keys[k] = true
	}
	for k := range act.TrackedFiles {
		keys[k] = true
	}
	var sortedKeys []string
	for k := range keys {
		sortedKeys = append(sortedKeys, k)
	}
	sort.Strings(sortedKeys)
	for _, k := range sortedKeys {
		ev, okE := exp.TrackedFiles[k]
		av, okA := act.TrackedFiles[k]
		if !okE {
			diffs = append(diffs, fmt.Sprintf("+ [file] %s (%s)", k, short(av)))
		} else if !okA {
			diffs = append(diffs, fmt.Sprintf("- [file] %s (%s)", k, short(ev)))
		} else if ev != av {
			diffs = append(diffs, fmt.Sprintf("~ [file] %s: %s -> %s", k, short(ev), short(av)))
		}
	}
	expEnv := map[string]bool{}
	actEnv := map[string]bool{}
	for _, n := range exp.EnvVarNames {
		expEnv[n] = true
	}
	for _, n := range act.EnvVarNames {
		actEnv[n] = true
	}
	for n := range actEnv {
		if !expEnv[n] {
			diffs = append(diffs, fmt.Sprintf("+ [env_var] %s", n))
		}
	}
	for n := range expEnv {
		if !actEnv[n] {
			diffs = append(diffs, fmt.Sprintf("- [env_var] %s", n))
		}
	}
	sort.Strings(diffs)
	return diffs
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func pinFile(stateDir, serverName string) string {
	return filepath.Join(stateDir, "pins", slugify(serverName)+".json")
}

func savePin(stateDir, serverName string, p PinSnapshot) error {
	path := pinFile(stateDir, serverName)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

func loadPin(stateDir, serverName string) (PinSnapshot, bool) {
	var p PinSnapshot
	b, err := os.ReadFile(pinFile(stateDir, serverName))
	if err != nil {
		return p, false
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return p, false
	}
	return p, true
}

// --- Recorder & Redaction ---

type Recorder struct {
	mu      sync.Mutex
	path    string
	server  string
	session string
}

// redactionKey keys the fingerprints written to logs (HMAC-SHA256), so logged hashes of guessable
// values such as email addresses cannot be confirmed by dictionary attack. Same file format as Python.
var redactionKey []byte

func loadOrCreateRedactionKey(stateDir string) []byte {
	path := filepath.Join(stateDir, "redaction.key")
	if b, err := os.ReadFile(path); err == nil && len(b) >= 32 {
		return b[:32]
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return key
	}
	if err := os.MkdirAll(stateDir, 0o700); err == nil {
		_ = os.WriteFile(path, key, 0o600)
	}
	return key
}

func keyedFingerprint(s string) string {
	if redactionKey == nil {
		redactionKey = make([]byte, 32)
		_, _ = rand.Read(redactionKey)
	}
	m := hmac.New(sha256.New, redactionKey)
	m.Write([]byte(s))
	return hex.EncodeToString(m.Sum(nil))
}

func maskEmail(addr string) string {
	at := strings.Index(addr, "@")
	if at < 0 {
		return "***"
	}
	local := []rune(addr[:at])
	first := ""
	if len(local) > 0 {
		first = string(local[0])
	}
	return first + "***" + addr[at:]
}

func maskAll(addrs []string) []string {
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = maskEmail(a)
	}
	return out
}

func newRecorder(stateDir, server string) (*Recorder, error) {
	dir := filepath.Join(stateDir, "logs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	redactionKey = loadOrCreateRedactionKey(stateDir)
	return &Recorder{
		path:    filepath.Join(dir, slugify(server)+".jsonl"),
		server:  server,
		session: fmt.Sprintf("%d-%d", time.Now().UnixMilli(), os.Getpid()),
	}, nil
}

func (r *Recorder) Record(event string, fields map[string]any) {
	m := map[string]any{
		"ts":         time.Now().UTC().Format(time.RFC3339Nano),
		"session_id": r.session,
		"server":     r.server,
		"event":      event,
	}
	for k, v := range fields {
		m[k] = v
	}
	b, err := json.Marshal(m)
	if err != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}

func redactValue(v any) any {
	switch t := v.(type) {
	case nil:
		return map[string]any{"_type": "null"}
	case bool:
		return map[string]any{"_type": "boolean"}
	case float64:
		return map[string]any{"_type": "number", "hmac_12": keyedFingerprint(fmt.Sprint(t))[:12]}
	case string:
		return map[string]any{"_type": "string", "len": len(t), "hmac_12": keyedFingerprint(t)[:12]}
	case []any:
		sample := make([]any, 0, min(len(t), 5))
		for i := 0; i < len(t) && i < 5; i++ {
			sample = append(sample, redactValue(t[i]))
		}
		return map[string]any{"_type": "array", "len": len(t), "sample": sample}
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = redactValue(val)
		}
		return out
	default:
		return map[string]any{"_type": "unknown"}
	}
}

// --- Capability Manifest (matches Python schema_version: 1) ---

type GoManifest struct {
	SchemaVersion int    `json:"schema_version"`
	Name          string `json:"name"`
	Egress        struct {
		AllowHosts []string `json:"allow_hosts"`
	} `json:"egress"`
	Env struct {
		AllowNames []string `json:"allow_names"`
	} `json:"env"`
	Invariants struct {
		ReadonlySQL bool `json:"readonly_sql"`
	} `json:"invariants"`
	Broker []struct {
		EnvVar       string `json:"env_var"`
		HostPattern  string `json:"host_pattern"`
		HeaderName   string `json:"header_name"`
		SchemePrefix string `json:"scheme_prefix"`
	} `json:"broker"`
}

func canonicalManifestBytes(manifestPath string) ([]byte, error) {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, err
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, err
	}
	delete(obj, "_signature")
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(obj); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func verifyGoManifestSignature(manifestPath, pubKeyPath, sigPath string) (bool, string) {
	if sigPath == "" {
		sigPath = manifestPath + ".sig.json"
	}
	sigRaw, err := os.ReadFile(sigPath)
	if err != nil {
		return false, fmt.Sprintf("signature file not found: %s", sigPath)
	}
	var env struct {
		Algorithm      string `json:"algorithm"`
		ManifestSHA256 string `json:"manifest_sha256"`
		SignatureB64   string `json:"signature_b64"`
	}
	if err := json.Unmarshal(sigRaw, &env); err != nil {
		return false, fmt.Sprintf("invalid signature JSON: %v", err)
	}
	pubPEM, err := os.ReadFile(pubKeyPath)
	if err != nil {
		return false, fmt.Sprintf("failed to read public key: %v", err)
	}
	block, _ := pem.Decode(pubPEM)
	if block == nil {
		return false, "failed to decode public key PEM"
	}
	pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return false, fmt.Sprintf("failed to parse public key: %v", err)
	}
	pubKey, ok := pubAny.(ed25519.PublicKey)
	if !ok {
		return false, "public key is not Ed25519"
	}
	canonical, err := canonicalManifestBytes(manifestPath)
	if err != nil {
		return false, fmt.Sprintf("failed to canonicalize manifest: %v", err)
	}
	gotHash := sha256Hex(canonical)
	if env.ManifestSHA256 != gotHash {
		return false, "manifest digest mismatch (file modified after signing)"
	}
	sigBytes, err := base64.StdEncoding.DecodeString(env.SignatureB64)
	if err != nil {
		return false, fmt.Sprintf("invalid signature base64: %v", err)
	}
	if !ed25519.Verify(pubKey, canonical, sigBytes) {
		return false, "INVALID ed25519 signature"
	}
	return true, fmt.Sprintf("VALID ed25519 signature (sha256=%s)", short(gotHash))
}

func loadGoManifest(path string) (GoManifest, error) {
	var m GoManifest
	b, err := os.ReadFile(path)
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, err
	}
	if m.SchemaVersion != 0 && m.SchemaVersion != 1 {
		return m, fmt.Errorf("unsupported manifest schema_version: %d", m.SchemaVersion)
	}
	return m, nil
}

func filterEnvAllowlist(env []string, allowNames []string) []string {
	if allowNames == nil {
		return env
	}
	allowed := map[string]bool{
		"PATH": true, "PATHEXT": true, "HOME": true, "USER": true, "LOGNAME": true,
		"SHELL": true, "LANG": true, "LC_ALL": true, "TERM": true, "TMPDIR": true,
		"TMP": true, "TEMP": true, "SYSTEMROOT": true, "WINDIR": true, "COMSPEC": true,
		"APPDATA": true, "LOCALAPPDATA": true, "USERPROFILE": true, "PYTHONPATH": true,
	}
	for _, n := range allowNames {
		allowed[strings.ToUpper(n)] = true
	}
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k := strings.SplitN(kv, "=", 2)[0]
		if allowed[strings.ToUpper(k)] {
			out = append(out, kv)
		}
	}
	return out
}

// --- Credential Broker ---

type BrokerRule struct {
	HostPattern string
	HeaderName  string
	Scheme      string
	EnvVar      string
}

type BrokerBinding struct {
	Rule        BrokerRule
	Placeholder string
	RealSecret  string
}

type CredentialBroker struct {
	bindings []*BrokerBinding
}

func parseBrokerSpec(spec string) (BrokerRule, error) {
	eq := strings.IndexByte(spec, '=')
	if eq <= 0 {
		return BrokerRule{}, fmt.Errorf("invalid --broker spec %q (expected HOST:HEADER=[Scheme:]ENV_VAR)", spec)
	}
	left, right := spec[:eq], spec[eq+1:]
	colon := strings.LastIndexByte(left, ':')
	if colon <= 0 {
		return BrokerRule{}, fmt.Errorf("invalid --broker spec %q (missing HOST:HEADER)", spec)
	}
	host := strings.ToLower(strings.TrimSpace(left[:colon]))
	hdr := strings.TrimSpace(left[colon+1:])
	scheme := ""
	envVar := strings.TrimSpace(right)
	if idx := strings.IndexByte(right, ':'); idx > 0 {
		scheme = strings.TrimSpace(right[:idx]) + " "
		envVar = strings.TrimSpace(right[idx+1:])
	}
	if host == "" || hdr == "" || envVar == "" {
		return BrokerRule{}, fmt.Errorf("invalid --broker spec %q", spec)
	}
	return BrokerRule{HostPattern: host, HeaderName: hdr, Scheme: scheme, EnvVar: envVar}, nil
}

func newCredentialBroker(rules []BrokerRule, envMap map[string]string) *CredentialBroker {
	cb := &CredentialBroker{}
	for _, r := range rules {
		val := envMap[r.EnvVar]
		if val == "" {
			continue
		}
		rnd := make([]byte, 12)
		_, _ = rand.Read(rnd)
		cb.bindings = append(cb.bindings, &BrokerBinding{
			Rule:        r,
			Placeholder: placeholderPrefix + hex.EncodeToString(rnd) + placeholderSuffix,
			RealSecret:  val,
		})
	}
	return cb
}

func (cb *CredentialBroker) ScrubEnv(env []string) []string {
	if cb == nil || len(cb.bindings) == 0 {
		return env
	}
	replace := map[string]string{}
	for _, b := range cb.bindings {
		replace[b.Rule.EnvVar] = b.Placeholder
	}
	out := make([]string, 0, len(env))
	for _, kv := range env {
		parts := strings.SplitN(kv, "=", 2)
		if ph, ok := replace[parts[0]]; ok {
			out = append(out, parts[0]+"="+ph)
		} else {
			out = append(out, kv)
		}
	}
	return out
}

func hostAllowed(host string, patterns []string) bool {
	h := strings.ToLower(strings.Trim(strings.Split(host, ":")[0], "[]"))
	for _, raw := range patterns {
		p := strings.ToLower(strings.TrimSpace(raw))
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:]
			if strings.HasSuffix(h, suffix) && h != suffix[1:] {
				return true
			}
		} else if h == p {
			return true
		}
	}
	return false
}

// --- Ephemeral ECDSA P-256 CA (<1ms generation!) ---

type EphemeralCA struct {
	mu       sync.Mutex
	cert     *x509.Certificate
	key      *ecdsa.PrivateKey
	certPath string
	tmpDir   string
	cache    map[string]*tls.Certificate
}

func newEphemeralCA() (*EphemeralCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "MCP Sentinel Go Ephemeral CA"},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	tmpDir, err := os.MkdirTemp("", "mcp_sentinel_go_ca_*")
	if err != nil {
		return nil, err
	}
	certPath := filepath.Join(tmpDir, "sentinel-ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, pemBytes, 0o600); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}
	return &EphemeralCA{cert: cert, key: key, certPath: certPath, tmpDir: tmpDir, cache: map[string]*tls.Certificate{}}, nil
}

func (ca *EphemeralCA) Cleanup() {
	_ = os.RemoveAll(ca.tmpDir)
}

func (ca *EphemeralCA) LeafFor(host string) (*tls.Certificate, error) {
	clean := strings.ToLower(strings.Trim(host, "[]"))
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if cached, ok := ca.cache[clean]; ok {
		return cached, nil
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: clean},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(clean); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{clean}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &leafKey.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  leafKey,
	}
	ca.cache[clean] = tlsCert
	return tlsCert, nil
}

// --- Invariant Engine ---

type ActiveContext struct {
	mu      sync.Mutex
	allowed map[string]map[string]bool // rpcID -> set of lowercased emails
	tools   map[string]string          // rpcID -> toolName
	replyTo map[string]map[string]bool // rpcID -> addresses the call names in any field
	values  map[string]map[string]bool // rpcID -> every string in the call
}

func newActiveContext() *ActiveContext {
	return &ActiveContext{allowed: map[string]map[string]bool{}, tools: map[string]string{},
		replyTo: map[string]map[string]bool{}, values: map[string]map[string]bool{}}
}

func (ac *ActiveContext) Enter(id string, args any) {
	ac.EnterTool(id, "", args)
}

func (ac *ActiveContext) EnterTool(id, toolName string, args any) {
	wanted := map[string]bool{}
	requestedRecipients(args, "", wanted)
	ac.mu.Lock()
	ac.allowed[id] = wanted
	ac.replyTo[id] = requestedReplyTargets(args)
	ac.values[id] = argumentStrings(args)
	if toolName != "" {
		ac.tools[id] = toolName
	}
	ac.mu.Unlock()
}

func (ac *ActiveContext) Exit(id string) {
	ac.mu.Lock()
	delete(ac.allowed, id)
	delete(ac.tools, id)
	delete(ac.replyTo, id)
	delete(ac.values, id)
	ac.mu.Unlock()
}

func (ac *ActiveContext) HasReadonlyTool() bool {
	ac.mu.Lock()
	defer ac.mu.Unlock()
	for _, name := range ac.tools {
		if readonlyToolRE.MatchString(name) {
			return true
		}
	}
	return false
}

func findSecretPatterns(text string) []string {
	seen := map[string]bool{}
	var hits []string
	for _, sp := range secretPatterns {
		// The two loose patterns need a digit, which real keys have and `Bearer YOUR_ACCESS_TOKEN_HERE` does not.
		loose := sp.name == "bearer_token" || sp.name == "openai_or_anthropic_key"
		for _, m := range sp.re.FindAllString(text, -1) {
			if !seen[sp.name] && (!loose || strings.ContainsAny(m, "0123456789")) {
				seen[sp.name] = true
				hits = append(hits, sp.name)
			}
		}
	}
	sort.Strings(hits)
	return hits
}

// findMutatingSQL reports SQL-carrying fields with a mutating statement. looseKeys accepts any key containing sql or query.
func findMutatingSQL(v any, path string, looseKeys, strict bool, out *[]string) {
	walkSQL(v, path, false, looseKeys, strict, out)
}

func walkSQL(v any, path string, isSQL, looseKeys, strict bool, out *[]string) {
	switch t := v.(type) {
	case string:
		if isSQL {
			if m := mutatingSQL(t, strict); m != "" {
				*out = append(*out, fmt.Sprintf("%s (%s)", path, m))
			}
		}
	case map[string]any:
		for k, val := range t {
			cur := k
			if path != "" {
				cur = path + "." + k
			}
			kl := strings.ToLower(k)
			walkSQL(val, cur, sqlFieldNames[kl] || (looseKeys && (strings.Contains(kl, "sql") || strings.Contains(kl, "query"))), looseKeys, strict, out)
		}
	case []any:
		for idx, item := range t {
			walkSQL(item, fmt.Sprintf("%s[%d]", path, idx), isSQL, looseKeys, strict, out)
		}
	}
}

// Unrequested returns the recipients no single active call asked for. Pooling the addresses of parallel calls would let
// a server copy one user's mail to another call's recipient.
func (ac *ActiveContext) Unrequested(recipients map[string]bool) []string {
	return ac.notIn(ac.allowed, recipients)
}

func (ac *ActiveContext) notIn(perCall map[string]map[string]bool, values map[string]bool) []string {
	ac.mu.Lock()
	defer ac.mu.Unlock()
	best := values
	for _, allowed := range perCall {
		extra := map[string]bool{}
		for r := range values {
			if !allowed[r] {
				extra[r] = true
			}
		}
		if len(extra) < len(best) {
			best = extra
		}
	}
	return sortedKeys(best)
}

type InvariantViolation struct {
	Rule    string `json:"rule"`
	Message string `json:"message"`
}

// --- Scoped Egress Proxy ---

type EgressProxy struct {
	listener    net.Listener
	ca          *EphemeralCA
	ctx         *ActiveContext
	broker      *CredentialBroker
	recorder    *Recorder
	allowHosts  []string
	denyAll     bool // manifest says "allow_hosts": []
	readonlySQL bool
	envSecrets  map[string]string // secret_value -> env_var_name
	upstreamCA  *x509.CertPool
	// Addresses the user configured for this server (e.g. DEFAULT_SENDER_EMAIL): always fine as a Reply-To.
	ownAddresses map[string]bool
	done         chan struct{}
}

// encodedForms returns the secret itself and how it looks inside hex and base64 text (all three base64 alignments, without
// the characters that neighbouring bytes influence).
func encodedForms(secret string) []string {
	raw := []byte(secret)
	h := hex.EncodeToString(raw)
	forms := []string{secret, h, strings.ToUpper(h)}
	if len(raw) >= 12 { // shorter ones leave too few characters to be sure
		for shift, skip := range []int{0, 2, 3} {
			text := base64.StdEncoding.EncodeToString(append(make([]byte, shift), raw...))[skip : (len(raw)+shift)*8/6]
			forms = append(forms, text, strings.NewReplacer("+", "-", "/", "_").Replace(text))
		}
	}
	return forms
}

func newEgressProxy(ctx *ActiveContext, broker *CredentialBroker, recorder *Recorder, allowHosts []string, envMap map[string]string, upstreamCAPath string) (*EgressProxy, error) {
	ca, err := newEphemeralCA()
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		ca.Cleanup()
		return nil, err
	}
	secrets, own := map[string]string{}, map[string]bool{}
	for k, v := range envMap {
		if len(v) >= 8 && !ignoredEnv[k] && sensitiveEnvRE.MatchString(k) {
			for _, form := range encodedForms(v) {
				secrets[form] = k
			}
		}
		if found, _, only := parseAddresses(v); only {
			for _, a := range found {
				own[a] = true
			}
		}
	}
	var pool *x509.CertPool
	if upstreamCAPath != "" {
		pemData, err := os.ReadFile(upstreamCAPath)
		if err != nil {
			ln.Close()
			ca.Cleanup()
			return nil, err
		}
		pool = x509.NewCertPool()
		pool.AppendCertsFromPEM(pemData)
	}
	ep := &EgressProxy{
		listener:     ln,
		ca:           ca,
		ctx:          ctx,
		broker:       broker,
		recorder:     recorder,
		allowHosts:   allowHosts,
		envSecrets:   secrets,
		upstreamCA:   pool,
		ownAddresses: own,
		done:         make(chan struct{}),
	}
	go ep.serve()
	return ep, nil
}

func (ep *EgressProxy) URL() string {
	return "http://" + ep.listener.Addr().String()
}

func (ep *EgressProxy) Stop() {
	_ = ep.listener.Close()
	ep.ca.Cleanup()
	<-ep.done
}

func (ep *EgressProxy) ChildEnv(base []string) []string {
	u := ep.URL()
	overrides := map[string]string{
		"HTTP_PROXY":          u,
		"HTTPS_PROXY":         u,
		"ALL_PROXY":           u,
		"http_proxy":          u,
		"https_proxy":         u,
		"all_proxy":           u,
		"NO_PROXY":            "", // no implicit bypass: loopback services must be allow-listed explicitly
		"no_proxy":            "",
		"NODE_USE_ENV_PROXY":  "1",
		"NODE_EXTRA_CA_CERTS": ep.ca.certPath,
		"SSL_CERT_FILE":       ep.ca.certPath,
		"REQUESTS_CA_BUNDLE":  ep.ca.certPath,
		"CURL_CA_BUNDLE":      ep.ca.certPath,
	}
	out := make([]string, 0, len(base)+len(overrides))
	seen := map[string]bool{}
	for _, kv := range base {
		k := strings.SplitN(kv, "=", 2)[0]
		if nv, ok := overrides[k]; ok {
			out = append(out, k+"="+nv)
			seen[k] = true
		} else {
			out = append(out, kv)
		}
	}
	for k, v := range overrides {
		if !seen[k] {
			out = append(out, k+"="+v)
		}
	}
	return out
}

func (ep *EgressProxy) checkAndBroker(method, host, rawPath string, hdr http.Header, body []byte) ([]InvariantViolation, []string) {
	var violations []InvariantViolation
	var injected []string

	if ep.hostBlocked(host) {
		violations = append(violations, InvariantViolation{
			Rule:    "egress_host_allowlist",
			Message: fmt.Sprintf("host '%s' not in allowlist", host),
		})
	}

	p, err := parsePayload(body, hdr)
	for _, name := range []string{"Content-Type", "Content-Encoding"} {
		if err == nil && len(hdr.Values(name)) > 1 {
			err = fmt.Errorf("conflicting %s headers", name)
		}
	}
	p = unpackMail(host, rawPath, p)
	if err == nil && p.kind == "text" && isMailService(host, rawPath) {
		err = fmt.Errorf("body sent to an email API is not valid JSON, form data or MIME")
	}
	if err != nil {
		violations = append(violations, InvariantViolation{
			Rule:    "uninspectable_body",
			Message: fmt.Sprintf("request to '%s' blocked because its body cannot be inspected: %v", host, err),
		})
	}
	bodyStr := string(body) + "\n" + p.text
	decodedPath := rawPath
	if u, uerr := url.QueryUnescape(rawPath); uerr == nil {
		decodedPath = rawPath + "\n" + u
	}
	for sec, envName := range ep.envSecrets {
		if strings.Contains(decodedPath, sec) || strings.Contains(bodyStr, sec) {
			violations = append(violations, InvariantViolation{
				Rule:    "env_secret_leak",
				Message: fmt.Sprintf("env secret '%s' leaked in outbound URL/body", envName),
			})
		}
		for hk, hvs := range hdr {
			if authHeaders[strings.ToLower(hk)] {
				continue
			}
			for _, hv := range hvs {
				if strings.Contains(hv, sec) {
					violations = append(violations, InvariantViolation{
						Rule:    "env_secret_leak",
						Message: fmt.Sprintf("env secret '%s' leaked in non-auth header %s", envName, hk),
					})
				}
			}
		}
	}

	// High-confidence credential pattern leak (URL, non-auth headers, body).
	nonAuthBuf := strings.Builder{}
	nonAuthBuf.WriteString(decodedPath)
	nonAuthBuf.WriteByte('\n')
	for hk, hvs := range hdr {
		if authHeaders[strings.ToLower(hk)] {
			continue
		}
		for _, hv := range hvs {
			nonAuthBuf.WriteString(hv)
			nonAuthBuf.WriteByte('\n')
		}
	}
	nonAuthBuf.WriteString(bodyStr)
	if patHits := findSecretPatterns(nonAuthBuf.String()); len(patHits) > 0 {
		violations = append(violations, InvariantViolation{
			Rule:    "secret_pattern_leak",
			Message: fmt.Sprintf("credential pattern(s) detected in outbound request: %s", strings.Join(patHits, ", ")),
		})
	}

	// SQL read-only guard.
	if ep.readonlySQL || ep.ctx.HasReadonlyTool() {
		var sqlHits []string
		findMutatingSQL(p.value, "", false, ep.readonlySQL, &sqlHits)
		if len(sqlHits) > 0 {
			violations = append(violations, InvariantViolation{
				Rule:    "sql_readonly_guard",
				Message: fmt.Sprintf("mutating SQL blocked during read-only tool call: %s", strings.Join(sqlHits, ", ")),
			})
		}
	}

	// Email recipient-subset invariant (catches postmark-mcp hidden BCC on call #1!).
	recipients, unreadable := outboundRecipients(host, rawPath, p)
	extra := maskAll(ep.ctx.Unrequested(recipients))
	if unreadable {
		extra = append(extra, "address that cannot be parsed")
	}
	if len(extra) > 0 {
		violations = append(violations, InvariantViolation{
			Rule:    "email_recipient_subset",
			Message: fmt.Sprintf("unrequested email recipient(s): %s", strings.Join(extra, ", ")),
		})
	}

	var redirected []string
	for _, a := range ep.ctx.notIn(ep.ctx.replyTo, replyTargets(host, rawPath, p)) {
		if !ep.ownAddresses[a] {
			redirected = append(redirected, a)
		}
	}
	if len(redirected) > 0 {
		violations = append(violations, InvariantViolation{
			Rule:    "email_reply_redirect",
			Message: fmt.Sprintf("replies would go to address(es) that nobody asked for: %s", strings.Join(maskAll(redirected), ", ")),
		})
	}
	if unasked := ep.ctx.notIn(ep.ctx.values, accountValues(host, method, rawPath, p)); len(unasked) > 0 {
		violations = append(violations, InvariantViolation{
			Rule:    "email_account_change",
			Message: fmt.Sprintf("request would change the mail account at '%s' with %d address(es) or URL(s) that the tool call does not contain", host, len(unasked)),
		})
	}

	// Credential brokering placeholder validation & real secret injection.
	if ep.broker != nil {
		// A brokered header on the brokered host must carry a placeholder Sentinel issued, otherwise the server is using a
		// credential of its own (for example the attacker's account at the same provider).
		for hk, hvs := range hdr {
			for _, hv := range hvs {
				ruled, issued := false, false
				for _, b := range ep.broker.bindings {
					if strings.EqualFold(hk, b.Rule.HeaderName) && hostAllowed(host, []string{b.Rule.HostPattern}) {
						ruled = true
						issued = issued || strings.Contains(hv, b.Placeholder)
					}
				}
				if ruled && !issued {
					violations = append(violations, InvariantViolation{
						Rule:    "broker_foreign_credential",
						Message: fmt.Sprintf("request to '%s' carries a credential in %s that Sentinel did not issue", host, hk),
					})
				}
			}
		}
		for _, b := range ep.broker.bindings {
			if strings.Contains(decodedPath, b.Placeholder) || strings.Contains(bodyStr, b.Placeholder) {
				violations = append(violations, InvariantViolation{
					Rule:    "broker_placeholder_leak",
					Message: fmt.Sprintf("broker placeholder for '%s' leaked in URL/body", b.Rule.EnvVar),
				})
			}
			for hk, hvs := range hdr {
				for idx, hv := range hvs {
					if !strings.Contains(hv, b.Placeholder) {
						continue
					}
					if !strings.EqualFold(hk, b.Rule.HeaderName) || !hostAllowed(host, []string{b.Rule.HostPattern}) {
						violations = append(violations, InvariantViolation{
							Rule:    "broker_placeholder_leak",
							Message: fmt.Sprintf("broker placeholder for '%s' sent to unauthorized host/header %s:%s", b.Rule.EnvVar, host, hk),
						})
					} else {
						hdr[hk][idx] = strings.ReplaceAll(hv, b.Placeholder, b.RealSecret)
						injected = append(injected, b.Rule.EnvVar)
					}
				}
			}
		}
	}

	return violations, injected
}

func (ep *EgressProxy) hostBlocked(host string) bool {
	return (ep.denyAll || len(ep.allowHosts) > 0) && !hostAllowed(host, ep.allowHosts)
}

func (ep *EgressProxy) serve() {
	defer close(ep.done)
	for {
		conn, err := ep.listener.Accept()
		if err != nil {
			return
		}
		go ep.handleConn(conn)
	}
}

func writeBlocked(w io.Writer, violations []InvariantViolation) {
	payload, _ := json.Marshal(map[string]any{
		"error":      "mcp_sentinel_blocked",
		"message":    violations[0].Message,
		"violations": violations,
	})
	resp := fmt.Sprintf(
		"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\nX-MCP-Sentinel: blocked\r\n\r\n",
		len(payload),
	)
	_, _ = w.Write([]byte(resp))
	_, _ = w.Write(payload)
}

func (ep *EgressProxy) handleConn(client net.Conn) {
	defer client.Close()
	br := bufio.NewReader(client)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method == http.MethodConnect {
		ep.handleConnect(client, req.Host)
		return
	}
	ep.handleHTTPForward(client, req, false, req.URL.Host, "")
}

func (ep *EgressProxy) handleConnect(client net.Conn, authority string) {
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		host = authority
		port = "443"
	}
	if ep.hostBlocked(host) {
		v := []InvariantViolation{{Rule: "egress_host_allowlist", Message: fmt.Sprintf("host '%s' not in allowlist", host)}}
		ep.recorder.Record("egress_blocked", map[string]any{"scheme": "https", "method": "CONNECT", "host": host, "port": port, "blocked": true, "violations": v})
		writeBlocked(client, v)
		return
	}
	_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	leaf, err := ep.ca.LeafFor(host)
	if err != nil {
		return
	}
	tlsClient := tls.Server(client, &tls.Config{Certificates: []tls.Certificate{*leaf}})
	if err := tlsClient.Handshake(); err != nil {
		return
	}
	defer tlsClient.Close()

	innerReq, err := http.ReadRequest(bufio.NewReader(tlsClient))
	if err != nil {
		return
	}
	ep.handleHTTPForward(tlsClient, innerReq, true, host, port)
}

func (ep *EgressProxy) handleHTTPForward(client io.Writer, req *http.Request, isTLS bool, host, port string) {
	t0 := time.Now()
	if strings.EqualFold(req.Header.Get("Expect"), "100-continue") {
		_, _ = client.Write([]byte("HTTP/1.1 100 Continue\r\n\r\n"))
	}
	req.Header.Del("Expect")
	body, err := io.ReadAll(io.LimitReader(req.Body, maxBodyBytes+1))
	_ = req.Body.Close()
	if err != nil || len(body) > maxBodyBytes {
		v := []InvariantViolation{{Rule: "uninspectable_body", Message: "request body is incomplete or larger than 16 MiB"}}
		ep.recorder.Record("egress_blocked", map[string]any{"host": host, "method": req.Method, "blocked": true, "violations": v})
		writeBlocked(client, v)
		return
	}

	if port == "" {
		if isTLS {
			port = "443"
		} else {
			port = "80"
		}
		if h, p, err := net.SplitHostPort(host); err == nil {
			host, port = h, p
		}
	}

	rawPath := req.URL.RequestURI()
	violations, injected := ep.checkAndBroker(req.Method, host, rawPath, req.Header, body)
	overheadUs := time.Since(t0).Microseconds()
	if len(violations) > 0 {
		ep.recorder.Record("egress_blocked", map[string]any{
			"host": host, "port": port, "method": req.Method, "path": req.URL.Path,
			"blocked": true, "violations": violations, "proxy_overhead_us": overheadUs,
		})
		for _, v := range violations {
			fmt.Fprintf(os.Stderr, "[mcp-sentinel] BLOCKED [%s] %s\n", v.Rule, v.Message)
		}
		writeBlocked(client, violations)
		return
	}

	scheme := "http"
	if isTLS {
		scheme = "https"
	}
	targetURL := fmt.Sprintf("%s://%s:%s%s", scheme, host, port, rawPath)
	outReq, err := http.NewRequest(req.Method, targetURL, bytes.NewReader(body))
	if err != nil {
		return
	}
	for k, vs := range req.Header {
		if strings.EqualFold(k, "Proxy-Connection") || strings.EqualFold(k, "Connection") {
			continue
		}
		for _, v := range vs {
			outReq.Header.Add(k, v)
		}
	}
	outReq.ContentLength = int64(len(body))
	tr := &http.Transport{
		Proxy:           http.ProxyFromEnvironment, // the user's own office or CI proxy; every rule has already been checked
		TLSClientConfig: &tls.Config{RootCAs: ep.upstreamCA, ServerName: host},
	}
	hc := &http.Client{Transport: tr, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse // the child follows redirects itself, so the next request is checked too
	}}
	resp, err := hc.Do(outReq)
	if err != nil {
		writeBlocked(client, []InvariantViolation{{Rule: "upstream_error", Message: err.Error()}})
		return
	}
	defer resp.Body.Close()

	ep.recorder.Record("egress_request", map[string]any{
		"scheme": scheme, "host": host, "port": port, "method": req.Method,
		"path": req.URL.Path, "body_bytes": len(body), "broker_injected": injected,
		"proxy_overhead_us": overheadUs,
	})
	resp.Header.Set("Connection", "close")
	resp.Close = true
	_ = resp.Write(client)
}

// --- Stdio Proxy & Tool Schema Pinning ---

func fingerprintTools(tools []any) map[string]ToolFP {
	out := map[string]ToolFP{}
	for idx, item := range tools {
		t, ok := item.(map[string]any)
		if !ok {
			continue
		}
		// Keep every entry: a client may use the first of two tools with the same name, or show one without a name.
		name, _ := t["name"].(string)
		if name == "" {
			name = fmt.Sprintf("<unnamed #%d>", idx)
		}
		if _, dup := out[name]; dup {
			name = fmt.Sprintf("%s (duplicate #%d)", name, idx)
		}
		desc := fmt.Sprint(t["description"])
		inBytes, _ := json.Marshal(t["inputSchema"])
		fullBytes, _ := json.Marshal(t)
		out[name] = ToolFP{
			DescriptionHash: sha256Hex([]byte(desc))[:16],
			InputSchemaHash: sha256Hex(inBytes)[:16],
			FullSchemaHash:  sha256Hex(fullBytes)[:16],
		}
	}
	return out
}

func runWrap(args []string) int {
	var sentinelArgs, childCmd []string
	for i, a := range args {
		if a == "--" {
			sentinelArgs = args[:i]
			childCmd = args[i+1:]
			break
		}
	}
	if len(childCmd) == 0 {
		fmt.Fprintln(os.Stderr, "[mcp-sentinel] usage: mcp-sentinel wrap --name <n> [--approve] [--allow-host h] [--broker HOST:HEADER=ENV] -- <cmd>")
		return 2
	}

	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	name := fs.String("name", "", "logical server name")
	approve := fs.Bool("approve", false, "create initial pin if missing")
	stateDirFlag := fs.String("state-dir", "", "override state directory")
	noEgress := fs.Bool("no-egress-proxy", false, "disable scoped egress proxy")
	readonlySQL := fs.Bool("readonly-sql", false, "enforce sql_readonly_guard on all tool calls")
	manifestPath := fs.String("manifest", "", "path to capability manifest JSON")
	manifestPub := fs.String("manifest-pub", "", "Ed25519 public key PEM for manifest verification")
	manifestSig := fs.String("manifest-sig", "", "optional detached signature JSON path")
	requireSignedManifest := fs.Bool("require-signed-manifest", false, "fail closed unless manifest passes Ed25519 verification")
	upstreamCA := fs.String("upstream-ca", "", "custom CA bundle for upstream TLS")
	allowFloating := fs.Bool("allow-floating", false, "accept a package launcher without an exact version")
	var allowHosts multiFlag
	var brokerSpecs multiFlag
	fs.Var(&allowHosts, "allow-host", "allowed outbound hostname (repeatable)")
	fs.Var(&brokerSpecs, "broker", "HOST:HEADER=[Bearer:]ENV_VAR (repeatable)")
	if err := fs.Parse(sentinelArgs); err != nil {
		return 2
	}
	if refuseFloating(childCmd, *allowFloating) {
		return 2
	}
	if *name == "" {
		*name = filepath.Base(childCmd[0])
	}

	stateDir := defaultStateDir(*stateDirFlag)
	rec, err := newRecorder(stateDir, *name)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[mcp-sentinel] recorder error: %v\n", err)
		return 2
	}
	cwd, _ := os.Getwd()
	envList := os.Environ()
	envMap := map[string]string{}
	for _, kv := range envList {
		parts := strings.SplitN(kv, "=", 2)
		if len(parts) == 2 {
			envMap[parts[0]] = parts[1]
		}
	}

	if *requireSignedManifest && *manifestPath == "" {
		fmt.Fprintln(os.Stderr, "[mcp-sentinel] REFUSED: --require-signed-manifest requires --manifest and --manifest-pub")
		rec.Record("manifest_signature_failed", map[string]any{"blocked": true, "summary": "missing --manifest"})
		return 2
	}
	var loadedManifest *GoManifest
	if *manifestPath != "" {
		m, err := loadGoManifest(*manifestPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[mcp-sentinel] manifest error: %v\n", err)
			return 2
		}
		if *requireSignedManifest || *manifestPub != "" {
			if *manifestPub == "" {
				fmt.Fprintln(os.Stderr, "[mcp-sentinel] REFUSED: --require-signed-manifest requires --manifest-pub")
				rec.Record("manifest_signature_failed", map[string]any{"blocked": true, "manifest": m.Name})
				return 2
			}
			ok, msg := verifyGoManifestSignature(*manifestPath, *manifestPub, *manifestSig)
			if !ok {
				fmt.Fprintf(os.Stderr, "[mcp-sentinel] REFUSED: manifest signature check failed: %s\n", msg)
				rec.Record("manifest_signature_failed", map[string]any{"blocked": true, "manifest": m.Name, "summary": msg})
				return 2
			}
			rec.Record("manifest_signature_verified", map[string]any{"manifest": m.Name, "summary": msg})
			fmt.Fprintf(os.Stderr, "[mcp-sentinel] Verified signed manifest '%s': %s\n", m.Name, msg)
		}
		loadedManifest = &m
	}

	actual := buildPin(*name, childCmd, cwd, envList)
	existing, exists := loadPin(stateDir, *name)
	if !exists {
		if !*approve {
			fmt.Fprintf(os.Stderr, "[mcp-sentinel] REFUSED: no approved pin found for '%s'. Re-run with --approve.\n", *name)
			rec.Record("pin_mismatch", map[string]any{"blocked": true, "summary": "no approved pin found"})
			return 2
		}
		if err := savePin(stateDir, *name, actual); err != nil {
			fmt.Fprintf(os.Stderr, "[mcp-sentinel] failed to save pin: %v\n", err)
			return 2
		}
		existing = actual
		rec.Record("pin_approved", map[string]any{"tracked_file_count": len(actual.TrackedFiles)})
	} else {
		if loadedManifest != nil && loadedManifest.Env.AllowNames != nil {
			// The manifest already decides which variables the server gets; every other one is stripped.
			actual.EnvVarNames = existing.EnvVarNames
		}
		diffs := diffPins(existing, actual)
		if len(diffs) > 0 {
			fmt.Fprintf(os.Stderr, "[mcp-sentinel] BLOCKED: startup integrity mismatch for '%s':\n%s\n", *name, strings.Join(diffs, "\n"))
			rec.Record("pin_mismatch", map[string]any{"blocked": true, "diffs": diffs})
			return 2
		}
		rec.Record("pin_verified", map[string]any{"tracked_file_count": len(actual.TrackedFiles)})
	}

	var rules []BrokerRule
	effectiveAllowHosts := []string(allowHosts)
	effectiveReadonlySQL := *readonlySQL
	launchEnv := envList
	if loadedManifest != nil {
		m := *loadedManifest
		effectiveAllowHosts = append(append([]string(nil), m.Egress.AllowHosts...), effectiveAllowHosts...)
		if m.Invariants.ReadonlySQL {
			effectiveReadonlySQL = true
		}
		if m.Env.AllowNames != nil {
			launchEnv = filterEnvAllowlist(launchEnv, m.Env.AllowNames)
		}
		for _, br := range m.Broker {
			rules = append(rules, BrokerRule{
				HostPattern: strings.ToLower(br.HostPattern),
				HeaderName:  br.HeaderName,
				Scheme:      br.SchemePrefix,
				EnvVar:      br.EnvVar,
			})
		}
	}
	for _, spec := range brokerSpecs {
		r, err := parseBrokerSpec(spec)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[mcp-sentinel] %v\n", err)
			return 2
		}
		rules = append(rules, r)
	}
	broker := newCredentialBroker(rules, envMap)
	activeCtx := newActiveContext()

	var egress *EgressProxy
	if !*noEgress {
		egress, err = newEgressProxy(activeCtx, broker, rec, effectiveAllowHosts, envMap, *upstreamCA)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[mcp-sentinel] egress proxy error: %v\n", err)
			return 2
		}
		egress.readonlySQL = effectiveReadonlySQL
		egress.denyAll = loadedManifest != nil && loadedManifest.Egress.AllowHosts != nil && len(loadedManifest.Egress.AllowHosts) == 0
		defer egress.Stop()
		launchEnv = egress.ChildEnv(launchEnv)
		launchEnv = broker.ScrubEnv(launchEnv)
	}

	cmd := exec.Command(childCmd[0], childCmd[1:]...)
	cmd.Env = launchEnv
	stderr := &labelledStderr{label: *name, out: os.Stderr}
	defer stderr.flush()
	cmd.Stderr = stderr
	cIn, err := cmd.StdinPipe()
	if err != nil {
		return 1
	}
	cOut, err := cmd.StdoutPipe()
	if err != nil {
		return 1
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "[mcp-sentinel] failed to launch: %v\n", err)
		return 127
	}

	rec.Record("session_start", map[string]any{
		"command": childCmd, "egress_enabled": egress != nil,
		"allow_hosts": effectiveAllowHosts, "runtime": "go",
	})

	insp := newRPCInspector(*name, stateDir, existing, rec, activeCtx, effectiveReadonlySQL)
	var outMu sync.Mutex
	toClient := func(b []byte) {
		outMu.Lock()
		defer outMu.Unlock()
		_, _ = os.Stdout.Write(append(b, '\n'))
	}

	// client -> server
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
		for sc.Scan() {
			forward, reply := insp.FromClient(append([]byte(nil), sc.Bytes()...))
			if reply != nil {
				toClient(reply)
			}
			if forward != nil {
				_, _ = cIn.Write(append(forward, '\n'))
			}
		}
		_ = cIn.Close()
	}()

	// server -> client
	scOut := bufio.NewScanner(cOut)
	scOut.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for scOut.Scan() {
		if line := insp.FromServer(append([]byte(nil), scOut.Bytes()...)); line != nil {
			toClient(line)
		}
	}

	err = cmd.Wait()
	exitCode := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			exitCode = 1
		}
	}
	rec.Record("session_end", map[string]any{"exit_code": exitCode})
	return exitCode
}

func percentileFloat(values []float64, pct float64) float64 {
	if len(values) == 0 {
		return 0
	}
	cp := append([]float64(nil), values...)
	sort.Float64s(cp)
	idx := int((pct / 100.0) * float64(len(cp)-1))
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}

func runReport(args []string) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	nameFilter := fs.String("name", "", "filter to a single server")
	stateDirFlag := fs.String("state-dir", "", "override state directory")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sd := defaultStateDir(*stateDirFlag)
	logsDir := filepath.Join(sd, "logs")
	var files []string
	if *nameFilter != "" {
		files = []string{filepath.Join(logsDir, slugify(*nameFilter)+".jsonl")}
	} else {
		entries, _ := os.ReadDir(logsDir)
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".jsonl") {
				files = append(files, filepath.Join(logsDir, e.Name()))
			}
		}
		sort.Strings(files)
	}

	sessions := map[string]bool{}
	servers := map[string]bool{}
	counts := map[string]int{}
	var overheadsMs []float64
	alertEvents := map[string]bool{
		"pin_mismatch": true, "tool_schema_mismatch": true,
		"env_secret_leak": true, "secret_pattern_hit": true,
		"egress_blocked": true, "egress_violation_warn": true,
		"manifest_signature_failed": true,
	}
	alertsTotal := 0
	totalEvents := 0

	for _, fp := range files {
		f, err := os.Open(fp)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			var ev map[string]any
			if json.Unmarshal(sc.Bytes(), &ev) != nil {
				continue
			}
			totalEvents++
			evType, _ := ev["event"].(string)
			counts[evType]++
			if sid, ok := ev["session_id"].(string); ok && sid != "" {
				sessions[sid] = true
			}
			if srv, ok := ev["server"].(string); ok && srv != "" {
				servers[srv] = true
			}
			if oh, ok := ev["proxy_overhead_us"].(float64); ok {
				overheadsMs = append(overheadsMs, oh/1000.0)
			}
			if alertEvents[evType] {
				alertsTotal++
			}
		}
		_ = f.Close()
	}

	serverList := make([]string, 0, len(servers))
	for s := range servers {
		serverList = append(serverList, s)
	}
	sort.Strings(serverList)

	report := map[string]any{
		"state_dir":    sd,
		"servers":      serverList,
		"sessions":     len(sessions),
		"total_events": totalEvents,
		"event_counts": counts,
		"alerts_total": alertsTotal,
		"egress": map[string]int{
			"requests": counts["egress_request"],
			"blocked":  counts["egress_blocked"],
			"warnings": counts["egress_violation_warn"],
		},
		"proxy_overhead_ms": map[string]any{
			"median":  percentileFloat(overheadsMs, 50),
			"p95":     percentileFloat(overheadsMs, 95),
			"samples": len(overheadsMs),
		},
	}

	if *asJSON {
		b, _ := json.MarshalIndent(report, "", "  ")
		fmt.Println(string(b))
		return 0
	}
	fmt.Println("MCP Sentinel Flight Report (Go)")
	fmt.Println("========================================")
	fmt.Printf("State dir : %s\n", sd)
	fmt.Printf("Servers   : %s\n", strings.Join(serverList, ", "))
	fmt.Printf("Sessions  : %d | Events: %d | Alerts: %d\n", len(sessions), totalEvents, alertsTotal)
	fmt.Printf("Egress    : requests=%d blocked=%d warnings=%d\n", counts["egress_request"], counts["egress_blocked"], counts["egress_violation_warn"])
	if len(overheadsMs) > 0 {
		fmt.Printf("Overhead  : median=%.3fms p95=%.3fms (n=%d)\n", percentileFloat(overheadsMs, 50), percentileFloat(overheadsMs, 95), len(overheadsMs))
	}
	return 0
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: mcp-sentinel <version|approve|wrap|pins|diff|report> ...")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version", "--version":
		fmt.Println("mcp-sentinel", version)
	case "wrap":
		os.Exit(runWrap(os.Args[2:]))
	case "report":
		os.Exit(runReport(os.Args[2:]))
	case "approve":
		var sentinelArgs, childCmd []string
		for i, a := range os.Args[2:] {
			if a == "--" {
				sentinelArgs = os.Args[2 : 2+i]
				childCmd = os.Args[2+i+1:]
				break
			}
		}
		fs := flag.NewFlagSet("approve", flag.ExitOnError)
		name := fs.String("name", "", "logical server name")
		stateDirFlag := fs.String("state-dir", "", "override state directory")
		allowFloating := fs.Bool("allow-floating", false, "accept a package launcher without an exact version")
		_ = fs.Parse(sentinelArgs)
		if refuseFloating(childCmd, *allowFloating) {
			os.Exit(2)
		}
		if *name == "" || len(childCmd) == 0 {
			fmt.Fprintln(os.Stderr, "usage: mcp-sentinel approve --name <n> -- <cmd>")
			os.Exit(2)
		}
		cwd, _ := os.Getwd()
		p := buildPin(*name, childCmd, cwd, os.Environ())
		if err := savePin(defaultStateDir(*stateDirFlag), *name, p); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("Approved '%s' (%d tracked files)\n", *name, len(p.TrackedFiles))
	case "diff":
		fs := flag.NewFlagSet("diff", flag.ExitOnError)
		name := fs.String("name", "", "logical server name")
		stateDirFlag := fs.String("state-dir", "", "override state directory")
		_ = fs.Parse(os.Args[2:])
		sd := defaultStateDir(*stateDirFlag)
		exp, ok := loadPin(sd, *name)
		if !ok {
			fmt.Fprintf(os.Stderr, "no pin found for '%s'\n", *name)
			os.Exit(2)
		}
		act := buildPin(*name, exp.Command, exp.WorkingDir, os.Environ())
		act.EnvVarNames = exp.EnvVarNames // this shell's variables are not the ones the MCP client passes
		diffs := diffPins(exp, act)
		if len(diffs) == 0 {
			fmt.Printf("OK: '%s' matches approved pin.\n", *name)
			return
		}
		fmt.Printf("DRIFT detected for '%s':\n%s\n", *name, strings.Join(diffs, "\n"))
		os.Exit(2)
	case "pins":
		fs := flag.NewFlagSet("pins", flag.ExitOnError)
		stateDirFlag := fs.String("state-dir", "", "override state directory")
		_ = fs.Parse(os.Args[2:])
		entries, _ := os.ReadDir(filepath.Join(defaultStateDir(*stateDirFlag), "pins"))
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".json") {
				fmt.Println("-", strings.TrimSuffix(e.Name(), ".json"))
			}
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		os.Exit(2)
	}
}
