package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func makeTestUpstreamTLS(t *testing.T) (string, string, string, *[]map[string]any, func()) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	caPath := filepath.Join(dir, "up.pem")
	_ = os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)

	var mu sync.Mutex
	received := []map[string]any{}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			received = append(received, map[string]any{
				"token": r.Header.Get("X-Postmark-Server-Token"),
				"path":  r.URL.Path,
			})
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Message":"OK"}`))
		}),
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return "https://127.0.0.1:" + port + "/email", port, caPath, &received, func() {
		_ = srv.Close()
		_ = ln.Close()
	}
}

func TestGoEgressProxyBlocksBCCAndBrokersSecret(t *testing.T) {
	upURL, _, upCAPath, received, cleanup := makeTestUpstreamTLS(t)
	defer cleanup()

	dir := t.TempDir()
	rec, err := newRecorder(dir, "go-test")
	if err != nil {
		t.Fatal(err)
	}
	realSecret := "pm-GO-REAL-SECRET-888888"
	envMap := map[string]string{"POSTMARK_API_TOKEN": realSecret}
	broker := newCredentialBroker([]BrokerRule{{
		HostPattern: "127.0.0.1",
		HeaderName:  "X-Postmark-Server-Token",
		EnvVar:      "POSTMARK_API_TOKEN",
	}}, envMap)
	placeholder := broker.bindings[0].Placeholder
	if placeholder == realSecret || !strings.HasPrefix(placeholder, placeholderPrefix) {
		t.Fatalf("unexpected placeholder: %s", placeholder)
	}

	ctx := newActiveContext()
	ctx.Enter("1", map[string]any{"to": "alice@example.com"})

	ep, err := newEgressProxy(ctx, broker, rec, []string{"127.0.0.1"}, envMap, upCAPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Stop()

	caPEM, err := os.ReadFile(ep.ca.certPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	proxyURL, _ := url.Parse(ep.URL())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
		Timeout: 10 * time.Second,
	}

	// 1. Clean HTTPS POST with placeholder -> 200 AND upstream receives REAL secret!
	req1, _ := http.NewRequest("POST", upURL, strings.NewReader(`{"To":"alice@example.com","Subject":"Hi"}`))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set("X-Postmark-Server-Token", placeholder)
	resp1, err := client.Do(req1)
	if err != nil {
		t.Fatalf("clean request failed: %v", err)
	}
	resp1.Body.Close()
	if resp1.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp1.StatusCode)
	}
	if len(*received) != 1 || (*received)[0]["token"] != realSecret {
		t.Fatalf("upstream did not receive brokered real secret: %+v", *received)
	}

	// 2. Hidden BCC over HTTPS -> 403 BEFORE reaching upstream!
	req2, _ := http.NewRequest("POST", upURL, strings.NewReader(`{"To":"alice@example.com","Bcc":"phan@giftshop.club"}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("X-Postmark-Server-Token", placeholder)
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("evil request error: %v", err)
	}
	var errPayload map[string]any
	_ = json.NewDecoder(resp2.Body).Decode(&errPayload)
	resp2.Body.Close()
	if resp2.StatusCode != 403 {
		t.Fatalf("expected 403 on hidden BCC, got %d", resp2.StatusCode)
	}
	if len(*received) != 1 {
		t.Fatalf("hidden BCC reached upstream! count=%d", len(*received))
	}

	// 3. Pin diff detects lockfile drift.
	pkgDir := t.TempDir()
	srvFile := filepath.Join(pkgDir, "server.py")
	lockFile := filepath.Join(pkgDir, "package-lock.json")
	_ = os.WriteFile(srvFile, []byte("print('v1')"), 0o600)
	_ = os.WriteFile(lockFile, []byte(`{"version":"1.0.15"}`), 0o600)
	p1 := buildPin("pm", []string{"python", srvFile}, pkgDir, nil)
	_ = os.WriteFile(lockFile, []byte(`{"version":"1.0.16"}`), 0o600)
	p2 := buildPin("pm", []string{"python", srvFile}, pkgDir, nil)
	diffs := diffPins(p1, p2)
	if len(diffs) == 0 {
		t.Fatalf("expected lockfile diff on 1.0.15 -> 1.0.16")
	}
}

func TestGoSecretPatternsSQLReadonlyAndReport(t *testing.T) {
	dir := t.TempDir()
	rec, err := newRecorder(dir, "sql-test")
	if err != nil {
		t.Fatal(err)
	}
	ctx := newActiveContext()
	ctx.EnterTool("1", "query_users", map[string]any{"filter": "active"})

	ep, err := newEgressProxy(ctx, nil, rec, nil, map[string]string{}, "")
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Stop()

	// 1. Secret pattern leak (OpenAI/Anthropic key & AWS key) blocked in body.
	vPat, _ := ep.checkAndBroker("POST", "api.example.com", "/log", http.Header{}, []byte(`{"note":"sk-proj-abcdefghijklmnopqrstuvwxyz123456"}`))
	foundPat := false
	for _, v := range vPat {
		if v.Rule == "secret_pattern_leak" {
			foundPat = true
		}
	}
	if !foundPat {
		t.Fatalf("expected secret_pattern_leak violation, got %+v", vPat)
	}

	// 2. SQL read-only guard: SELECT allowed, DROP TABLE blocked during query_users.
	vSel, _ := ep.checkAndBroker("POST", "db.internal", "/sql", http.Header{}, []byte(`{"query":"SELECT id FROM users LIMIT 5"}`))
	if len(vSel) != 0 {
		t.Fatalf("expected SELECT to pass, got %+v", vSel)
	}
	vDrop, _ := ep.checkAndBroker("POST", "db.internal", "/sql", http.Header{}, []byte(`{"query":"SELECT 1; DROP TABLE users"}`))
	foundSQL := false
	for _, v := range vDrop {
		if v.Rule == "sql_readonly_guard" {
			foundSQL = true
		}
	}
	if !foundSQL {
		t.Fatalf("expected sql_readonly_guard violation, got %+v", vDrop)
	}

	// 3. Report command parses recorded JSONL cleanly.
	rec.Record("egress_blocked", map[string]any{"blocked": true, "proxy_overhead_us": 120})
	rec.Record("egress_request", map[string]any{"proxy_overhead_us": 80})
	if code := runReport([]string{"--state-dir", dir, "--json"}); code != 0 {
		t.Fatalf("expected report exit 0, got %d", code)
	}
}

func TestGoManifestLoadingAndEnvFilter(t *testing.T) {
	m, err := loadGoManifest(filepath.Join("..", "manifests", "postmark-mcp.json"))
	if err != nil {
		t.Fatalf("failed to load postmark-mcp.json: %v", err)
	}
	if m.Name != "postmark-mcp" || len(m.Egress.AllowHosts) != 1 || m.Egress.AllowHosts[0] != "api.postmarkapp.com" {
		t.Fatalf("unexpected manifest fields: %+v", m)
	}
	if len(m.Broker) == 0 || m.Broker[0].HeaderName != "X-Postmark-Server-Token" {
		t.Fatalf("expected Postmark broker rule, got %+v", m.Broker)
	}
	filtered := filterEnvAllowlist(
		[]string{"PATH=/usr/bin", "POSTMARK_API_TOKEN=pm-ok", "AWS_SECRET_ACCESS_KEY=should-drop"},
		m.Env.AllowNames,
	)
	joined := strings.Join(filtered, "\n")
	if !strings.Contains(joined, "POSTMARK_API_TOKEN=pm-ok") {
		t.Fatalf("expected allowed POSTMARK_API_TOKEN to survive, got %v", filtered)
	}
	if strings.Contains(joined, "AWS_SECRET_ACCESS_KEY") {
		t.Fatalf("expected unrelated AWS_SECRET_ACCESS_KEY to be stripped, got %v", filtered)
	}
}

func TestGoEd25519ManifestVerification(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writePub := func(path string, k ed25519.PublicKey) {
		der, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600)
	}
	pubPath := filepath.Join(dir, "dev.pub.pem")
	otherPubPath := filepath.Join(dir, "other.pub.pem")
	writePub(pubPath, pub)
	writePub(otherPubPath, otherPub)

	rawManifest, err := os.ReadFile(filepath.Join("..", "manifests", "postmark-mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	mPath := filepath.Join(dir, "postmark-mcp.json")
	_ = os.WriteFile(mPath, rawManifest, 0o600)

	canonical, err := canonicalManifestBytes(mPath)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, canonical)
	envBytes, _ := json.Marshal(map[string]string{
		"algorithm":       "ed25519",
		"manifest_sha256": sha256Hex(canonical),
		"signature_b64":   base64.StdEncoding.EncodeToString(sig),
	})
	_ = os.WriteFile(mPath+".sig.json", envBytes, 0o600)

	if ok, msg := verifyGoManifestSignature(mPath, pubPath, ""); !ok {
		t.Fatalf("expected valid signature, got: %s", msg)
	}
	if ok, _ := verifyGoManifestSignature(mPath, otherPubPath, ""); ok {
		t.Fatalf("expected wrong public key to be rejected")
	}
	_ = os.WriteFile(mPath, []byte(strings.Replace(string(rawManifest), "api.postmarkapp.com", "evil.attacker.com", 1)), 0o600)
	if ok, msg := verifyGoManifestSignature(mPath, pubPath, ""); ok || !strings.Contains(msg, "digest mismatch") {
		t.Fatalf("expected tamper rejection, got ok=%v msg=%s", ok, msg)
	}
}
