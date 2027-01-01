package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Aryanshanu/aegis/internal/audit"
	"github.com/Aryanshanu/aegis/internal/models"
)

const cliKey = "cli-test-audit-key-0123456789"

func fakeGateway(t *testing.T, verifyStatus int) (*httptest.Server, *string) {
	t.Helper()
	t.Setenv(audit.HMACKeyEnv, cliKey)
	l := audit.NewLogger("")
	t.Cleanup(l.Close)
	l.Record(context.Background(), models.AuditEvent{EventID: "e1", Timestamp: time.Now()}, "")
	a, err := l.ExportAnchor()
	if err != nil {
		t.Fatal(err)
	}
	var seen string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/audit/anchor":
			_ = json.NewEncoder(w).Encode(a)
		case "/v1/audit/verify":
			seen = r.URL.RawQuery
			w.WriteHeader(verifyStatus)
			_, _ = w.Write([]byte(`{"valid":` + strconv.FormatBool(verifyStatus == 200) + `}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

func TestAuditCLIAnchorAndVerify(t *testing.T) {
	srv, seen := fakeGateway(t, http.StatusOK)
	file := filepath.Join(t.TempDir(), "anchor.json")
	var out, errb bytes.Buffer
	if code := runAuditCommand([]string{"anchor", "--gateway", srv.URL, "--out", file}, &out, &errb); code != 0 {
		t.Fatalf("anchor exit %d: %s", code, errb.String())
	}
	if st, err := os.Stat(file); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("anchor file must be 0600, got %v (%v)", st, err)
	}
	out.Reset()
	if code := runAuditCommand([]string{"verify", "--gateway", srv.URL, "--anchor", file}, &out, &errb); code != 0 {
		t.Fatalf("verify: %d %s %s", code, out.String(), errb.String())
	}
	if !strings.Contains(*seen, "anchor=") || !strings.Contains(out.String(), "OK") {
		t.Fatalf("query %q out %q", *seen, out.String())
	}

	// An edited anchor file is refused before the gateway is asked anything.
	raw, _ := os.ReadFile(file)
	os.WriteFile(file, []byte(strings.Replace(string(raw), `"position": 1`, `"position": 3`, 1)), 0o600)
	*seen = ""
	out.Reset()
	if code := runAuditCommand([]string{"verify", "--gateway", srv.URL, "--anchor", file}, &out, &errb); code != 1 || *seen != "" {
		t.Fatalf("edited anchor: code %d query %q out %s", code, *seen, out.String())
	}

	// A wrong key in the shell is refused too.
	t.Setenv(audit.HMACKeyEnv, "not-the-gateways-key-0123456")
	os.WriteFile(file, raw, 0o600)
	if code := runAuditCommand([]string{"verify", "--gateway", srv.URL, "--anchor", file}, &out, &errb); code != 1 {
		t.Fatalf("wrong key: %d", code)
	}
}

func TestAuditCLIFailedVerificationExitsNonZero(t *testing.T) {
	srv, _ := fakeGateway(t, http.StatusConflict)
	var out, errb bytes.Buffer
	if code := runAuditCommand([]string{"verify", "--gateway", srv.URL}, &out, &errb); code != 1 || !strings.Contains(out.String(), "FAILED") {
		t.Fatalf("code %d out %s", code, out.String())
	}
	if code := runAuditCommand([]string{"verify", "--scope", "bogus"}, &out, &errb); code != 2 {
		t.Fatalf("bad scope: %d", code)
	}
	if code := runAuditCommand(nil, &out, &errb); code != 2 {
		t.Fatalf("no args: %d", code)
	}
}
