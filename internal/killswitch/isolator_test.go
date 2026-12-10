package killswitch

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Aryanshanu/aegis/internal/models"
)

func TestLockfileModeAndPathSafety(t *testing.T) {
	dir := t.TempDir()
	iso := &Isolator{Mode: "lockfile", DumpDir: dir}
	actions, err := iso.Isolate(context.Background(), models.KillSwitchEvent{AgentID: "../../etc/evil"}, []byte(`{}`))
	if err != nil || len(actions) != 1 {
		t.Fatalf("lockfile isolate: %v %v", actions, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || strings.Contains(entries[0].Name(), "/") || !strings.HasPrefix(entries[0].Name(), "isolated_") {
		t.Fatalf("lock file escaped or misnamed: %v", entries)
	}
	if _, err := os.Stat(filepath.Join(dir, "..", "..", "etc", "evil.lock")); err == nil {
		t.Fatal("path traversal wrote outside the dump dir")
	}
}

func TestWebhookMode(t *testing.T) {
	var got models.KillSwitchEvent
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
	}))
	defer hook.Close()
	iso := &Isolator{Mode: "webhook", DumpDir: t.TempDir(), WebhookURL: hook.URL}
	if _, err := iso.Isolate(context.Background(), models.KillSwitchEvent{AgentID: "a", Reason: "veto"}, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if got.AgentID != "a" || got.Reason != "veto" {
		t.Fatalf("webhook payload: %+v", got)
	}

	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer failing.Close()
	iso.WebhookURL = failing.URL
	if _, err := iso.Isolate(context.Background(), models.KillSwitchEvent{AgentID: "a"}, nil); err == nil {
		t.Fatal("webhook failure must be reported")
	}
}

func TestDockerModePausesLabelledContainers(t *testing.T) {
	var paused []string
	failPause := false
	docker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/containers/json":
			if !strings.Contains(r.URL.Query().Get("filters"), "aegis.agent_id=agent-7") {
				t.Errorf("missing label filter: %s", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`[{"Id":"aaaaaaaaaaaaaaaa"},{"Id":"bbbbbbbbbbbbbbbb"}]`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pause"):
			if failPause {
				w.WriteHeader(500)
				return
			}
			paused = append(paused, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer docker.Close()
	iso := &Isolator{Mode: "docker", DumpDir: t.TempDir(), DockerHost: docker.URL}
	actions, err := iso.Isolate(context.Background(), models.KillSwitchEvent{AgentID: "agent-7"}, nil)
	if err != nil || len(paused) != 2 || len(actions) != 3 {
		t.Fatalf("docker pause: actions=%v paused=%v err=%v", actions, paused, err)
	}
	failPause = true
	if _, err := iso.Isolate(context.Background(), models.KillSwitchEvent{AgentID: "agent-7"}, nil); err == nil {
		t.Fatal("a container that could not be paused must be reported as an error")
	}
}

func TestSafeFileName(t *testing.T) {
	for in, want := range map[string]string{"agent-01": "agent-01", "../x": "___x", "": "unknown", "a b/c": "a_b_c"} {
		if got := SafeFileName(in); got != want {
			t.Errorf("SafeFileName(%q)=%q want %q", in, got, want)
		}
	}
}

func TestKubernetesModeQuarantinesAgentPods(t *testing.T) {
	var patched []string
	var gotAuth, gotType string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/agents/pods":
			if r.URL.Query().Get("labelSelector") != "aegis.agent_id=hr-agent" {
				t.Errorf("selector %q", r.URL.Query().Get("labelSelector"))
			}
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"hr-agent-0"}},{"metadata":{"name":"hr-agent-1"}}]}`))
		case r.Method == http.MethodPatch:
			gotType = r.Header.Get("Content-Type")
			var body map[string]map[string]map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["metadata"]["labels"][QuarantineLabel] != "true" {
				t.Errorf("patch missing quarantine label: %v", body)
			}
			patched = append(patched, filepath.Base(r.URL.Path))
		}
	}))
	defer api.Close()
	tokenPath := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(tokenPath, []byte("sa-token\n"), 0o600)

	iso := &Isolator{Mode: "kubernetes", DumpDir: t.TempDir(), Kube: &KubeConfig{APIServer: api.URL, Namespace: "agents", TokenPath: tokenPath, Client: api.Client()}}
	actions, err := iso.Isolate(context.Background(), models.KillSwitchEvent{AgentID: "hr-agent", Reason: "repeated_policy_denials"}, nil)
	if err != nil || len(patched) != 2 || len(actions) != 3 {
		t.Fatalf("actions=%v patched=%v err=%v", actions, patched, err)
	}
	if gotAuth != "Bearer sa-token" || gotType != "application/merge-patch+json" {
		t.Fatalf("auth=%q content-type=%q", gotAuth, gotType)
	}
}

func TestKubernetesModeReportsAPIFailure(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer api.Close()
	tokenPath := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(tokenPath, []byte("t"), 0o600)
	iso := &Isolator{Mode: "kubernetes", DumpDir: t.TempDir(), Kube: &KubeConfig{APIServer: api.URL, Namespace: "agents", TokenPath: tokenPath, Client: api.Client()}}
	if _, err := iso.Isolate(context.Background(), models.KillSwitchEvent{AgentID: "a"}, nil); err == nil {
		t.Fatal("RBAC failure must surface as an error")
	}
}
