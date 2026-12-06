package killswitch

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aegis-ai/aegis/internal/models"
)

// Isolator executes physical workload isolation when a KillSwitchEvent arrives.
type Isolator struct {
	Mode       string // "lockfile", "docker", "webhook"
	DumpDir    string
	DockerHost string // e.g. unix:///var/run/docker.sock or http://127.0.0.1:2375
	WebhookURL string
}

// Isolate isolates the targeted agent using the configured runtime isolation mode.
func (i *Isolator) Isolate(ctx context.Context, ev models.KillSwitchEvent, rawPayload []byte) ([]string, error) {
	var actions []string

	// Always record a local forensic lock file first for auditability.
	_ = os.MkdirAll(i.DumpDir, 0o755)
	lockPath := filepath.Join(i.DumpDir, "isolated_"+ev.AgentID+".lock")
	if err := os.WriteFile(lockPath, rawPayload, 0o600); err != nil {
		return actions, fmt.Errorf("write lockfile: %w", err)
	}
	actions = append(actions, "lockfile:"+lockPath)

	switch strings.ToLower(strings.TrimSpace(i.Mode)) {
	case "docker":
		paused, err := i.pauseDockerContainers(ctx, ev.AgentID)
		if err != nil {
			return actions, err
		}
		actions = append(actions, paused...)
	case "webhook":
		if i.WebhookURL != "" {
			if err := i.notifyWebhook(ctx, ev); err != nil {
				return actions, err
			}
			actions = append(actions, "webhook:"+i.WebhookURL)
		}
	}
	return actions, nil
}

func (i *Isolator) pauseDockerContainers(ctx context.Context, agentID string) ([]string, error) {
	client, baseURL, err := dockerHTTPClient(i.DockerHost)
	if err != nil {
		return nil, err
	}

	filtersJSON, _ := json.Marshal(map[string][]string{
		"label": {fmt.Sprintf("aegis.agent_id=%s", agentID)},
	})
	listURL := fmt.Sprintf("%s/containers/json?filters=%s", baseURL, url.QueryEscape(string(filtersJSON)))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("docker list containers: %w", err)
	}
	defer resp.Body.Close()

	var containers []struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&containers); err != nil {
		return nil, fmt.Errorf("decode docker containers: %w", err)
	}

	var paused []string
	for _, c := range containers {
		pauseURL := fmt.Sprintf("%s/containers/%s/pause", baseURL, c.ID)
		pReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, pauseURL, nil)
		pResp, err := client.Do(pReq)
		if err == nil {
			pResp.Body.Close()
			if pResp.StatusCode >= 200 && pResp.StatusCode < 300 {
				paused = append(paused, "docker_paused:"+c.ID[:min(12, len(c.ID))])
			}
		}
	}
	return paused, nil
}

func (i *Isolator) notifyWebhook(ctx context.Context, ev models.KillSwitchEvent) error {
	body, _ := json.Marshal(ev)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, i.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("isolation webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func dockerHTTPClient(host string) (*http.Client, string, error) {
	if host == "" {
		host = "unix:///var/run/docker.sock"
	}
	if strings.HasPrefix(host, "unix://") {
		sockPath := strings.TrimPrefix(host, "unix://")
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", sockPath)
			},
		}
		return &http.Client{Transport: tr, Timeout: 3 * time.Second}, "http://docker", nil
	}
	return &http.Client{Timeout: 3 * time.Second}, strings.TrimRight(host, "/"), nil
}
