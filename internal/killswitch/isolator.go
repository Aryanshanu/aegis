package killswitch

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Aryanshanu/aegis/internal/models"
)

// Isolator executes physical workload isolation when a KillSwitchEvent arrives.
type Isolator struct {
	Mode       string // "lockfile", "docker", "webhook", "kubernetes"
	DumpDir    string
	DockerHost string // e.g. unix:///var/run/docker.sock or http://127.0.0.1:2375
	WebhookURL string
	Kube       *KubeConfig // kubernetes mode; nil means in-cluster defaults
}

// QuarantineLabel is set on an agent's pods in kubernetes mode. The Helm chart ships a
// NetworkPolicy that denies all ingress and egress for pods carrying it, so the CNI
// drops the agent's traffic at the network layer.
const QuarantineLabel = "aegis.dev/quarantined"

// AgentLabel identifies which agent a workload (pod or container) runs.
const AgentLabel = "aegis.agent_id"

// KubeConfig locates the Kubernetes API. Zero values mean the in-cluster service account.
type KubeConfig struct {
	APIServer string // default https://kubernetes.default.svc
	Namespace string // default: the service account's namespace
	TokenPath string // default /var/run/secrets/kubernetes.io/serviceaccount/token
	CAPath    string // default /var/run/secrets/kubernetes.io/serviceaccount/ca.crt
	Client    *http.Client
}

// Isolate isolates the targeted agent using the configured runtime isolation mode.
func (i *Isolator) Isolate(ctx context.Context, ev models.KillSwitchEvent, rawPayload []byte) ([]string, error) {
	var actions []string

	// Always record a local forensic lock file first for auditability.
	_ = os.MkdirAll(i.DumpDir, 0o700)
	lockPath := filepath.Join(i.DumpDir, "isolated_"+SafeFileName(ev.AgentID)+".lock")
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
	case "kubernetes", "k8s":
		labelled, err := i.quarantinePods(ctx, ev)
		actions = append(actions, labelled...)
		if err != nil {
			return actions, err
		}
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
		"label": {fmt.Sprintf("%s=%s", AgentLabel, agentID)},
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
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("docker list containers: HTTP %d", resp.StatusCode)
	}

	var containers []struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&containers); err != nil {
		return nil, fmt.Errorf("decode docker containers: %w", err)
	}

	var paused []string
	var failed []string
	for _, c := range containers {
		pauseURL := fmt.Sprintf("%s/containers/%s/pause", baseURL, c.ID)
		pReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, pauseURL, nil)
		pResp, err := client.Do(pReq)
		if err == nil {
			pResp.Body.Close()
			if pResp.StatusCode >= 200 && pResp.StatusCode < 300 {
				paused = append(paused, "docker_paused:"+c.ID[:min(12, len(c.ID))])
				continue
			}
		}
		failed = append(failed, c.ID[:min(12, len(c.ID))])
	}
	if len(failed) > 0 {
		// A container that is still running means isolation did not happen: report it.
		return paused, fmt.Errorf("failed to pause containers %v", failed)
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

const saDir = "/var/run/secrets/kubernetes.io/serviceaccount/"

func (i *Isolator) kube() (*KubeConfig, error) {
	k := KubeConfig{}
	if i.Kube != nil {
		k = *i.Kube
	}
	if k.APIServer == "" {
		k.APIServer = "https://kubernetes.default.svc"
	}
	if k.TokenPath == "" {
		k.TokenPath = saDir + "token"
	}
	if k.Namespace == "" {
		ns, err := os.ReadFile(saDir + "namespace")
		if err != nil {
			return nil, fmt.Errorf("kubernetes namespace: %w", err)
		}
		k.Namespace = strings.TrimSpace(string(ns))
	}
	if k.Client == nil {
		caPath := k.CAPath
		if caPath == "" {
			caPath = saDir + "ca.crt"
		}
		pem, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("kubernetes CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("kubernetes CA: no certificates in %s", caPath)
		}
		k.Client = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	}
	return &k, nil
}

// quarantinePods labels every pod running the agent with QuarantineLabel.
func (i *Isolator) quarantinePods(ctx context.Context, ev models.KillSwitchEvent) ([]string, error) {
	k, err := i.kube()
	if err != nil {
		return nil, err
	}
	token, err := os.ReadFile(k.TokenPath)
	if err != nil {
		return nil, fmt.Errorf("kubernetes token: %w", err)
	}
	auth := "Bearer " + strings.TrimSpace(string(token))
	base := strings.TrimRight(k.APIServer, "/") + "/api/v1/namespaces/" + url.PathEscape(k.Namespace) + "/pods"

	listURL := base + "?labelSelector=" + url.QueryEscape(AgentLabel+"="+ev.AgentID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", auth)
	resp, err := k.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("list agent pods: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("list agent pods: HTTP %d", resp.StatusCode)
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return nil, fmt.Errorf("decode pod list: %w", err)
	}

	patch, _ := json.Marshal(map[string]any{"metadata": map[string]any{
		"labels":      map[string]string{QuarantineLabel: "true"},
		"annotations": map[string]string{"aegis.dev/quarantine-reason": ev.Reason, "aegis.dev/dump-id": ev.DumpID},
	}})
	var done, failed []string
	for _, pod := range list.Items {
		preq, err := http.NewRequestWithContext(ctx, http.MethodPatch, base+"/"+url.PathEscape(pod.Metadata.Name), bytes.NewReader(patch))
		if err != nil {
			failed = append(failed, pod.Metadata.Name)
			continue
		}
		preq.Header.Set("Authorization", auth)
		preq.Header.Set("Content-Type", "application/merge-patch+json")
		presp, err := k.Client.Do(preq)
		if err == nil {
			presp.Body.Close()
			if presp.StatusCode == http.StatusOK {
				done = append(done, "k8s_quarantined:"+pod.Metadata.Name)
				continue
			}
		}
		failed = append(failed, pod.Metadata.Name)
	}
	if len(failed) > 0 {
		return done, fmt.Errorf("failed to quarantine pods %v", failed)
	}
	return done, nil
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
