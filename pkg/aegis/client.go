package aegis

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aegis-ai/aegis/internal/models"
)

// Client provides a lightweight Go SDK for routing agent tool calls through the Aegis Gateway.
type Client struct {
	baseURL    string
	agentToken string
	httpClient *http.Client
}

// NewClient initializes an Aegis SDK client.
func NewClient(baseURL, agentToken string) *Client {
	return &Client{
		baseURL:    strings.TrimRight(baseURL, "/"),
		agentToken: agentToken,
		httpClient: &http.Client{Timeout: 10 * time.Second},
	}
}

// Intercept submits a tool call to Aegis for Zero-Trust inspection and execution.
func (c *Client) Intercept(ctx context.Context, req models.ToolCallRequest) (*models.InterceptResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/intercept", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.agentToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.agentToken)
	}

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var out models.InterceptResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode aegis response (status %d): %w", resp.StatusCode, err)
	}
	return &out, nil
}
