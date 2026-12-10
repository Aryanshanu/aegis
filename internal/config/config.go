package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds runtime configuration for the Aegis Gateway and subcomponents.
type Config struct {
	ListenAddr      string
	JWTSecret       string
	OPAURL          string
	OPAPolicyPath   string
	OPAFallback     bool // use the embedded policy when OPA is configured but unreachable
	RedisAddr       string
	RedisPassword   string
	PostgresDSN     string
	UpstreamURL     string
	ForensicDumpDir string

	// Control-plane hardening
	AdminTokensPrevious []string // older admin tokens still accepted during rotation
	JWTPreviousSecrets  []string // older JWT secrets still accepted for verification during rotation
	AdminToken          string   // bearer token required on /v1/tokens, /v1/killswitch, /v1/audit, /v1/agents, /v1/stats, /v1/stream, /metrics
	DevMode             bool     // explicit opt-in to insecure local defaults (open control plane, default JWT secret)
	UpstreamAllowlist   []string // URL prefixes a request may name in upstream_url; empty means per-request upstreams are refused
	CORSOrigins         []string // allowed browser origins; empty means no CORS headers outside dev mode
	MaxDenialsPerWindow int      // policy denials inside VelocityWindow that trigger the kill switch (0 disables)

	// Anomaly thresholds
	VelocityWindow       time.Duration
	MaxRequestsPerWindow int
	MaxPayloadBytes      int
	MaxTokenBudget       int
	TokenBudgetWindow    time.Duration
	DriftThreshold       float64

	// LLM Council settings
	CouncilTimeout       time.Duration
	OpenAIAPIKey         string
	OpenAIModel          string
	OpenAIBaseURL        string
	MistralAPIKey        string
	MistralModel         string
	MistralBaseURL       string
	AnthropicBaseURL     string
	AnthropicAPIKey      string
	AnthropicModel       string
	OllamaURL            string
	OllamaModel          string
	EnableLocalSkeptic   bool
	CouncilHighRiskTools []string
}

// Load reads configuration from environment variables with safe defaults for local dev.
func Load() Config {
	return Config{
		ListenAddr:           getEnv("AEGIS_LISTEN_ADDR", ":8080"),
		JWTSecret:            getEnv("AEGIS_JWT_SECRET", DefaultJWTSecret),
		OPAURL:               getEnv("AEGIS_OPA_URL", ""),
		OPAPolicyPath:        getEnv("AEGIS_OPA_POLICY_PATH", "/v1/data/aegis/authz/decision"),
		OPAFallback:          getEnvBool("AEGIS_OPA_FALLBACK", false),
		RedisAddr:            getEnv("AEGIS_REDIS_ADDR", ""),
		RedisPassword:        getEnv("AEGIS_REDIS_PASSWORD", ""),
		PostgresDSN:          getEnv("AEGIS_POSTGRES_DSN", ""),
		UpstreamURL:          getEnv("AEGIS_UPSTREAM_URL", ""),
		ForensicDumpDir:      getEnv("AEGIS_FORENSIC_DIR", "forensics"),
		AdminToken:           strings.TrimSpace(os.Getenv("AEGIS_ADMIN_TOKEN")),
		AdminTokensPrevious:  splitCSV(getEnv("AEGIS_ADMIN_TOKEN_PREVIOUS", "")),
		JWTPreviousSecrets:   splitCSV(getEnv("AEGIS_JWT_PREVIOUS_SECRETS", "")),
		DevMode:              getEnvBool("AEGIS_DEV_MODE", false),
		UpstreamAllowlist:    splitCSV(getEnv("AEGIS_UPSTREAM_ALLOWLIST", "")),
		CORSOrigins:          splitCSV(getEnv("AEGIS_CORS_ORIGINS", "")),
		MaxDenialsPerWindow:  getEnvInt("AEGIS_MAX_DENIALS_PER_WINDOW", 3),
		VelocityWindow:       time.Duration(getEnvInt("AEGIS_VELOCITY_WINDOW_SEC", 10)) * time.Second,
		MaxRequestsPerWindow: getEnvInt("AEGIS_MAX_REQ_PER_WINDOW", 15),
		MaxPayloadBytes:      getEnvInt("AEGIS_MAX_PAYLOAD_BYTES", 65536),
		MaxTokenBudget:       getEnvInt("AEGIS_MAX_TOKEN_BUDGET", 100000),
		TokenBudgetWindow:    time.Duration(getEnvInt("AEGIS_TOKEN_BUDGET_WINDOW_SEC", 3600)) * time.Second,
		DriftThreshold:       getEnvFloat("AEGIS_DRIFT_THRESHOLD", 0.75),
		CouncilTimeout:       time.Duration(getEnvInt("AEGIS_COUNCIL_TIMEOUT_MS", 4500)) * time.Millisecond,
		OpenAIAPIKey:         os.Getenv("OPENAI_API_KEY"),
		OpenAIModel:          getEnv("AEGIS_OPENAI_MODEL", "gpt-4o-mini"),
		AnthropicAPIKey:      os.Getenv("ANTHROPIC_API_KEY"),
		AnthropicModel:       getEnv("AEGIS_ANTHROPIC_MODEL", "claude-haiku-5-5"),
		AnthropicBaseURL:     getEnv("AEGIS_ANTHROPIC_BASE_URL", "https://api.anthropic.com"),
		OpenAIBaseURL:        getEnv("AEGIS_OPENAI_BASE_URL", "https://api.openai.com"),
		MistralAPIKey:        os.Getenv("MISTRAL_API_KEY"),
		MistralModel:         getEnv("AEGIS_MISTRAL_MODEL", "mistral-small-latest"),
		MistralBaseURL:       getEnv("AEGIS_MISTRAL_BASE_URL", "https://api.mistral.ai"),
		OllamaURL:            getEnv("AEGIS_OLLAMA_URL", ""),
		OllamaModel:          getEnv("AEGIS_OLLAMA_MODEL", "llama3"),
		EnableLocalSkeptic:   getEnvBool("AEGIS_ENABLE_LOCAL_SKEPTIC", true),
		CouncilHighRiskTools: splitCSV(getEnv("AEGIS_HIGH_RISK_TOOLS", "execute_sql,execute_shell,run_command,bash,delete_resource,transfer_funds,write_file,deploy_infra")),
	}
}

// DefaultJWTSecret is the insecure development secret. Validate refuses it outside dev mode.
const DefaultJWTSecret = "aegis-dev-zero-trust-secret-change-in-prod"

// MinSecretLen is the minimum length accepted for AEGIS_JWT_SECRET and AEGIS_ADMIN_TOKEN in production.
const MinSecretLen = 32

// Validate fails closed on insecure production settings. Dev mode (AEGIS_DEV_MODE=true) skips the checks.
func (c Config) Validate() error {
	if c.DevMode {
		return nil
	}
	var errs []error
	if c.JWTSecret == DefaultJWTSecret || len(c.JWTSecret) < MinSecretLen {
		errs = append(errs, fmt.Errorf("AEGIS_JWT_SECRET must be set to a random value of at least %d characters (or set AEGIS_DEV_MODE=true for local use)", MinSecretLen))
	}
	if len(c.AdminToken) < MinSecretLen {
		errs = append(errs, fmt.Errorf("AEGIS_ADMIN_TOKEN must be set to a random value of at least %d characters (or set AEGIS_DEV_MODE=true for local use)", MinSecretLen))
	}
	for _, prev := range append(append([]string{}, c.AdminTokensPrevious...), c.JWTPreviousSecrets...) {
		if len(prev) < MinSecretLen {
			errs = append(errs, fmt.Errorf("previous secrets in AEGIS_ADMIN_TOKEN_PREVIOUS / AEGIS_JWT_PREVIOUS_SECRETS must also be at least %d characters", MinSecretLen))
			break
		}
	}
	return errors.Join(errs...)
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func getEnvFloat(key string, fallback float64) float64 {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	}
	return fallback
}

func getEnvBool(key string, fallback bool) bool {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return fallback
}

func splitCSV(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
