package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds runtime configuration for the Aegis Gateway and subcomponents.
type Config struct {
	ListenAddr       string
	JWTSecret        string
	OPAURL           string
	OPAPolicyPath    string
	RedisAddr        string
	RedisPassword    string
	PostgresDSN      string
	UpstreamURL      string
	ForensicDumpDir  string

	// Anomaly thresholds
	VelocityWindow       time.Duration
	MaxRequestsPerWindow int
	MaxPayloadBytes      int
	MaxTokenBudget       int
	DriftThreshold       float64

	// LLM Council settings
	CouncilTimeout       time.Duration
	OpenAIAPIKey         string
	OpenAIModel          string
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
		JWTSecret:            getEnv("AEGIS_JWT_SECRET", "aegis-dev-zero-trust-secret-change-in-prod"),
		OPAURL:               getEnv("AEGIS_OPA_URL", ""),
		OPAPolicyPath:        getEnv("AEGIS_OPA_POLICY_PATH", "/v1/data/aegis/authz/decision"),
		RedisAddr:            getEnv("AEGIS_REDIS_ADDR", ""),
		RedisPassword:        getEnv("AEGIS_REDIS_PASSWORD", ""),
		PostgresDSN:          getEnv("AEGIS_POSTGRES_DSN", ""),
		UpstreamURL:          getEnv("AEGIS_UPSTREAM_URL", ""),
		ForensicDumpDir:      getEnv("AEGIS_FORENSIC_DIR", "forensics"),
		VelocityWindow:       time.Duration(getEnvInt("AEGIS_VELOCITY_WINDOW_SEC", 10)) * time.Second,
		MaxRequestsPerWindow: getEnvInt("AEGIS_MAX_REQ_PER_WINDOW", 15),
		MaxPayloadBytes:      getEnvInt("AEGIS_MAX_PAYLOAD_BYTES", 65536),
		MaxTokenBudget:       getEnvInt("AEGIS_MAX_TOKEN_BUDGET", 100000),
		DriftThreshold:       getEnvFloat("AEGIS_DRIFT_THRESHOLD", 0.75),
		CouncilTimeout:       time.Duration(getEnvInt("AEGIS_COUNCIL_TIMEOUT_MS", 4500)) * time.Millisecond,
		OpenAIAPIKey:         os.Getenv("OPENAI_API_KEY"),
		OpenAIModel:          getEnv("AEGIS_OPENAI_MODEL", "gpt-4o-mini"),
		AnthropicAPIKey:      os.Getenv("ANTHROPIC_API_KEY"),
		AnthropicModel:       getEnv("AEGIS_ANTHROPIC_MODEL", "claude-3-5-sonnet-latest"),
		OllamaURL:            getEnv("AEGIS_OLLAMA_URL", ""),
		OllamaModel:          getEnv("AEGIS_OLLAMA_MODEL", "llama3"),
		EnableLocalSkeptic:   getEnvBool("AEGIS_ENABLE_LOCAL_SKEPTIC", true),
		CouncilHighRiskTools: splitCSV(getEnv("AEGIS_HIGH_RISK_TOOLS", "execute_sql,execute_shell,run_command,bash,delete_resource,transfer_funds,write_file,deploy_infra")),
	}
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
