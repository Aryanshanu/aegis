package auth

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aegis-ai/aegis/internal/models"
	"github.com/golang-jwt/jwt/v5"
)

// AgentClaims encodes Zero-Trust scope claims for an autonomous agent.
type AgentClaims struct {
	AgentID        string   `json:"agent_id"`
	Role           string   `json:"role"`
	AllowedTools   []string `json:"allowed_tools"`
	AllowedTargets []string `json:"allowed_targets,omitempty"`
	Scopes         []string `json:"scopes"`
	MaxRisk        string   `json:"max_risk"`
	jwt.RegisteredClaims
}

// TokenManager mints and verifies scoped agent JWTs.
type TokenManager struct {
	secret []byte
}

// NewTokenManager creates a TokenManager using the configured HMAC secret.
func NewTokenManager(secret string) *TokenManager {
	return &TokenManager{secret: []byte(secret)}
}

// MintToken issues a signed JWT for an agent identity.
func (tm *TokenManager) MintToken(id models.AgentIdentity, ttl time.Duration) (string, error) {
	if id.AgentID == "" {
		return "", errors.New("agent_id is required")
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	maxRisk := id.MaxRisk
	if maxRisk == "" {
		maxRisk = string(models.RiskMedium)
	}
	jti := id.TokenID
	if jti == "" {
		jti = fmt.Sprintf("tok-%s-%d", id.AgentID, time.Now().UnixNano())
	}

	now := time.Now()
	claims := AgentClaims{
		AgentID:        id.AgentID,
		Role:           id.Role,
		AllowedTools:   id.AllowedTools,
		AllowedTargets: id.AllowedTargets,
		Scopes:         id.Scopes,
		MaxRisk:        maxRisk,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        jti,
			Subject:   id.AgentID,
			Issuer:    "aegis-control-plane",
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(tm.secret)
}

// VerifyBearer validates an Authorization header ("Bearer <jwt>") or raw token string.
func (tm *TokenManager) VerifyBearer(header string) (models.AgentIdentity, error) {
	raw := strings.TrimSpace(header)
	if strings.HasPrefix(strings.ToLower(raw), "bearer ") {
		raw = strings.TrimSpace(raw[7:])
	}
	if raw == "" {
		return models.AgentIdentity{}, errors.New("missing agent bearer token")
	}

	parsed, err := jwt.ParseWithClaims(raw, &AgentClaims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return tm.secret, nil
	})
	if err != nil {
		return models.AgentIdentity{}, fmt.Errorf("invalid agent jwt: %w", err)
	}

	claims, ok := parsed.Claims.(*AgentClaims)
	if !ok || !parsed.Valid {
		return models.AgentIdentity{}, errors.New("invalid agent jwt claims")
	}
	agentID := claims.AgentID
	if agentID == "" {
		agentID = claims.Subject
	}
	maxRisk := claims.MaxRisk
	if maxRisk == "" {
		maxRisk = string(models.RiskMedium)
	}

	return models.AgentIdentity{
		AgentID:        agentID,
		Role:           claims.Role,
		AllowedTools:   claims.AllowedTools,
		AllowedTargets: claims.AllowedTargets,
		Scopes:         claims.Scopes,
		MaxRisk:        maxRisk,
		TokenID:        claims.ID,
	}, nil
}
