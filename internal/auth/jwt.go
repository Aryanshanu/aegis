package auth

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Aryanshanu/aegis/internal/models"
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
	// A pointer, so an empty allowlist ("no commands") survives omitempty while an
	// unset one is left out of the token.
	AllowedCommands *[]models.CommandRule `json:"allowed_commands,omitempty"`
	jwt.RegisteredClaims
}

// MaxTokenTTL caps agent token lifetime. It matches the 24h retention of
// jti revocations in Redis, so a revoked token can never outlive its revocation record.
const MaxTokenTTL = 24 * time.Hour

// Issuer is the iss claim on every agent token; tokens with another issuer are rejected.
const Issuer = "aegis-control-plane"

// TokenManager mints and verifies scoped agent JWTs.
type TokenManager struct {
	secret   []byte
	previous [][]byte
}

// NewTokenManager creates a TokenManager that signs with secret. Tokens signed with any
// of the previous secrets still verify, so the signing key can be rotated without
// cutting off agents mid-run; drop a previous secret once its tokens have expired (24h).
func NewTokenManager(secret string, previous ...string) *TokenManager {
	tm := &TokenManager{secret: []byte(secret)}
	for _, p := range previous {
		if p != "" {
			tm.previous = append(tm.previous, []byte(p))
		}
	}
	return tm
}

// MintToken issues a signed JWT for an agent identity.
func (tm *TokenManager) MintToken(id models.AgentIdentity, ttl time.Duration) (string, error) {
	if id.AgentID == "" {
		return "", errors.New("agent_id is required")
	}
	if ttl <= 0 || ttl > MaxTokenTTL {
		ttl = MaxTokenTTL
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
		AgentID:         id.AgentID,
		Role:            id.Role,
		AllowedTools:    id.AllowedTools,
		AllowedTargets:  id.AllowedTargets,
		Scopes:          id.Scopes,
		MaxRisk:         maxRisk,
		AllowedCommands: commandClaim(id.AllowedCommands),
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        jti,
			Subject:   id.AgentID,
			Issuer:    Issuer,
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

	keys := jwt.VerificationKeySet{Keys: []jwt.VerificationKey{tm.secret}}
	for _, p := range tm.previous {
		keys.Keys = append(keys.Keys, p)
	}
	parsed, err := jwt.ParseWithClaims(raw, &AgentClaims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		if len(keys.Keys) == 1 {
			return tm.secret, nil
		}
		return keys, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithIssuer(Issuer), jwt.WithExpirationRequired())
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
		AgentID:         agentID,
		Role:            claims.Role,
		AllowedTools:    claims.AllowedTools,
		AllowedTargets:  claims.AllowedTargets,
		Scopes:          claims.Scopes,
		MaxRisk:         maxRisk,
		TokenID:         claims.ID,
		AllowedCommands: commandList(claims.AllowedCommands),
	}, nil
}

func commandClaim(rules []models.CommandRule) *[]models.CommandRule {
	if rules == nil {
		return nil
	}
	out := append([]models.CommandRule{}, rules...)
	return &out
}

func commandList(rules *[]models.CommandRule) []models.CommandRule {
	if rules == nil {
		return nil
	}
	return append([]models.CommandRule{}, *rules...)
}
