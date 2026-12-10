package auth

import (
	"strings"
	"testing"
	"time"

	"github.com/Aryanshanu/aegis/internal/models"
	"github.com/golang-jwt/jwt/v5"
)

const secret = "test-secret-0123456789abcdef0123456789"

func TestRoundTrip(t *testing.T) {
	tm := NewTokenManager(secret)
	tok, err := tm.MintToken(models.AgentIdentity{AgentID: "a", AllowedTools: []string{"x"}, MaxRisk: "high"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	id, err := tm.VerifyBearer("Bearer " + tok)
	if err != nil || id.AgentID != "a" || id.MaxRisk != "high" || id.TokenID == "" {
		t.Fatalf("round trip failed: %+v %v", id, err)
	}
}

func TestTTLIsCapped(t *testing.T) {
	tm := NewTokenManager(secret)
	tok, _ := tm.MintToken(models.AgentIdentity{AgentID: "a"}, 365*24*time.Hour)
	claims := &AgentClaims{}
	_, _, _ = jwt.NewParser().ParseUnverified(tok, claims)
	if ttl := claims.ExpiresAt.Sub(claims.IssuedAt.Time); ttl > MaxTokenTTL {
		t.Fatalf("ttl %s exceeds cap %s", ttl, MaxTokenTTL)
	}
}

func sign(t *testing.T, method jwt.SigningMethod, key any, claims AgentClaims) string {
	t.Helper()
	s, err := jwt.NewWithClaims(method, claims).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRejectsForgedTokens(t *testing.T) {
	tm := NewTokenManager(secret)
	now := time.Now()
	good := AgentClaims{AgentID: "a", RegisteredClaims: jwt.RegisteredClaims{Issuer: Issuer, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour))}}

	noExp := good
	noExp.ExpiresAt = nil
	expired := good
	expired.ExpiresAt = jwt.NewNumericDate(now.Add(-time.Minute))
	wrongIss := good
	wrongIss.Issuer = "someone-else"

	cases := map[string]string{
		"wrong secret":    sign(t, jwt.SigningMethodHS256, []byte("other-secret-0123456789abcdef012345"), good),
		"HS512 not HS256": sign(t, jwt.SigningMethodHS512, []byte(secret), good),
		"alg none":        sign(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, good),
		"no expiry":       sign(t, jwt.SigningMethodHS256, []byte(secret), noExp),
		"expired":         sign(t, jwt.SigningMethodHS256, []byte(secret), expired),
		"wrong issuer":    sign(t, jwt.SigningMethodHS256, []byte(secret), wrongIss),
		"empty":           "",
		"garbage":         "not.a.jwt",
	}
	for name, tok := range cases {
		if _, err := tm.VerifyBearer("Bearer " + tok); err == nil {
			t.Errorf("%s: token accepted", name)
		}
	}
	if _, err := tm.VerifyBearer(strings.ToUpper("bearer ") + sign(t, jwt.SigningMethodHS256, []byte(secret), good)); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
}

func TestSecretRotation(t *testing.T) {
	oldSecret := "old-secret-0123456789abcdef0123456789"
	old := NewTokenManager(oldSecret)
	tok, _ := old.MintToken(models.AgentIdentity{AgentID: "a"}, time.Hour)

	rotated := NewTokenManager(secret, oldSecret)
	if _, err := rotated.VerifyBearer(tok); err != nil {
		t.Fatalf("token signed with the previous secret should verify during rotation: %v", err)
	}
	fresh, _ := rotated.MintToken(models.AgentIdentity{AgentID: "a"}, time.Hour)
	if _, err := old.VerifyBearer(fresh); err == nil {
		t.Fatal("new tokens must be signed with the new secret")
	}
	if _, err := NewTokenManager(secret).VerifyBearer(tok); err == nil {
		t.Fatal("once the previous secret is dropped its tokens must fail")
	}
}
