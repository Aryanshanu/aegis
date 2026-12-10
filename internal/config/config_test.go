package config

import (
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	strong := strings.Repeat("s", MinSecretLen)
	cases := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{"default secret refused", Config{JWTSecret: DefaultJWTSecret, AdminToken: strong}, true},
		{"short secret refused", Config{JWTSecret: "short", AdminToken: strong}, true},
		{"missing admin token refused", Config{JWTSecret: strong}, true},
		{"strong settings accepted", Config{JWTSecret: strong, AdminToken: strings.Repeat("a", MinSecretLen)}, false},
		{"dev mode skips checks", Config{JWTSecret: DefaultJWTSecret, DevMode: true}, false},
		{"weak previous secret refused", Config{JWTSecret: strong, AdminToken: strong, JWTPreviousSecrets: []string{"old"}}, true},
		{"strong previous secrets accepted", Config{JWTSecret: strong, AdminToken: strong, AdminTokensPrevious: []string{strong + "x"}}, false},
	}
	for _, c := range cases {
		if err := c.cfg.Validate(); (err != nil) != c.wantErr {
			t.Errorf("%s: err=%v, wantErr=%v", c.name, err, c.wantErr)
		}
	}
}

func TestLoadDefaultsAreSafe(t *testing.T) {
	t.Setenv("AEGIS_DEV_MODE", "")
	t.Setenv("AEGIS_JWT_SECRET", "")
	t.Setenv("AEGIS_ADMIN_TOKEN", "")
	c := Load()
	if c.DevMode {
		t.Fatal("dev mode must be opt-in")
	}
	if c.Validate() == nil {
		t.Fatal("an unconfigured gateway must refuse to start outside dev mode")
	}
	if len(c.UpstreamAllowlist) != 0 || len(c.CORSOrigins) != 0 {
		t.Fatal("upstream and CORS allowlists must default to empty")
	}
}
