package audit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// HMACKeyEnv names the environment variable that turns on the keyed audit chain.
const HMACKeyEnv = "AEGIS_AUDIT_HMAC_KEY"

// MinHMACKeyLen is the shortest key accepted (bytes of the string as given).
const MinHMACKeyLen = 16

// CheckKeyEnv returns an error when AEGIS_AUDIT_HMAC_KEY is set but shorter than
// MinHMACKeyLen, so startup can refuse instead of silently running an unkeyed chain.
// Unset or empty is fine (unkeyed by choice). The key value is never included.
func CheckKeyEnv() error {
	k := strings.TrimSpace(os.Getenv(HMACKeyEnv))
	if k != "" && len(k) < MinHMACKeyLen {
		return fmt.Errorf("%s is set but only %d characters; it must be at least %d (unset it to run an unkeyed chain)", HMACKeyEnv, len(k), MinHMACKeyLen)
	}
	return nil
}

// SignedAnchor is a chain head, signed with the audit HMAC key, that an operator ships to
// storage the gateway and its database admin cannot write (object lock, another account,
// a ticket). Checking it later shows whether the chain still contains that record.
// It detects a rewritten or truncated history; it does not stop one.
type SignedAnchor struct {
	Version   int    `json:"version"`
	Root      string `json:"root_hash"`
	Position  int64  `json:"position"`
	Hash      string `json:"record_hash"`
	Timestamp string `json:"timestamp"` // RFC 3339, UTC
	MAC       string `json:"mac"`
}

func anchorMAC(key []byte, a SignedAnchor) string {
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "aegis-audit-anchor-v%d\n%s\n%d\n%s\n%s", a.Version, a.Root, a.Position, a.Hash, a.Timestamp)
	return hex.EncodeToString(m.Sum(nil))
}

// Keyed reports whether the chain is sealed with an HMAC key.
func (l *Logger) Keyed() bool { return len(l.key) > 0 }

// ExportAnchor signs this gateway's current chain head. It needs the HMAC key.
func (l *Logger) ExportAnchor() (SignedAnchor, error) {
	if len(l.key) == 0 {
		return SignedAnchor{}, errors.New(HMACKeyEnv + " is not set: anchors are signed with the audit key")
	}
	l.mu.Lock()
	root, seq, head := l.root, l.seq, l.lastHash
	l.mu.Unlock()
	if seq == 0 {
		return SignedAnchor{}, errors.New("the chain is empty: nothing to anchor yet")
	}
	a := SignedAnchor{Version: 1, Root: root, Position: seq, Hash: head, Timestamp: time.Now().UTC().Format(time.RFC3339)}
	a.MAC = anchorMAC(l.key, a)
	return a, nil
}

// VerifyAnchorSignature checks the MAC of a signed anchor with key.
func VerifyAnchorSignature(key []byte, a SignedAnchor) error {
	if len(key) == 0 {
		return errors.New("no key")
	}
	if a.Version != 1 {
		return fmt.Errorf("unsupported anchor version %d", a.Version)
	}
	if !isHex64(a.Hash) || !isHex64(a.Root) || a.Position < 1 {
		return errors.New("malformed anchor")
	}
	if _, err := time.Parse(time.RFC3339, a.Timestamp); err != nil {
		return errors.New("malformed anchor timestamp")
	}
	want, _ := hex.DecodeString(anchorMAC(key, a))
	got, err := hex.DecodeString(a.MAC)
	if err != nil || !hmac.Equal(want, got) {
		return errors.New("anchor signature does not match: wrong key or the anchor was edited")
	}
	return nil
}

// AsAnchor converts a signed anchor into a chain check.
func (a SignedAnchor) AsAnchor() Anchor {
	return Anchor{Root: a.Root, Position: a.Position, Hash: a.Hash}
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// FormatAnchorParam renders an anchor for the /v1/audit/verify?anchor= parameter.
func (a SignedAnchor) FormatAnchorParam() string {
	return a.Root + ":" + strconv.FormatInt(a.Position, 10) + ":" + a.Hash
}
