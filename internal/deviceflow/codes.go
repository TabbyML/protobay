package deviceflow

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
)

const (
	// userCodeAlphabet is the RFC 8628 §6.1 base-20 consonant alphabet
	// (no vowels, no ambiguous digits).
	userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"
	userCodeLength   = 8
	deviceCodeBytes  = 32
)

// GenerateDeviceCode creates a 256-bit random device code (base64url-encoded)
// and its 32-byte SHA-256 digest. Only the digest should be persisted.
func GenerateDeviceCode() (plaintext string, hash []byte, err error) {
	raw := make([]byte, deviceCodeBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, fmt.Errorf("deviceflow: generate device code: %w", err)
	}
	plaintext = base64.RawURLEncoding.EncodeToString(raw)
	return plaintext, HashDeviceCode(plaintext), nil
}

// HashDeviceCode returns the 32-byte SHA-256 hash of a plaintext device code.
func HashDeviceCode(deviceCode string) []byte {
	sum := sha256.Sum256([]byte(deviceCode))
	out := make([]byte, len(sum))
	copy(out, sum[:])
	return out
}

// GenerateUserCode returns a normalized 8-character code from the RFC 8628
// base-20 consonant alphabet (without dash).
func GenerateUserCode() (string, error) {
	max := big.NewInt(int64(len(userCodeAlphabet)))
	var b strings.Builder
	b.Grow(userCodeLength)
	for range userCodeLength {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", fmt.Errorf("deviceflow: generate user code: %w", err)
		}
		b.WriteByte(userCodeAlphabet[n.Int64()])
	}
	return b.String(), nil
}

// NormalizeUserCode uppercases raw and strips dashes and ASCII whitespace.
func NormalizeUserCode(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := range len(raw) {
		c := raw[i]
		if c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

// FormatUserCode formats a normalized 8-character user code as XXXX-XXXX.
func FormatUserCode(normalized string) string {
	if len(normalized) == userCodeLength {
		return normalized[:4] + "-" + normalized[4:]
	}
	return normalized
}

// IsValidUserCode reports whether normalized is an 8-character code drawn
// exclusively from the user code alphabet.
func IsValidUserCode(normalized string) bool {
	if len(normalized) != userCodeLength {
		return false
	}
	for i := range len(normalized) {
		if strings.IndexByte(userCodeAlphabet, normalized[i]) < 0 {
			return false
		}
	}
	return true
}
