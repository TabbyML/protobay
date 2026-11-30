package deviceflow

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// MinPasswordLength is the minimum accepted password length in Unicode code points.
	MinPasswordLength = 8

	passwordAlgorithm   = "pbkdf2-sha256"
	passwordIterations  = 600_000
	passwordSaltLen     = 16
	passwordKeyLen      = 32
	maxVerifyIterations = 10_000_000
)

// ErrPasswordTooShort is returned by HashPassword when a password is shorter
// than MinPasswordLength.
var ErrPasswordTooShort = errors.New("deviceflow: password must be at least 8 characters")

// HashPassword hashes password with PBKDF2-HMAC-SHA256 (600,000 iterations,
// 16-byte random salt, 32-byte derived key) and returns the encoded string:
//
//	pbkdf2-sha256$600000$<b64-salt>$<b64-hash>
func HashPassword(password string) (string, error) {
	return hashPasswordWithIterations(password, passwordIterations)
}

func hashPasswordWithIterations(password string, iterations int) (string, error) {
	if utf8.RuneCountInString(password) < MinPasswordLength {
		return "", ErrPasswordTooShort
	}
	salt := make([]byte, passwordSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("deviceflow: generate password salt: %w", err)
	}
	derived, err := pbkdf2.Key(sha256.New, password, salt, iterations, passwordKeyLen)
	if err != nil {
		return "", fmt.Errorf("deviceflow: derive password key: %w", err)
	}
	return fmt.Sprintf("%s$%d$%s$%s",
		passwordAlgorithm,
		iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(derived),
	), nil
}

// VerifyPassword reports whether password matches an encoded hash produced by
// HashPassword, using constant-time comparison.
func VerifyPassword(encodedHash, password string) bool {
	if encodedHash == "" || password == "" {
		return false
	}
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 4 || parts[0] != passwordAlgorithm {
		return false
	}
	iterations, err := strconv.Atoi(parts[1])
	if err != nil || iterations <= 0 || iterations > maxVerifyIterations {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) == 0 {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(expected) == 0 {
		return false
	}
	derived, err := pbkdf2.Key(sha256.New, password, salt, iterations, len(expected))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(derived, expected) == 1
}
