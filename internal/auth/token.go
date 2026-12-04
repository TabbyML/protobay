package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/icycodes/protobay/internal/storage"
)

const (
	// TokenPrefix is prepended to all minted personal access tokens.
	TokenPrefix = "protobay_"

	tokenRandomBytes = 32
)

// MintToken generates a cryptographically random bearer token with format
// "protobay_" + 43-char raw base64url(32 random bytes) and returns the plaintext
// alongside its 32-byte SHA-256 hash. Only the hash should be persisted.
func MintToken() (plaintext string, hash []byte, err error) {
	raw := make([]byte, tokenRandomBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, fmt.Errorf("auth: generate token bytes: %w", err)
	}
	plaintext = TokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	return plaintext, HashToken(plaintext), nil
}

// HashToken returns the 32-byte SHA-256 digest of a plaintext bearer token.
func HashToken(plaintext string) []byte {
	sum := sha256.Sum256([]byte(plaintext))
	out := make([]byte, len(sum))
	copy(out, sum[:])
	return out
}

// reservedOwnerNames are owner names that collide with server routes (§1.1).
var reservedOwnerNames = map[string]bool{
	"api": true, "oauth2": true, "static": true, "healthz": true, "readyz": true,
	"buf": true, "admin-api": true, "login": true, "logout": true, "settings": true,
	"new": true,
}

// IsReservedOwnerName reports whether name (case-insensitive) is reserved and
// cannot be used for a new user or organization.
func IsReservedOwnerName(name string) bool {
	return reservedOwnerNames[strings.ToLower(name)]
}

// CreateUser creates a new user account in meta and returns the stored record.
func CreateUser(ctx context.Context, meta storage.MetadataStore, username string, admin bool) (storage.User, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return storage.User{}, errors.New("auth: username must not be empty")
	}
	if strings.ContainsAny(username, " \t\r\n") {
		return storage.User{}, errors.New("auth: username must not contain whitespace")
	}
	if IsReservedOwnerName(username) {
		return storage.User{}, fmt.Errorf("auth: username %q is reserved", username)
	}
	now := time.Now().UTC()
	u := storage.User{
		ID:         storage.NewID(),
		Username:   username,
		Admin:      admin,
		CreateTime: now,
		UpdateTime: now,
	}
	if err := meta.CreateUser(ctx, u); err != nil {
		return storage.User{}, fmt.Errorf("auth: create user %q: %w", username, err)
	}
	return u, nil
}

// CreateToken mints a bearer token for the named user and stores only its
// SHA-256 hash in meta. A zero expiresIn creates a non-expiring token.
func CreateToken(ctx context.Context, meta storage.MetadataStore, username, note string, expiresIn time.Duration) (plaintext string, tok storage.Token, err error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return "", storage.Token{}, errors.New("auth: username must not be empty")
	}
	if expiresIn < 0 {
		return "", storage.Token{}, errors.New("auth: token expiry duration must not be negative")
	}

	user, err := meta.GetUserByUsername(ctx, username)
	if err != nil {
		return "", storage.Token{}, fmt.Errorf("auth: lookup user %q: %w", username, err)
	}

	plaintext, hash, err := MintToken()
	if err != nil {
		return "", storage.Token{}, err
	}

	now := time.Now().UTC()
	var expireTime *time.Time
	if expiresIn > 0 {
		exp := now.Add(expiresIn)
		expireTime = &exp
	}

	tok = storage.Token{
		ID:         storage.NewID(),
		UserID:     user.ID,
		Hash:       hash,
		Note:       note,
		CreateTime: now,
		ExpireTime: expireTime,
	}
	if err := meta.CreateToken(ctx, tok); err != nil {
		return "", storage.Token{}, fmt.Errorf("auth: store token: %w", err)
	}
	return plaintext, tok, nil
}
