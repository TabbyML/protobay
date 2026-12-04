package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/icycodes/protobay/internal/audit"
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
	"metrics": true, "buf": true, "admin-api": true, "login": true, "logout": true,
	"settings": true, "new": true, "search": true,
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

// TokenOptions configures optional metadata, lifetime, scope, and owner
// restriction when minting a bearer token.
type TokenOptions struct {
	Note      string
	ExpiresIn time.Duration
	Scope     string       // "" defaults to storage.TokenScopeWrite
	OwnerID   string       // "" = all owners accessible to the user
	Actor     string       // optional audit actor override; defaults to principal or username
	Logger    *slog.Logger // optional audit logger; nil falls back to slog.Default()
}

// RevokeTokenOptions configures audit metadata when revoking a bearer token.
type RevokeTokenOptions struct {
	Actor  string       // optional audit actor override; defaults to principal or "system"
	Logger *slog.Logger // optional audit logger; nil falls back to slog.Default()
}

func tokenAuditActor(ctx context.Context, override, fallback string) string {
	if override != "" {
		return override
	}
	if p := FromContext(ctx); p.Authenticated() {
		return audit.Actor(p.Username, p.UserID)
	}
	if fallback != "" {
		return fallback
	}
	return "system"
}

// ValidateTokenScope normalizes and validates a token scope string. Empty
// defaults to storage.TokenScopeWrite.
func ValidateTokenScope(scope string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(scope))
	if s == "" {
		return storage.TokenScopeWrite, nil
	}
	if s != storage.TokenScopeRead && s != storage.TokenScopeWrite {
		return "", fmt.Errorf("auth: invalid token scope %q (must be %q or %q)", scope, storage.TokenScopeRead, storage.TokenScopeWrite)
	}
	return s, nil
}

// CreateToken mints a bearer token for the named user with default write scope
// and stores only its SHA-256 hash in meta. A zero expiresIn creates a
// non-expiring token.
func CreateToken(ctx context.Context, meta storage.MetadataStore, username, note string, expiresIn time.Duration) (plaintext string, tok storage.Token, err error) {
	return CreateTokenWithOptions(ctx, meta, username, TokenOptions{
		Note:      note,
		ExpiresIn: expiresIn,
		Scope:     storage.TokenScopeWrite,
	})
}

// CreateTokenWithOptions mints a bearer token for the named user with the given
// options and stores only its SHA-256 hash in meta. A zero ExpiresIn creates a
// non-expiring token.
func CreateTokenWithOptions(ctx context.Context, meta storage.MetadataStore, username string, opts TokenOptions) (plaintext string, tok storage.Token, err error) {
	username = strings.TrimSpace(username)
	actor := tokenAuditActor(ctx, opts.Actor, username)
	logFail := func(e error) (string, storage.Token, error) {
		audit.Log(ctx, opts.Logger, audit.Event{
			Actor:   actor,
			Action:  "token.create",
			Target:  "user:" + username,
			Outcome: audit.OutcomeFailure,
			Attrs:   []slog.Attr{slog.String("error", e.Error())},
		})
		return "", storage.Token{}, e
	}
	if username == "" {
		return logFail(errors.New("auth: username must not be empty"))
	}
	if opts.ExpiresIn < 0 {
		return logFail(errors.New("auth: token expiry duration must not be negative"))
	}
	scope, err := ValidateTokenScope(opts.Scope)
	if err != nil {
		return logFail(err)
	}

	user, err := meta.GetUserByUsername(ctx, username)
	if err != nil {
		return logFail(fmt.Errorf("auth: lookup user %q: %w", username, err))
	}

	plaintext, hash, err := MintToken()
	if err != nil {
		return logFail(err)
	}

	now := time.Now().UTC()
	var expireTime *time.Time
	if opts.ExpiresIn > 0 {
		exp := now.Add(opts.ExpiresIn)
		expireTime = &exp
	}

	tok = storage.Token{
		ID:         storage.NewID(),
		UserID:     user.ID,
		Hash:       hash,
		Note:       opts.Note,
		Scope:      scope,
		OwnerID:    strings.TrimSpace(opts.OwnerID),
		CreateTime: now,
		ExpireTime: expireTime,
	}
	if err := meta.CreateToken(ctx, tok); err != nil {
		return logFail(fmt.Errorf("auth: store token: %w", err))
	}
	attrs := []slog.Attr{
		slog.String("user", user.Username),
		slog.String("scope", tok.Scope),
	}
	if tok.OwnerID != "" {
		attrs = append(attrs, slog.String("owner_id", tok.OwnerID))
	}
	audit.Log(ctx, opts.Logger, audit.Event{
		Actor:   actor,
		Action:  "token.create",
		Target:  "token:" + tok.ID,
		Outcome: audit.OutcomeSuccess,
		Attrs:   attrs,
	})
	return plaintext, tok, nil
}

// RevokeToken deletes the token identified by tokenID from meta and emits a
// structured audit log record.
func RevokeToken(ctx context.Context, meta storage.MetadataStore, tokenID string, opts RevokeTokenOptions) error {
	actor := tokenAuditActor(ctx, opts.Actor, "system")
	if err := meta.DeleteToken(ctx, tokenID); err != nil {
		audit.Log(ctx, opts.Logger, audit.Event{
			Actor:   actor,
			Action:  "token.revoke",
			Target:  "token:" + tokenID,
			Outcome: audit.OutcomeFailure,
			Attrs:   []slog.Attr{slog.String("error", err.Error())},
		})
		return err
	}
	audit.Log(ctx, opts.Logger, audit.Event{
		Actor:   actor,
		Action:  "token.revoke",
		Target:  "token:" + tokenID,
		Outcome: audit.OutcomeSuccess,
	})
	return nil
}
