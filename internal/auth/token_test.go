package auth_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/storage"
)

func TestMintAndHashToken(t *testing.T) {
	plaintext, hash, err := auth.MintToken()
	if err != nil {
		t.Fatalf("MintToken error: %v", err)
	}
	if !strings.HasPrefix(plaintext, auth.TokenPrefix) {
		t.Fatalf("plaintext %q missing prefix %q", plaintext, auth.TokenPrefix)
	}
	encoded := strings.TrimPrefix(plaintext, auth.TokenPrefix)
	if len(encoded) != 43 {
		t.Fatalf("encoded suffix length = %d, want 43", len(encoded))
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("invalid base64url suffix: %v", err)
	}
	if len(raw) != 32 {
		t.Fatalf("decoded random length = %d, want 32", len(raw))
	}

	if len(hash) != sha256.Size {
		t.Fatalf("hash length = %d, want %d", len(hash), sha256.Size)
	}
	want := sha256.Sum256([]byte(plaintext))
	if !bytes.Equal(hash, want[:]) {
		t.Fatalf("hash = %x, want sha256 %x", hash, want)
	}
	if !bytes.Equal(auth.HashToken(plaintext), want[:]) {
		t.Fatalf("HashToken mismatch")
	}

	plaintext2, _, err := auth.MintToken()
	if err != nil {
		t.Fatalf("second MintToken error: %v", err)
	}
	if plaintext == plaintext2 {
		t.Fatal("MintToken produced duplicate tokens")
	}
}

func TestCreateUserAndCreateTokenStoresOnlyHash(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()

	user, err := auth.CreateUser(ctx, store, "alice", false)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if user.ID == "" || user.Username != "alice" || user.Admin {
		t.Fatalf("unexpected user: %+v", user)
	}

	// Duplicate username (case-insensitive) fails with storage.ErrAlreadyExists.
	if _, err := auth.CreateUser(ctx, store, "ALICE", false); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("duplicate CreateUser err = %v, want ErrAlreadyExists", err)
	}

	plaintext, tok, err := auth.CreateToken(ctx, store, "alice", "cli", 24*time.Hour)
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	if !strings.HasPrefix(plaintext, auth.TokenPrefix) {
		t.Fatalf("plaintext %q missing prefix", plaintext)
	}
	if tok.ExpireTime == nil {
		t.Fatal("expected non-nil ExpireTime")
	}

	// Verify the database never received the plaintext and stored the 32-byte SHA-256 hash.
	stored, err := store.ListTokensForUser(ctx, user.ID)
	if err != nil {
		t.Fatalf("ListTokensForUser: %v", err)
	}
	if len(stored) != 1 {
		t.Fatalf("stored token count = %d, want 1", len(stored))
	}
	if len(stored[0].Hash) != 32 {
		t.Fatalf("stored hash len = %d, want 32", len(stored[0].Hash))
	}
	if string(stored[0].Hash) == plaintext {
		t.Fatal("stored token hash must not equal plaintext")
	}
	if !bytes.Equal(stored[0].Hash, auth.HashToken(plaintext)) {
		t.Fatal("stored token hash does not equal HashToken(plaintext)")
	}
	if stored[0].Note != "cli" {
		t.Fatalf("stored note = %q, want cli", stored[0].Note)
	}

	// Unknown user and negative expiry return errors.
	if _, _, err := auth.CreateToken(ctx, store, "nobody", "", 0); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("unknown user err = %v, want ErrNotFound", err)
	}
	if _, _, err := auth.CreateToken(ctx, store, "alice", "", -time.Minute); err == nil {
		t.Fatal("expected error for negative expiry duration")
	}
}

func TestCreateTokenWithOptionsScopes(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()

	if _, err := auth.CreateUser(ctx, store, "alice", false); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Default empty scope becomes "write".
	_, defTok, err := auth.CreateTokenWithOptions(ctx, store, "alice", auth.TokenOptions{Note: "default"})
	if err != nil {
		t.Fatalf("CreateTokenWithOptions default: %v", err)
	}
	if defTok.Scope != storage.TokenScopeWrite || defTok.OwnerID != "" {
		t.Fatalf("default token = %+v, want scope=write owner_id=''", defTok)
	}

	// Explicit read scope + owner restriction.
	_, scopedTok, err := auth.CreateTokenWithOptions(ctx, store, "alice", auth.TokenOptions{
		Note:    "ci-read",
		Scope:   storage.TokenScopeRead,
		OwnerID: "org-acme",
	})
	if err != nil {
		t.Fatalf("CreateTokenWithOptions scoped: %v", err)
	}
	if scopedTok.Scope != storage.TokenScopeRead || scopedTok.OwnerID != "org-acme" {
		t.Fatalf("scoped token = %+v, want scope=read owner_id=org-acme", scopedTok)
	}

	// Invalid scope is rejected.
	if _, _, err := auth.CreateTokenWithOptions(ctx, store, "alice", auth.TokenOptions{Scope: "admin"}); err == nil {
		t.Fatal("CreateTokenWithOptions(invalid scope) succeeded, want error")
	}
}

func TestCreateUserRejectsReservedNames(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()
	for _, name := range []string{"api", "OAuth2", "settings", "search", "SEARCH"} {
		if _, err := auth.CreateUser(ctx, store, name, false); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Fatalf("CreateUser(%q) err = %v, want reserved-name error", name, err)
		}
	}
}

func TestTokenCreateAndRevokeAuditLogging(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()
	if _, err := auth.CreateUser(ctx, store, "alice", false); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))

	plaintext, tok, err := auth.CreateTokenWithOptions(ctx, store, "alice", auth.TokenOptions{
		Note:   "ci",
		Scope:  storage.TokenScopeRead,
		Actor:  "alice",
		Logger: logger,
	})
	if err != nil {
		t.Fatalf("CreateTokenWithOptions: %v", err)
	}
	if err := auth.RevokeToken(ctx, store, tok.ID, auth.RevokeTokenOptions{
		Actor:  "alice",
		Logger: logger,
	}); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	// Failure audit when revoking non-existent token.
	if err := auth.RevokeToken(ctx, store, "missing-tok", auth.RevokeTokenOptions{
		Actor:  "alice",
		Logger: logger,
	}); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("RevokeToken(missing) = %v, want ErrNotFound", err)
	}

	raw := buf.String()
	if strings.Contains(raw, plaintext) {
		t.Fatal("audit log leaked plaintext token")
	}

	var recs []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal log line %q: %v", line, err)
		}
		recs = append(recs, rec)
	}
	if len(recs) != 3 {
		t.Fatalf("got %d audit records, want 3:\n%s", len(recs), raw)
	}

	check := func(idx int, actor, action, target, outcome string) {
		t.Helper()
		r := recs[idx]
		if r["audit"] != true || r["actor"] != actor || r["action"] != action || r["target"] != target || r["outcome"] != outcome {
			t.Errorf("record[%d] = %+v, want audit=true actor=%q action=%q target=%q outcome=%q",
				idx, r, actor, action, target, outcome)
		}
	}
	check(0, "alice", "token.create", "token:"+tok.ID, "success")
	check(1, "alice", "token.revoke", "token:"+tok.ID, "success")
	check(2, "alice", "token.revoke", "token:missing-tok", "failure")
}
