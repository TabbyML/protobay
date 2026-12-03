package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/config"
	"github.com/icycodes/protobay/internal/storage"
	"github.com/icycodes/protobay/internal/storage/sqlite"
)

func TestAuthorizationURL(t *testing.T) {
	c := New(config.OAuth2Provider{
		ID:                    "github",
		ClientID:              "cid",
		AuthorizationEndpoint: "https://github.com/login/oauth/authorize",
		Scopes:                []string{"read:user", "user:email"},
	}, "https://reg.example.com/login/oauth2/github/callback")

	raw, err := c.AuthorizationURL("state-123", "challenge-123")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != "cid" ||
		q.Get("redirect_uri") != "https://reg.example.com/login/oauth2/github/callback" ||
		q.Get("state") != "state-123" || q.Get("scope") != "read:user user:email" {
		t.Fatalf("authorization query = %v", q)
	}
	if q.Get("code_challenge") != "challenge-123" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("PKCE parameters = %v", q)
	}
}

func TestFetchIdentityNumericSubject(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"login": "octocat", "id": json.Number("42")})
	}))
	defer srv.Close()

	c := New(config.OAuth2Provider{
		ID:               "github",
		UsernameClaim:    "login",
		SubjectClaim:     "id",
		UserinfoEndpoint: srv.URL,
	}, "https://reg.example.com/cb")

	username, subject, err := c.FetchIdentity(context.Background(), "tok")
	if err != nil {
		t.Fatal(err)
	}
	if username != "octocat" || subject != "42" {
		t.Fatalf("identity = %q, %q; want octocat, 42", username, subject)
	}
}

func newTestStore(t *testing.T) storage.MetadataStore {
	t.Helper()
	s, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "meta.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestResolveUser(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)

	// auto_create_users=false rejects an unknown user.
	off := New(config.OAuth2Provider{ID: "github"}, "https://reg/cb")
	if _, err := off.ResolveUser(ctx, store, "newcomer", "1"); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("ResolveUser(off) err = %v, want ErrNoAccount", err)
	}

	// auto_create_users=true provisions the account and persists the link.
	on := New(config.OAuth2Provider{ID: "github", AutoCreateUsers: true}, "https://reg/cb")
	user, err := on.ResolveUser(ctx, store, "newcomer", "1")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := store.GetExternalIdentity(ctx, "github", "1")
	if err != nil || identity.UserID != user.ID {
		t.Fatalf("identity = %+v, %v; want user %s", identity, err, user.ID)
	}

	// A returning account resolves to the same user even if the provider now
	// reports a different username.
	again, err := on.ResolveUser(ctx, store, "renamed", "1")
	if err != nil || again.ID != user.ID {
		t.Fatalf("returning = %+v, %v; want %s", again, err, user.ID)
	}

	// A different provider cannot claim the same username.
	other := New(config.OAuth2Provider{ID: "gitlab", AutoCreateUsers: true}, "https://reg/cb")
	if _, err := other.ResolveUser(ctx, store, "newcomer", "9"); !errors.Is(err, ErrIdentityConflict) {
		t.Fatalf("ResolveUser(other) err = %v, want ErrIdentityConflict", err)
	}

	// An existing local account without an external identity is linked.
	local, err := auth.CreateUser(ctx, store, "localuser", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := on.ResolveUser(ctx, store, "localuser", "7"); err != nil {
		t.Fatal(err)
	}
	if got, err := store.GetExternalIdentity(ctx, "github", "7"); err != nil || got.UserID != local.ID {
		t.Fatalf("local link = %+v, %v; want user %s", got, err, local.ID)
	}
}
