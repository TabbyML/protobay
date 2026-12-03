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

func TestExchangeCodeFormCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected Authorization header %q; credentials must be in form body", r.Header.Get("Authorization"))
		}
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("Accept = %q, want application/json", r.Header.Get("Accept"))
		}
		if r.FormValue("client_id") != "cid" || r.FormValue("client_secret") != "csec" {
			t.Errorf("form client credentials = (%q, %q), want (cid, csec)", r.FormValue("client_id"), r.FormValue("client_secret"))
			http.Error(w, "invalid client", http.StatusUnauthorized)
			return
		}
		if r.FormValue("grant_type") != "authorization_code" ||
			r.FormValue("code") != "code-123" ||
			r.FormValue("redirect_uri") != "https://reg.example.com/cb" ||
			r.FormValue("code_verifier") != "verifier-123" {
			t.Errorf("unexpected form values: %v", r.PostForm)
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok-xyz"})
	}))
	defer srv.Close()

	c := New(config.OAuth2Provider{
		ID:            "github",
		ClientID:      "cid",
		ClientSecret:  "csec",
		TokenEndpoint: srv.URL,
	}, "https://reg.example.com/cb")

	tok, err := c.ExchangeCode(context.Background(), "code-123", "verifier-123")
	if err != nil {
		t.Fatal(err)
	}
	if tok != "tok-xyz" {
		t.Fatalf("access_token = %q, want tok-xyz", tok)
	}
}

func TestFetchIdentityNumericSubject(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("User-Agent") != "protobay" {
			t.Errorf("User-Agent = %q, want protobay", r.Header.Get("User-Agent"))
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
