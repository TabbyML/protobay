package webui

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/TabbyML/protobay/internal/config"
	"github.com/TabbyML/protobay/internal/storage"
)

// mockOAuth2Provider is a minimal generic OAuth2 provider for the Web UI tests:
// it validates client auth and PKCE at the token endpoint and returns the
// configured username (login) and numeric subject (id) from userinfo, matching
// GitHub's /user JSON shape.
type mockOAuth2Provider struct {
	srv          *httptest.Server
	clientID     string
	clientSecret string

	mu         sync.Mutex
	challenge  string
	username   string
	subject    string
	groups     []string
	githubOrgs []string
}

func newMockOAuth2Provider(t *testing.T, clientID, clientSecret string) *mockOAuth2Provider {
	t.Helper()
	p := &mockOAuth2Provider{clientID: clientID, clientSecret: clientSecret, username: "alice", subject: "1"}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			http.Error(w, "unexpected authorization header", http.StatusBadRequest)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.FormValue("client_id") != p.clientID || r.FormValue("client_secret") != p.clientSecret {
			http.Error(w, "invalid client auth", http.StatusUnauthorized)
			return
		}
		if r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("code") != "mock-auth-code" {
			http.Error(w, "invalid code", http.StatusBadRequest)
			return
		}
		p.mu.Lock()
		challenge := p.challenge
		p.mu.Unlock()
		if challenge != "" {
			verifier := r.PostForm.Get("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			if verifier == "" || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
				http.Error(w, "invalid pkce", http.StatusBadRequest)
				return
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "mock-access-token", "token_type": "Bearer"})
	})
	mux.HandleFunc("GET /user", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer mock-access-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("User-Agent") != "protobay" {
			http.Error(w, "missing user-agent", http.StatusForbidden)
			return
		}
		p.mu.Lock()
		username, subject := p.username, p.subject
		groups := append([]string(nil), p.groups...)
		p.mu.Unlock()
		// "id" is a JSON number, like GitHub's numeric account id.
		resp := map[string]any{"login": username, "id": json.Number(subject)}
		if groups != nil {
			resp["groups"] = groups
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("GET /user/orgs", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer mock-access-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("User-Agent") != "protobay" {
			http.Error(w, "missing user-agent", http.StatusForbidden)
			return
		}
		p.mu.Lock()
		orgs := append([]string(nil), p.githubOrgs...)
		p.mu.Unlock()
		out := make([]map[string]any, 0, len(orgs))
		for _, login := range orgs {
			out = append(out, map[string]any{"login": login})
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

func (p *mockOAuth2Provider) setIdentity(username, subject string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.username, p.subject = username, subject
}

func (p *mockOAuth2Provider) setChallenge(challenge string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.challenge = challenge
}

func (p *mockOAuth2Provider) setGroups(groups []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.groups = groups
}

func (p *mockOAuth2Provider) setGitHubOrgs(orgs []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.githubOrgs = orgs
}

// oauth2Cfg returns a provider config pointed at p, optionally with PKCE.
func oauth2Cfg(id string, p *mockOAuth2Provider, pkce, autoCreate bool) config.OAuth2Provider {
	return config.OAuth2Provider{
		ID:                    id,
		Name:                  "Mock " + id,
		ClientID:              p.clientID,
		ClientSecret:          p.clientSecret,
		AuthorizationEndpoint: p.srv.URL + "/authorize",
		TokenEndpoint:         p.srv.URL + "/token",
		UserinfoEndpoint:      p.srv.URL + "/user",
		Scopes:                []string{"read:user"},
		UsernameClaim:         "login",
		SubjectClaim:          "id",
		PKCE:                  pkce,
		AutoCreateUsers:       autoCreate,
	}
}

// newOAuth2Env returns the base test env plus a Web UI server with the given
// OAuth2 providers configured.
func newOAuth2Env(t *testing.T, providers ...config.OAuth2Provider) (*testEnv, *httptest.Server) {
	t.Helper()
	env := newTestEnv(t)
	h := env.newHandler(env.reg, Options{OAuth2: providers})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return env, srv
}

// startOAuth2 requests the provider start redirect, asserts the authorization
// request (including PKCE when requested) and registers the challenge with p so
// the token endpoint validates the code verifier.
func startOAuth2(t *testing.T, b *browser, id string, p *mockOAuth2Provider, pkce bool, next string) string {
	t.Helper()
	r := b.get(t, "/login/oauth2/"+id+"/start?next="+url.QueryEscape(next))
	if r.status != http.StatusFound {
		t.Fatalf("GET start = %d\n%s", r.status, r.body)
	}
	loc, err := url.Parse(r.header.Get("Location"))
	if err != nil {
		t.Fatalf("parse authorize location: %v", err)
	}
	if loc.Path != "/authorize" {
		t.Fatalf("authorize path = %q", loc.Path)
	}
	q := loc.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != p.clientID ||
		q.Get("scope") != "read:user" || q.Get("redirect_uri") == "" {
		t.Fatalf("authorize query = %v", q)
	}
	if q.Get("state") == "" {
		t.Fatal("authorize request missing state")
	}
	if pkce {
		if q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
			t.Fatalf("authorize request missing PKCE parameters: %v", q)
		}
	} else if q.Get("code_challenge") != "" {
		t.Fatalf("authorize request sent PKCE parameters without pkce: %v", q)
	}
	p.setChallenge(q.Get("code_challenge"))
	return q.Get("state")
}

func TestOAuth2ControlVisibility(t *testing.T) {
	// No provider configured: no OAuth2 control.
	plain := newTestEnv(t)
	r := newBrowser(t, plain.server.URL).get(t, "/login")
	wantPage(t, r, "/login", http.StatusOK, `action="/login"`)
	wantAbsent(t, r, "/login", "Sign in with GitHub", "/login/oauth2/")

	// Configured provider: the button links to the start handler with the safe next.
	p := newMockOAuth2Provider(t, "c1", "s1")
	_, srv := newOAuth2Env(t, oauth2Cfg("github", p, false, false))
	r = newBrowser(t, srv.URL).get(t, "/login?next=%2Facme%2Fsecret")
	wantPage(t, r, "/login", http.StatusOK, "Sign in with Mock github", `/login/oauth2/github/start?next=%2Facme%2Fsecret`)

	// An unsafe next falls back to "/".
	r = newBrowser(t, srv.URL).get(t, "/login?next=https%3A%2F%2Fevil.example%2F")
	wantPage(t, r, "/login", http.StatusOK, `/login/oauth2/github/start?next=%2F"`)

	// An unknown provider id is a 404, not a redirect.
	r = newBrowser(t, srv.URL).get(t, "/login/oauth2/gitlab/start")
	wantPage(t, r, "unknown provider", http.StatusNotFound, "Not found")
}

func TestOAuth2SignInExistingUser(t *testing.T) {
	p := newMockOAuth2Provider(t, "c1", "s1")
	env, srv := newOAuth2Env(t, oauth2Cfg("github", p, false, false))
	b := newBrowser(t, srv.URL)

	state := startOAuth2(t, b, "github", p, false, "/acme/secret")
	r := b.get(t, "/login/oauth2/github/callback?code=mock-auth-code&state="+url.QueryEscape(state))
	if r.status != http.StatusSeeOther || r.header.Get("Location") != "/acme/secret" {
		t.Fatalf("callback = %d Location=%q\n%s", r.status, r.header.Get("Location"), r.body)
	}
	if b.cookie(t, sessionCookieName) == "" {
		t.Fatal("callback did not issue a session cookie")
	}
	if !strings.Contains(setCookieHeader(r, oauth2StateCookieName), "Max-Age=0") {
		t.Errorf("OAuth2 state cookie not cleared: %q", r.header.Values("Set-Cookie"))
	}
	wantPage(t, b.get(t, "/acme/secret"), "/acme/secret", http.StatusOK, "Hidden module", `id="viewer-name">alice<`)

	// The (provider, subject) link is persisted.
	alice, err := env.meta.GetUserByUsername(context.Background(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	id, err := env.meta.GetExternalIdentity(context.Background(), "github", "1")
	if err != nil || id.UserID != alice.ID {
		t.Fatalf("identity = %+v, %v; want user %s", id, err, alice.ID)
	}
}

func TestOAuth2AutoCreateUser(t *testing.T) {
	t.Run("disabled rejects unknown user", func(t *testing.T) {
		p := newMockOAuth2Provider(t, "c1", "s1")
		p.setIdentity("newcomer", "1")
		env, srv := newOAuth2Env(t, oauth2Cfg("github", p, false, false))
		b := newBrowser(t, srv.URL)

		state := startOAuth2(t, b, "github", p, false, "/")
		r := b.get(t, "/login/oauth2/github/callback?code=mock-auth-code&state="+url.QueryEscape(state))
		wantPage(t, r, "callback", http.StatusForbidden, msgOAuth2NoAccount)
		if b.cookie(t, sessionCookieName) != "" {
			t.Fatal("session issued for an unknown user")
		}
		if _, err := env.meta.GetUserByUsername(context.Background(), "newcomer"); err == nil {
			t.Fatal("newcomer created with auto_create_users=false")
		}
	})

	t.Run("enabled provisions unknown user", func(t *testing.T) {
		p := newMockOAuth2Provider(t, "c1", "s1")
		p.setIdentity("newcomer", "1")
		env, srv := newOAuth2Env(t, oauth2Cfg("github", p, false, true))
		b := newBrowser(t, srv.URL)

		state := startOAuth2(t, b, "github", p, false, "/")
		r := b.get(t, "/login/oauth2/github/callback?code=mock-auth-code&state="+url.QueryEscape(state))
		if r.status != http.StatusSeeOther {
			t.Fatalf("callback = %d\n%s", r.status, r.body)
		}
		u, err := env.meta.GetUserByUsername(context.Background(), "newcomer")
		if err != nil || u.Admin {
			t.Fatalf("newcomer = %+v, %v", u, err)
		}
		wantPage(t, b.get(t, "/"), "/", http.StatusOK, `id="viewer-name">newcomer<`)
	})
}

func TestOAuth2IdentityResolutionAndCollision(t *testing.T) {
	p := newMockOAuth2Provider(t, "c1", "s1")
	env, srv := newOAuth2Env(t,
		oauth2Cfg("alpha", p, false, true),
		oauth2Cfg("beta", p, false, true),
	)
	ctx := context.Background()

	// First sign-in with provider alpha creates user "shared" and links alpha/1.
	p.setIdentity("shared", "1")
	alpha := newBrowser(t, srv.URL)
	state := startOAuth2(t, alpha, "alpha", p, false, "/")
	if r := alpha.get(t, "/login/oauth2/alpha/callback?code=mock-auth-code&state="+url.QueryEscape(state)); r.status != http.StatusSeeOther {
		t.Fatalf("alpha callback = %d\n%s", r.status, r.body)
	}
	if _, err := env.meta.GetUserByUsername(ctx, "shared"); err != nil {
		t.Fatalf("shared user: %v", err)
	}

	// The same provider account resolves to the same user even if the provider
	// now reports a different username.
	p.setIdentity("shared-renamed", "1")
	again := newBrowser(t, srv.URL)
	state = startOAuth2(t, again, "alpha", p, false, "/")
	if r := again.get(t, "/login/oauth2/alpha/callback?code=mock-auth-code&state="+url.QueryEscape(state)); r.status != http.StatusSeeOther {
		t.Fatalf("alpha re-callback = %d\n%s", r.status, r.body)
	}
	if renamed, err := env.meta.GetUserByUsername(ctx, "shared-renamed"); err == nil {
		t.Fatalf("returning identity created a new user: %+v", renamed)
	}
	wantPage(t, again.get(t, "/"), "/", http.StatusOK, `id="viewer-name">shared<`)

	// A different provider claiming the same username must not take the account.
	p.setIdentity("shared", "2")
	beta := newBrowser(t, srv.URL)
	state = startOAuth2(t, beta, "beta", p, false, "/")
	r := beta.get(t, "/login/oauth2/beta/callback?code=mock-auth-code&state="+url.QueryEscape(state))
	wantPage(t, r, "beta collision", http.StatusForbidden, msgOAuth2Conflict)
	if beta.cookie(t, sessionCookieName) != "" {
		t.Fatal("session issued for a conflicting identity")
	}
	if id, err := env.meta.GetExternalIdentity(ctx, "beta", "2"); err == nil {
		t.Fatalf("conflicting identity stored: %+v", id)
	}
}

func TestOAuth2PKCE(t *testing.T) {
	p := newMockOAuth2Provider(t, "c1", "s1")
	env, srv := newOAuth2Env(t, oauth2Cfg("github", p, true, false))
	b := newBrowser(t, srv.URL)

	state := startOAuth2(t, b, "github", p, true, "/")
	r := b.get(t, "/login/oauth2/github/callback?code=mock-auth-code&state="+url.QueryEscape(state))
	if r.status != http.StatusSeeOther {
		t.Fatalf("callback = %d\n%s", r.status, r.body)
	}
	if _, err := env.meta.GetExternalIdentity(context.Background(), "github", "1"); err != nil {
		t.Fatalf("identity not stored: %v", err)
	}
}

func TestOAuth2CallbackStateAndCSRF(t *testing.T) {
	p := newMockOAuth2Provider(t, "c1", "s1")
	_, srv := newOAuth2Env(t, oauth2Cfg("github", p, false, false))

	// A tampered state is rejected.
	b := newBrowser(t, srv.URL)
	state := startOAuth2(t, b, "github", p, false, "/")
	r := b.get(t, "/login/oauth2/github/callback?code=mock-auth-code&state="+url.QueryEscape(state+"x"))
	wantPage(t, r, "tampered state", http.StatusBadRequest, msgOAuth2StateRejected)
	if b.cookie(t, sessionCookieName) != "" {
		t.Fatal("session issued for a tampered state")
	}

	// A valid state replayed without its double-submit cookie is a login CSRF.
	other := newBrowser(t, srv.URL)
	stolen := startOAuth2(t, other, "github", p, false, "/")
	victim := newBrowser(t, srv.URL)
	r = victim.get(t, "/login/oauth2/github/callback?code=mock-auth-code&state="+url.QueryEscape(stolen))
	wantPage(t, r, "missing state cookie", http.StatusForbidden, msgOAuth2CrossSite)
	if victim.cookie(t, sessionCookieName) != "" {
		t.Fatal("session issued without the state cookie")
	}

	// A provider error redirect is surfaced without issuing a session.
	r = b.get(t, "/login/oauth2/github/callback?error=access_denied")
	wantPage(t, r, "provider error", http.StatusBadRequest, "OAuth2 sign-in failed: access_denied")
	if b.cookie(t, sessionCookieName) != "" {
		t.Fatal("session issued after a provider error")
	}

	// A failed code exchange at the provider maps to 502.
	bad := newBrowser(t, srv.URL)
	badState := startOAuth2(t, bad, "github", p, false, "/")
	r = bad.get(t, "/login/oauth2/github/callback?code=wrong-code&state="+url.QueryEscape(badState))
	wantPage(t, r, "bad code", http.StatusBadGateway, msgOAuth2Failed)
}

func TestOAuth2RejectsReservedUsername(t *testing.T) {
	p := newMockOAuth2Provider(t, "c1", "s1")
	p.setIdentity("api", "1")
	_, srv := newOAuth2Env(t, oauth2Cfg("github", p, false, true))
	b := newBrowser(t, srv.URL)

	state := startOAuth2(t, b, "github", p, false, "/")
	r := b.get(t, "/login/oauth2/github/callback?code=mock-auth-code&state="+url.QueryEscape(state))
	wantPage(t, r, "reserved username", http.StatusBadRequest, msgOAuth2InvalidUser)
	if b.cookie(t, sessionCookieName) != "" {
		t.Fatal("session issued for a reserved username")
	}
}

func TestOAuth2NormalizesMixedCaseUsername(t *testing.T) {
	p := newMockOAuth2Provider(t, "c1", "s1")
	p.setIdentity("OctoCat", "42")
	env, srv := newOAuth2Env(t, oauth2Cfg("github", p, false, true))
	b := newBrowser(t, srv.URL)

	state := startOAuth2(t, b, "github", p, false, "/")
	r := b.get(t, "/login/oauth2/github/callback?code=mock-auth-code&state="+url.QueryEscape(state))
	if r.status != http.StatusSeeOther {
		t.Fatalf("callback = %d\n%s", r.status, r.body)
	}
	ctx := context.Background()
	u, err := env.meta.GetUserByUsername(ctx, "octocat")
	if err != nil {
		t.Fatalf("GetUserByUsername(octocat): %v", err)
	}
	id, err := env.meta.GetExternalIdentity(ctx, "github", "42")
	if err != nil || id.UserID != u.ID {
		t.Fatalf("identity = %+v, %v; want user %s", id, err, u.ID)
	}
	wantPage(t, b.get(t, "/"), "/", http.StatusOK, `id="viewer-name">octocat<`)
}

func TestOAuth2StateBoundToProvider(t *testing.T) {
	p := newMockOAuth2Provider(t, "c1", "s1")
	_, srv := newOAuth2Env(t,
		oauth2Cfg("alpha", p, false, true),
		oauth2Cfg("beta", p, false, true),
	)
	b := newBrowser(t, srv.URL)

	state := startOAuth2(t, b, "alpha", p, false, "/")
	r := b.get(t, "/login/oauth2/beta/callback?code=mock-auth-code&state="+url.QueryEscape(state))
	wantPage(t, r, "cross-provider state replay", http.StatusBadRequest, msgOAuth2StateRejected)
	if b.cookie(t, sessionCookieName) != "" {
		t.Fatal("session issued for a state from another provider")
	}
}

func TestOAuth2CallbackGroupSync(t *testing.T) {
	t.Run("github_orgs via /user/orgs", func(t *testing.T) {
		p := newMockOAuth2Provider(t, "c1", "s1")
		p.setIdentity("octocat", "77")
		p.setGitHubOrgs([]string{"gh-admins", "gh-eng"})

		cfg := oauth2Cfg("github", p, false, true)
		cfg.GroupsClaim = "github_orgs"
		cfg.AdminGroups = []string{"gh-admins"}
		cfg.OrgGroupMap = map[string]string{
			"gh-eng": "acme:member",
		}
		cfg.SyncRemoveUnlisted = true

		env, srv := newOAuth2Env(t, cfg)
		ctx := context.Background()

		b := newBrowser(t, srv.URL)
		state := startOAuth2(t, b, "github", p, false, "/acme/secret")
		r := b.get(t, "/login/oauth2/github/callback?code=mock-auth-code&state="+url.QueryEscape(state))
		if r.status != http.StatusSeeOther {
			t.Fatalf("callback = %d\n%s", r.status, r.body)
		}

		u, err := env.meta.GetUserByUsername(ctx, "octocat")
		if err != nil {
			t.Fatalf("GetUserByUsername: %v", err)
		}
		if !u.Admin {
			t.Fatal("octocat should have been promoted to admin")
		}
		acme, err := env.meta.GetOwnerByName(ctx, "acme")
		if err != nil {
			t.Fatalf("GetOwnerByName(acme): %v", err)
		}
		mem, err := env.meta.GetOrgMember(ctx, acme.ID, u.ID)
		if err != nil || mem.Role != storage.OrgRoleMember {
			t.Fatalf("acme membership = %+v, %v; want member", mem, err)
		}
		wantPage(t, b.get(t, "/acme/secret"), "/acme/secret", http.StatusOK, "Hidden module")

		// Re-login after leaving both GitHub orgs removes acme membership and admin role.
		p.setGitHubOrgs(nil)
		b2 := newBrowser(t, srv.URL)
		state = startOAuth2(t, b2, "github", p, false, "/")
		r = b2.get(t, "/login/oauth2/github/callback?code=mock-auth-code&state="+url.QueryEscape(state))
		if r.status != http.StatusSeeOther {
			t.Fatalf("re-login callback = %d\n%s", r.status, r.body)
		}
		u, err = env.meta.GetUserByUsername(ctx, "octocat")
		if err != nil || u.Admin {
			t.Fatalf("octocat after removal: admin=%v err=%v, want false", u.Admin, err)
		}
		if _, err := env.meta.GetOrgMember(ctx, acme.ID, u.ID); err == nil {
			t.Fatal("acme membership should have been removed on re-login")
		}
	})

	t.Run("generic userinfo groups claim", func(t *testing.T) {
		p := newMockOAuth2Provider(t, "c1", "s1")
		p.setIdentity("giteauser", "88")
		p.setGroups([]string{"dev-view", "dev-own"})

		cfg := oauth2Cfg("gitea", p, false, true)
		cfg.GroupsClaim = "groups"
		cfg.OrgGroupMap = map[string]string{
			"dev-view": "neworg:viewer",
			"dev-own":  "neworg:owner",
		}

		env, srv := newOAuth2Env(t, cfg)
		ctx := context.Background()

		b := newBrowser(t, srv.URL)
		state := startOAuth2(t, b, "gitea", p, false, "/")
		r := b.get(t, "/login/oauth2/gitea/callback?code=mock-auth-code&state="+url.QueryEscape(state))
		if r.status != http.StatusSeeOther {
			t.Fatalf("callback = %d\n%s", r.status, r.body)
		}
		u, err := env.meta.GetUserByUsername(ctx, "giteauser")
		if err != nil {
			t.Fatalf("GetUserByUsername: %v", err)
		}
		neworg, err := env.meta.GetOwnerByName(ctx, "neworg")
		if err != nil {
			t.Fatalf("neworg should have been auto-created: %v", err)
		}
		mem, err := env.meta.GetOrgMember(ctx, neworg.ID, u.ID)
		if err != nil || mem.Role != storage.OrgRoleOwner {
			t.Fatalf("neworg membership = %+v, %v; want owner", mem, err)
		}
	})
}
