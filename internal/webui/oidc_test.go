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
	"sync/atomic"
	"testing"

	"github.com/TabbyML/protobay/internal/config"
	"github.com/TabbyML/protobay/internal/oidc"
	"github.com/TabbyML/protobay/internal/storage"
)

// mockIDP is a minimal OpenID Connect provider for the Web UI OIDC tests: it
// serves discovery, validates client auth and PKCE at the token endpoint and
// returns a configurable username claim from userinfo.
type mockIDP struct {
	srv          *httptest.Server
	clientID     string
	clientSecret string

	mu            sync.Mutex
	challenge     string
	username      string
	claim         string
	groups        []string
	idTokenGroups []string
	discoveryHits atomic.Int32
}

func newMockIDP(t *testing.T, clientID, clientSecret string) *mockIDP {
	t.Helper()
	idp := &mockIDP{clientID: clientID, clientSecret: clientSecret, username: "alice", claim: "preferred_username"}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		idp.discoveryHits.Add(1)
		_ = json.NewEncoder(w).Encode(oidc.DiscoveryDoc{
			Issuer:                idp.srv.URL,
			AuthorizationEndpoint: idp.srv.URL + "/authorize",
			TokenEndpoint:         idp.srv.URL + "/token",
			UserinfoEndpoint:      idp.srv.URL + "/userinfo",
		})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != idp.clientID || pass != idp.clientSecret {
			http.Error(w, "invalid client auth", http.StatusUnauthorized)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		idp.mu.Lock()
		challenge := idp.challenge
		idGroups := append([]string(nil), idp.idTokenGroups...)
		idp.mu.Unlock()
		if r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("code") != "mock-auth-code" {
			http.Error(w, "invalid code", http.StatusBadRequest)
			return
		}
		if challenge != "" {
			verifier := r.PostForm.Get("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			if verifier == "" || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
				http.Error(w, "invalid pkce", http.StatusBadRequest)
				return
			}
		}
		tokResp := map[string]any{"access_token": "mock-access-token", "token_type": "Bearer"}
		if len(idGroups) > 0 {
			hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
			payload, _ := json.Marshal(map[string]any{"sub": "idp-user-1", "groups": idGroups})
			tokResp["id_token"] = hdr + "." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
		}
		_ = json.NewEncoder(w).Encode(tokResp)
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer mock-access-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		idp.mu.Lock()
		claim, username := idp.claim, idp.username
		groups := append([]string(nil), idp.groups...)
		idp.mu.Unlock()
		resp := map[string]any{"sub": "idp-user-1", claim: username}
		if groups != nil {
			resp["groups"] = groups
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	idp.srv = httptest.NewServer(mux)
	t.Cleanup(idp.srv.Close)
	return idp
}

func (m *mockIDP) setUsername(username string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.username = username
}

func (m *mockIDP) setChallenge(challenge string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.challenge = challenge
}

func (m *mockIDP) setGroups(userinfoGroups, idTokenGroups []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.groups = userinfoGroups
	m.idTokenGroups = idTokenGroups
}

// oidcCfg returns the Web UI OIDC options pointed at idp.
func oidcCfg(idp *mockIDP, autoCreate bool) config.OIDCConfig {
	return config.OIDCConfig{
		Issuer:          idp.srv.URL,
		ClientID:        idp.clientID,
		ClientSecret:    idp.clientSecret,
		UsernameClaim:   "preferred_username",
		AutoCreateUsers: autoCreate,
	}
}

// newOIDCEnv returns the base test env plus a Web UI server whose handler has
// OIDC configured against idp.
func newOIDCEnv(t *testing.T, idp *mockIDP, cfg config.OIDCConfig) (*testEnv, *httptest.Server) {
	t.Helper()
	env := newTestEnv(t)
	h := env.newHandler(env.reg, Options{OIDC: cfg})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return env, srv
}

// startOIDC requests the SSO start redirect and returns the state parameter
// after asserting the authorization request, including PKCE, and registers the
// challenge with idp so the token endpoint validates the code verifier.
func startOIDC(t *testing.T, b *browser, idp *mockIDP, next string) string {
	t.Helper()
	r := b.get(t, "/login/oidc/start?next="+url.QueryEscape(next))
	if r.status != http.StatusFound {
		t.Fatalf("GET /login/oidc/start = %d\n%s", r.status, r.body)
	}
	loc, err := url.Parse(r.header.Get("Location"))
	if err != nil {
		t.Fatalf("parse authorize location: %v", err)
	}
	if loc.Path != "/authorize" {
		t.Fatalf("authorize path = %q", loc.Path)
	}
	q := loc.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != idp.clientID || q.Get("scope") != oidc.AuthorizeScope {
		t.Fatalf("authorize query = %v", q)
	}
	if q.Get("nonce") == "" {
		t.Fatal("authorize request missing nonce")
	}
	if q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("authorize request missing PKCE parameters: %v", q)
	}
	state := q.Get("state")
	if state == "" {
		t.Fatal("authorize request missing state")
	}
	idp.setChallenge(q.Get("code_challenge"))
	return state
}

func TestOIDCLoginControlVisibility(t *testing.T) {
	// No provider configured: no SSO control.
	plain := newTestEnv(t)
	r := newBrowser(t, plain.server.URL).get(t, "/login")
	wantPage(t, r, "/login", http.StatusOK, `action="/login"`)
	wantAbsent(t, r, "/login", "Sign in with SSO", "/login/oidc/start")

	// Provider configured: the control links to the start handler with the safe next.
	idp := newMockIDP(t, "c1", "s1")
	_, srv := newOIDCEnv(t, idp, oidcCfg(idp, false))
	r = newBrowser(t, srv.URL).get(t, "/login?next=%2Facme%2Fsecret")
	wantPage(t, r, "/login", http.StatusOK, "Sign in with SSO", `/login/oidc/start?next=%2Facme%2Fsecret`)

	// An unsafe next falls back to "/".
	r = newBrowser(t, srv.URL).get(t, "/login?next=https%3A%2F%2Fevil.example%2F")
	wantPage(t, r, "/login", http.StatusOK, `/login/oidc/start?next=%2F"`)
}

func TestOIDCSignInExistingUser(t *testing.T) {
	idp := newMockIDP(t, "c1", "s1")
	_, srv := newOIDCEnv(t, idp, oidcCfg(idp, false))
	b := newBrowser(t, srv.URL)

	state := startOIDC(t, b, idp, "/acme/secret")
	r := b.get(t, "/login/oidc/callback?code=mock-auth-code&state="+url.QueryEscape(state))
	if r.status != http.StatusSeeOther || r.header.Get("Location") != "/acme/secret" {
		t.Fatalf("callback = %d Location=%q\n%s", r.status, r.header.Get("Location"), r.body)
	}
	if b.cookie(t, sessionCookieName) == "" {
		t.Fatal("callback did not issue a session cookie")
	}
	if !strings.Contains(setCookieHeader(r, oidcStateCookieName), "Max-Age=0") {
		t.Errorf("OIDC state cookie not cleared: %q", r.header.Values("Set-Cookie"))
	}
	wantPage(t, b.get(t, "/acme/secret"), "/acme/secret", http.StatusOK, "Hidden module", `<span class="badge private">private</span>`, `id="viewer-name">alice<`)
	wantPage(t, b.get(t, "/acme/secret/docs/main"), "/acme/secret/docs/main", http.StatusOK, "TOPSECRET payload.")
	// Discovery is fetched once and cached across start and callback.
	if hits := idp.discoveryHits.Load(); hits != 1 {
		t.Errorf("discoveryHits = %d, want 1 (cached)", hits)
	}
}

func TestOIDCAutoCreateUser(t *testing.T) {
	t.Run("disabled rejects unknown user", func(t *testing.T) {
		idp := newMockIDP(t, "c1", "s1")
		idp.setUsername("newcomer")
		env, srv := newOIDCEnv(t, idp, oidcCfg(idp, false))
		b := newBrowser(t, srv.URL)

		state := startOIDC(t, b, idp, "/")
		r := b.get(t, "/login/oidc/callback?code=mock-auth-code&state="+url.QueryEscape(state))
		wantPage(t, r, "callback", http.StatusForbidden, msgOIDCNoAccount)
		if b.cookie(t, sessionCookieName) != "" {
			t.Fatal("session issued for an unknown user")
		}
		if _, err := env.meta.GetUserByUsername(context.Background(), "newcomer"); err == nil {
			t.Fatal("newcomer created with auto_create_users=false")
		}
	})

	t.Run("enabled provisions unknown user", func(t *testing.T) {
		idp := newMockIDP(t, "c1", "s1")
		idp.setUsername("newcomer")
		env, srv := newOIDCEnv(t, idp, oidcCfg(idp, true))
		b := newBrowser(t, srv.URL)

		state := startOIDC(t, b, idp, "/")
		r := b.get(t, "/login/oidc/callback?code=mock-auth-code&state="+url.QueryEscape(state))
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

func TestOIDCCallbackStateAndCSRF(t *testing.T) {
	idp := newMockIDP(t, "c1", "s1")
	_, srv := newOIDCEnv(t, idp, oidcCfg(idp, false))

	// A tampered state is rejected.
	b := newBrowser(t, srv.URL)
	state := startOIDC(t, b, idp, "/")
	r := b.get(t, "/login/oidc/callback?code=mock-auth-code&state="+url.QueryEscape(state+"x"))
	wantPage(t, r, "tampered state", http.StatusBadRequest, msgOIDCStateRejected)
	if b.cookie(t, sessionCookieName) != "" {
		t.Fatal("session issued for a tampered state")
	}

	// A valid state replayed without its double-submit cookie is a login CSRF.
	other := newBrowser(t, srv.URL)
	stolen := startOIDC(t, other, idp, "/")
	victim := newBrowser(t, srv.URL)
	r = victim.get(t, "/login/oidc/callback?code=mock-auth-code&state="+url.QueryEscape(stolen))
	wantPage(t, r, "missing state cookie", http.StatusForbidden, msgOIDCCrossSite)
	if victim.cookie(t, sessionCookieName) != "" {
		t.Fatal("session issued without the state cookie")
	}

	// A provider error redirect is surfaced without issuing a session.
	r = b.get(t, "/login/oidc/callback?error=access_denied")
	wantPage(t, r, "provider error", http.StatusBadRequest, "SSO sign-in failed: access_denied")
	if b.cookie(t, sessionCookieName) != "" {
		t.Fatal("session issued after a provider error")
	}

	// A failed code exchange at the provider maps to 502.
	bad := newBrowser(t, srv.URL)
	badState := startOIDC(t, bad, idp, "/")
	r = bad.get(t, "/login/oidc/callback?code=wrong-code&state="+url.QueryEscape(badState))
	wantPage(t, r, "bad code", http.StatusBadGateway, msgOIDCFailed)
}

func TestOIDCRejectsReservedUsername(t *testing.T) {
	idp := newMockIDP(t, "c1", "s1")
	_, srv := newOIDCEnv(t, idp, oidcCfg(idp, true))
	b := newBrowser(t, srv.URL)

	state := startOIDC(t, b, idp, "/")
	idp.setUsername("api") // reserved route name
	r := b.get(t, "/login/oidc/callback?code=mock-auth-code&state="+url.QueryEscape(state))
	wantPage(t, r, "reserved username", http.StatusBadRequest, msgOIDCInvalidUser)
	if b.cookie(t, sessionCookieName) != "" {
		t.Fatal("session issued for a reserved username")
	}
}

func TestOIDCCallbackGroupSync(t *testing.T) {
	idp := newMockIDP(t, "c1", "s1")
	idp.setUsername("syncuser")
	idp.setGroups(
		[]string{"eng-all", "platform-admins"},
		[]string{"eng-platform"},
	)

	cfg := oidcCfg(idp, true)
	cfg.GroupsClaim = "groups"
	cfg.AdminGroups = []string{"platform-admins"}
	cfg.OrgGroupMap = map[string]string{
		"eng-all":      "acme:viewer",
		"eng-platform": "acme:owner",
		"beta-team":    "beta-org:member",
	}
	cfg.SyncRemoveUnlisted = true

	env, srv := newOIDCEnv(t, idp, cfg)
	ctx := context.Background()

	// 1. First login: auto-creates user, promotes to admin, grants highest role (owner) in acme.
	b := newBrowser(t, srv.URL)
	state := startOIDC(t, b, idp, "/acme/secret")
	r := b.get(t, "/login/oidc/callback?code=mock-auth-code&state="+url.QueryEscape(state))
	if r.status != http.StatusSeeOther {
		t.Fatalf("callback = %d\n%s", r.status, r.body)
	}

	u, err := env.meta.GetUserByUsername(ctx, "syncuser")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	if !u.Admin {
		t.Fatal("syncuser should have been promoted to admin")
	}
	acme, err := env.meta.GetOwnerByName(ctx, "acme")
	if err != nil {
		t.Fatalf("GetOwnerByName(acme): %v", err)
	}
	mem, err := env.meta.GetOrgMember(ctx, acme.ID, u.ID)
	if err != nil || mem.Role != storage.OrgRoleOwner {
		t.Fatalf("acme membership = %+v, %v; want owner", mem, err)
	}
	// User can immediately view private acme module via session cookie.
	wantPage(t, b.get(t, "/acme/secret"), "/acme/secret", http.StatusOK, "Hidden module")

	// 2. Re-login after IdP removes platform-admins and eng-platform, adds beta-team:
	// - demoted from admin
	// - acme downgraded to viewer
	// - beta-org auto-created with member role
	idp.setGroups([]string{"eng-all", "beta-team"}, nil)
	b2 := newBrowser(t, srv.URL)
	state = startOIDC(t, b2, idp, "/")
	r = b2.get(t, "/login/oidc/callback?code=mock-auth-code&state="+url.QueryEscape(state))
	if r.status != http.StatusSeeOther {
		t.Fatalf("re-login callback = %d\n%s", r.status, r.body)
	}

	u, err = env.meta.GetUserByUsername(ctx, "syncuser")
	if err != nil {
		t.Fatalf("reload syncuser: %v", err)
	}
	if u.Admin {
		t.Fatal("syncuser should have been demoted from admin")
	}
	mem, err = env.meta.GetOrgMember(ctx, acme.ID, u.ID)
	if err != nil || mem.Role != storage.OrgRoleViewer {
		t.Fatalf("acme membership after re-login = %+v, %v; want viewer", mem, err)
	}
	betaOrg, err := env.meta.GetOwnerByName(ctx, "beta-org")
	if err != nil {
		t.Fatalf("beta-org should have been auto-created: %v", err)
	}
	betaMem, err := env.meta.GetOrgMember(ctx, betaOrg.ID, u.ID)
	if err != nil || betaMem.Role != storage.OrgRoleMember {
		t.Fatalf("beta-org membership = %+v, %v; want member", betaMem, err)
	}
}
