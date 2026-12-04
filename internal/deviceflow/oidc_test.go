package deviceflow

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/config"
	"github.com/TabbyML/protobay/internal/oidc"
	"github.com/TabbyML/protobay/internal/storage"
)

type mockIDP struct {
	srv           *httptest.Server
	clientID      string
	clientSecret  string
	discoveryHits atomic.Int32
	mu            sync.Mutex
	nextUsername  string
	claimName     string
	groups        []string
	expectedCode  string
	issuedToken   string
}

func newMockIDP(t *testing.T, clientID, clientSecret string) *mockIDP {
	t.Helper()
	idp := &mockIDP{
		clientID:     clientID,
		clientSecret: clientSecret,
		nextUsername: "alice",
		claimName:    "preferred_username",
		expectedCode: "mock-auth-code",
		issuedToken:  "mock-idp-access-token",
	}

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
		wantCode := idp.expectedCode
		tok := idp.issuedToken
		idp.mu.Unlock()
		if r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("code") != wantCode {
			http.Error(w, "invalid code", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": tok,
			"token_type":   "Bearer",
		})
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		idp.mu.Lock()
		wantTok := idp.issuedToken
		claim := idp.claimName
		username := idp.nextUsername
		groups := append([]string(nil), idp.groups...)
		idp.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+wantTok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		resp := map[string]any{
			"sub": "idp-user-123",
			claim: username,
		}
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
	m.nextUsername = username
}

func (m *mockIDP) setGroups(groups []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.groups = groups
}

var ticketInputRe = regexp.MustCompile(`name="approval_ticket" value="([^"]+)"`)

func extractTicket(t *testing.T, html string) string {
	t.Helper()
	m := ticketInputRe.FindStringSubmatch(html)
	if len(m) != 2 {
		t.Fatalf("approval_ticket hidden input not found in HTML:\n%s", html)
	}
	return m[1]
}

func startDeviceAuth(t *testing.T, env *testEnv) (clientID string, authData authorizationResponse) {
	t.Helper()
	_, regBody := postJSON(t, env.srv.URL+"/oauth2/device/registration", map[string]string{"client_name": "buf-oidc"})
	var reg registrationResponse
	if err := json.Unmarshal(regBody, &reg); err != nil {
		t.Fatalf("unmarshal reg: %v", err)
	}
	_, authBody := postForm(t, env.srv.URL+"/oauth2/device/authorization", url.Values{"client_id": {reg.ClientID}})
	if err := json.Unmarshal(authBody, &authData); err != nil {
		t.Fatalf("unmarshal auth: %v", err)
	}
	return reg.ClientID, authData
}

func TestOIDCFlowExistingUserAndTicketSecurity(t *testing.T) {
	idp := newMockIDP(t, "protobay-oidc-client", "protobay-oidc-secret")
	env := newTestEnv(t, func(c *config.Config) {
		c.Auth.OIDC = config.OIDCConfig{
			Issuer:          idp.srv.URL,
			ClientID:        "protobay-oidc-client",
			ClientSecret:    "protobay-oidc-secret",
			UsernameClaim:   "preferred_username",
			AutoCreateUsers: false,
		}
	})
	if _, err := auth.CreateUser(context.Background(), env.meta, "alice", false); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	clientID, authData := startDeviceAuth(t, env)

	// Verify GET renders "Sign in with SSO".
	getResp, err := http.Get(env.srv.URL + "/oauth2/device/verify?user_code=" + authData.UserCode)
	if err != nil {
		t.Fatalf("GET verify: %v", err)
	}
	getBody, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if !strings.Contains(string(getBody), "Sign in with SSO") {
		t.Fatalf("expected Sign in with SSO button on verify page:\n%s", getBody)
	}

	// Start OIDC redirect (do not follow redirects).
	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	startResp, err := noRedirectClient.Get(env.srv.URL + "/oauth2/device/oidc/start?user_code=" + authData.UserCode)
	if err != nil {
		t.Fatalf("GET oidc/start: %v", err)
	}
	startResp.Body.Close()
	if startResp.StatusCode != http.StatusFound {
		t.Fatalf("oidc/start status = %d, want 302", startResp.StatusCode)
	}
	loc, err := url.Parse(startResp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect location: %v", err)
	}
	if loc.Path != "/authorize" {
		t.Fatalf("redirect path = %q, want /authorize", loc.Path)
	}
	q := loc.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != "protobay-oidc-client" || q.Get("scope") != "openid profile email" {
		t.Fatalf("unexpected authorize query: %v", q)
	}
	state := q.Get("state")
	if state == "" {
		t.Fatal("missing state in authorize redirect")
	}

	// Tampered state => 400.
	tamperedResp, err := http.Get(env.srv.URL + "/oauth2/device/oidc/callback?code=mock-auth-code&state=" + url.QueryEscape(state+"x"))
	if err != nil {
		t.Fatalf("callback tampered state: %v", err)
	}
	tamperedResp.Body.Close()
	if tamperedResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("tampered state status = %d, want 400", tamperedResp.StatusCode)
	}

	// Valid callback => confirmation page with HMAC approval ticket.
	cbResp, err := http.Get(env.srv.URL + "/oauth2/device/oidc/callback?code=mock-auth-code&state=" + url.QueryEscape(state))
	if err != nil {
		t.Fatalf("GET oidc/callback: %v", err)
	}
	cbBody, _ := io.ReadAll(cbResp.Body)
	cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusOK {
		t.Fatalf("callback status = %d body = %s", cbResp.StatusCode, cbBody)
	}
	if !strings.Contains(string(cbBody), "alice") {
		t.Fatalf("callback page missing username alice:\n%s", cbBody)
	}
	ticket := extractTicket(t, string(cbBody))

	// Tampered ticket => 400.
	badTicketResp, _ := postForm(t, env.srv.URL+"/oauth2/device/verify", url.Values{
		"user_code":       {authData.UserCode},
		"approval_ticket": {ticket + "tamper"},
		"action":          {"approve"},
	})
	if badTicketResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("tampered ticket status = %d, want 400", badTicketResp.StatusCode)
	}

	// Mismatched user_code with valid ticket => 400.
	_, otherAuth := startDeviceAuth(t, env)
	mismatchResp, _ := postForm(t, env.srv.URL+"/oauth2/device/verify", url.Values{
		"user_code":       {otherAuth.UserCode},
		"approval_ticket": {ticket},
		"action":          {"approve"},
	})
	if mismatchResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("mismatched user_code ticket status = %d, want 400", mismatchResp.StatusCode)
	}

	// Approve with valid ticket => 200 and token exchange succeeds.
	okResp, okBody := postForm(t, env.srv.URL+"/oauth2/device/verify", url.Values{
		"user_code":       {authData.UserCode},
		"approval_ticket": {ticket},
		"action":          {"approve"},
	})
	if okResp.StatusCode != http.StatusOK || !strings.Contains(string(okBody), "Device Authorized") {
		t.Fatalf("OIDC approve status=%d body=%s", okResp.StatusCode, okBody)
	}

	tokResp, tokBody := postForm(t, env.srv.URL+"/oauth2/device/token", url.Values{
		"grant_type":  {grantTypeDeviceCode},
		"client_id":   {clientID},
		"device_code": {authData.DeviceCode},
	})
	if tokResp.StatusCode != http.StatusOK {
		t.Fatalf("token exchange status=%d body=%s", tokResp.StatusCode, tokBody)
	}

	// Discovery doc should be cached (only 1 hit across start + callback).
	if hits := idp.discoveryHits.Load(); hits != 1 {
		t.Errorf("discoveryHits = %d, want 1 (cached)", hits)
	}
}

func TestOIDCExpiredStateAndTicket(t *testing.T) {
	idp := newMockIDP(t, "c1", "s1")
	env := newTestEnv(t, func(c *config.Config) {
		c.Auth.DeviceFlow.CodeTTL = config.Duration(30 * time.Minute)
		c.Auth.OIDC = config.OIDCConfig{
			Issuer:        idp.srv.URL,
			ClientID:      "c1",
			ClientSecret:  "s1",
			UsernameClaim: "preferred_username",
		}
	})
	if _, err := auth.CreateUser(context.Background(), env.meta, "alice", false); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	_, authData := startDeviceAuth(t, env)

	// Mint state, advance past 10m state TTL => callback returns 400.
	state, err := env.handler.oidcAuth.signState(NormalizeUserCode(authData.UserCode))
	if err != nil {
		t.Fatalf("signState: %v", err)
	}
	env.advance(11 * time.Minute)
	expStateResp, err := http.Get(env.srv.URL + "/oauth2/device/oidc/callback?code=mock-auth-code&state=" + url.QueryEscape(state))
	if err != nil {
		t.Fatalf("GET callback expired state: %v", err)
	}
	expStateResp.Body.Close()
	if expStateResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expired state status = %d, want 400", expStateResp.StatusCode)
	}

	// Mint ticket, advance past 5m ticket TTL => verify POST returns 400.
	alice, _ := env.meta.GetUserByUsername(context.Background(), "alice")
	ticket := env.handler.oidcAuth.signTicket(NormalizeUserCode(authData.UserCode), alice.ID)
	env.advance(6 * time.Minute)
	expTicketResp, _ := postForm(t, env.srv.URL+"/oauth2/device/verify", url.Values{
		"user_code":       {authData.UserCode},
		"approval_ticket": {ticket},
		"action":          {"approve"},
	})
	if expTicketResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expired ticket status = %d, want 400", expTicketResp.StatusCode)
	}
}

func TestOIDCUnknownUserAutoCreateAndInvalidClaims(t *testing.T) {
	t.Run("unknown_user_rejected_when_auto_create_false", func(t *testing.T) {
		idp := newMockIDP(t, "c1", "s1")
		idp.setUsername("newcomer")
		env := newTestEnv(t, func(c *config.Config) {
			c.Auth.OIDC = config.OIDCConfig{
				Issuer:          idp.srv.URL,
				ClientID:        "c1",
				ClientSecret:    "s1",
				UsernameClaim:   "preferred_username",
				AutoCreateUsers: false,
			}
		})
		_, authData := startDeviceAuth(t, env)
		state, _ := env.handler.oidcAuth.signState(NormalizeUserCode(authData.UserCode))

		resp, err := http.Get(env.srv.URL + "/oauth2/device/oidc/callback?code=mock-auth-code&state=" + url.QueryEscape(state))
		if err != nil {
			t.Fatalf("callback: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("unknown user status = %d, want 403", resp.StatusCode)
		}
		if _, err := env.meta.GetUserByUsername(context.Background(), "newcomer"); err == nil {
			t.Fatal("user newcomer should not have been created when auto_create_users=false")
		}
	})

	t.Run("unknown_user_created_when_auto_create_true", func(t *testing.T) {
		idp := newMockIDP(t, "c1", "s1")
		idp.setUsername("newcomer")
		env := newTestEnv(t, func(c *config.Config) {
			c.Auth.OIDC = config.OIDCConfig{
				Issuer:          idp.srv.URL,
				ClientID:        "c1",
				ClientSecret:    "s1",
				UsernameClaim:   "preferred_username",
				AutoCreateUsers: true,
			}
		})
		clientID, authData := startDeviceAuth(t, env)
		state, _ := env.handler.oidcAuth.signState(NormalizeUserCode(authData.UserCode))

		cbResp, err := http.Get(env.srv.URL + "/oauth2/device/oidc/callback?code=mock-auth-code&state=" + url.QueryEscape(state))
		if err != nil {
			t.Fatalf("callback: %v", err)
		}
		cbBody, _ := io.ReadAll(cbResp.Body)
		cbResp.Body.Close()
		if cbResp.StatusCode != http.StatusOK {
			t.Fatalf("auto_create callback status = %d body = %s", cbResp.StatusCode, cbBody)
		}
		u, err := env.meta.GetUserByUsername(context.Background(), "newcomer")
		if err != nil || u.Admin {
			t.Fatalf("expected non-admin user newcomer created, got %+v, %v", u, err)
		}

		ticket := extractTicket(t, string(cbBody))
		vResp, _ := postForm(t, env.srv.URL+"/oauth2/device/verify", url.Values{
			"user_code":       {authData.UserCode},
			"approval_ticket": {ticket},
			"action":          {"approve"},
		})
		if vResp.StatusCode != http.StatusOK {
			t.Fatalf("approve status = %d", vResp.StatusCode)
		}
		tokResp, _ := postForm(t, env.srv.URL+"/oauth2/device/token", url.Values{
			"grant_type":  {grantTypeDeviceCode},
			"client_id":   {clientID},
			"device_code": {authData.DeviceCode},
		})
		if tokResp.StatusCode != http.StatusOK {
			t.Fatalf("token status = %d", tokResp.StatusCode)
		}
	})

	t.Run("reserved_and_invalid_claims_rejected", func(t *testing.T) {
		idp := newMockIDP(t, "c1", "s1")
		env := newTestEnv(t, func(c *config.Config) {
			c.Auth.OIDC = config.OIDCConfig{
				Issuer:          idp.srv.URL,
				ClientID:        "c1",
				ClientSecret:    "s1",
				UsernameClaim:   "preferred_username",
				AutoCreateUsers: true,
			}
		})
		_, authData := startDeviceAuth(t, env)
		state, _ := env.handler.oidcAuth.signState(NormalizeUserCode(authData.UserCode))

		for _, badClaim := range []string{"api", "oauth2", "login", "Bad User!", "../evil", "x", "UPPERCASE"} {
			idp.setUsername(badClaim)
			resp, err := http.Get(env.srv.URL + "/oauth2/device/oidc/callback?code=mock-auth-code&state=" + url.QueryEscape(state))
			if err != nil {
				t.Fatalf("callback(%q): %v", badClaim, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("claim %q status = %d, want 400", badClaim, resp.StatusCode)
			}
		}
	})

	t.Run("deactivated_user_rejected", func(t *testing.T) {
		idp := newMockIDP(t, "c1", "s1")
		idp.setUsername("ghost")
		env := newTestEnv(t, func(c *config.Config) {
			c.Auth.OIDC = config.OIDCConfig{
				Issuer:        idp.srv.URL,
				ClientID:      "c1",
				ClientSecret:  "s1",
				UsernameClaim: "preferred_username",
			}
		})
		env.createUserWithPassword(t, "ghost", "ghost-secret-pw", true)

		_, authData := startDeviceAuth(t, env)
		state, _ := env.handler.oidcAuth.signState(NormalizeUserCode(authData.UserCode))

		resp, err := http.Get(env.srv.URL + "/oauth2/device/oidc/callback?code=mock-auth-code&state=" + url.QueryEscape(state))
		if err != nil {
			t.Fatalf("callback(ghost): %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("deactivated user status = %d, want 403", resp.StatusCode)
		}
	})
}

func TestDeviceFlowOIDCGroupSync(t *testing.T) {
	idp := newMockIDP(t, "c1", "s1")
	idp.setUsername("devsync")
	idp.setGroups([]string{"admins", "eng-all", "eng-devs"})

	env := newTestEnv(t, func(c *config.Config) {
		c.Auth.OIDC = config.OIDCConfig{
			Issuer:          idp.srv.URL,
			ClientID:        "c1",
			ClientSecret:    "s1",
			UsernameClaim:   "preferred_username",
			AutoCreateUsers: true,
			GroupsClaim:     "groups",
			AdminGroups:     []string{"admins"},
			OrgGroupMap: map[string]string{
				"eng-all":  "acme:viewer",
				"eng-devs": "acme:member",
			},
		}
	})

	_, authData := startDeviceAuth(t, env)
	state, err := env.handler.oidcAuth.signState(NormalizeUserCode(authData.UserCode))
	if err != nil {
		t.Fatalf("signState: %v", err)
	}

	resp, err := http.Get(env.srv.URL + "/oauth2/device/oidc/callback?code=mock-auth-code&state=" + url.QueryEscape(state))
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("callback status = %d body = %s", resp.StatusCode, body)
	}

	ctx := context.Background()
	u, err := env.meta.GetUserByUsername(ctx, "devsync")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	if !u.Admin {
		t.Fatal("devsync should have been promoted to admin")
	}
	acme, err := env.meta.GetOwnerByName(ctx, "acme")
	if err != nil {
		t.Fatalf("acme org should have been auto-created: %v", err)
	}
	mem, err := env.meta.GetOrgMember(ctx, acme.ID, u.ID)
	if err != nil || mem.Role != storage.OrgRoleMember {
		t.Fatalf("acme membership = %+v, %v; want member", mem, err)
	}
}
