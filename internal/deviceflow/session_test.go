package deviceflow

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/config"
	"github.com/TabbyML/protobay/internal/loginthrottle"
	"github.com/TabbyML/protobay/internal/storage"
	"github.com/TabbyML/protobay/internal/storage/sqlite"
)

var deviceCSRFRe = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

func newSessionTestEnv(t *testing.T, opts Options) (*testEnv, func(storage.User, bool)) {
	t.Helper()
	ctx := context.Background()
	meta, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = meta.Close() })

	var (
		mu          sync.Mutex
		currentUser storage.User
		signedIn    bool
	)
	setSession := func(u storage.User, ok bool) {
		mu.Lock()
		defer mu.Unlock()
		currentUser = u
		signedIn = ok
	}
	if opts.SessionAuth == nil {
		opts.SessionAuth = func(r *http.Request) (storage.User, bool) {
			if c, err := r.Cookie("test_session"); err != nil || c.Value != "active" {
				return storage.User{}, false
			}
			mu.Lock()
			defer mu.Unlock()
			return currentUser, signedIn
		}
	}

	cfg := config.Default()
	cfg.Server.PublicHost = "bsr.example.test"
	cfg.Auth.DeviceFlow.CodeTTL = config.Duration(10 * time.Minute)
	cfg.Auth.DeviceFlow.PollInterval = config.Duration(5 * time.Second)
	cfg.Auth.DeviceFlow.TokenTTL = config.Duration(24 * time.Hour)

	env := &testEnv{
		meta: meta,
		now:  time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
	}
	h := New(meta, cfg, nil, loginthrottle.New(loginthrottle.Config{Now: env.currentTime}), opts)
	h.now = env.currentTime
	h.failDelay = 0
	env.handler = h

	mux := http.NewServeMux()
	h.Register(mux)
	env.srv = httptest.NewServer(mux)
	t.Cleanup(env.srv.Close)
	return env, setSession
}

func startDeviceAuthWithClient(t *testing.T, env *testEnv, clientName string) (clientID string, authData authorizationResponse) {
	t.Helper()
	regResp, regBody := postJSON(t, env.srv.URL+"/oauth2/device/registration", map[string]string{
		"client_name": clientName,
	})
	if regResp.StatusCode != http.StatusOK {
		t.Fatalf("registration status = %d body = %s", regResp.StatusCode, regBody)
	}
	var reg registrationResponse
	if err := json.Unmarshal(regBody, &reg); err != nil {
		t.Fatalf("unmarshal registration: %v", err)
	}
	authResp, authBody := postForm(t, env.srv.URL+"/oauth2/device/authorization", url.Values{
		"client_id": {reg.ClientID},
	})
	if authResp.StatusCode != http.StatusOK {
		t.Fatalf("authorization status = %d body = %s", authResp.StatusCode, authBody)
	}
	if err := json.Unmarshal(authBody, &authData); err != nil {
		t.Fatalf("unmarshal authorization: %v", err)
	}
	return reg.ClientID, authData
}

func newCookieClient(t *testing.T, baseURL string, withSession bool) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	if withSession {
		u, err := url.Parse(baseURL)
		if err != nil {
			t.Fatal(err)
		}
		jar.SetCookies(u, []*http.Cookie{{Name: "test_session", Value: "active", Path: "/"}})
	}
	return &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func doClientReq(t *testing.T, client *http.Client, req *http.Request) (*http.Response, string) {
	t.Helper()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, string(b)
}

func extractDeviceCSRF(t *testing.T, body string) string {
	t.Helper()
	m := deviceCSRFRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("missing csrf_token in verify page:\n%s", body)
	}
	return m[1]
}

func TestVerifyGetOAuth2LinksWhenSignedOut(t *testing.T) {
	env, _ := newSessionTestEnv(t, Options{
		OAuth2Providers: []OAuth2Link{
			{ID: "github", Name: "GitHub", StartPath: "/login/oauth2/github/start"},
			{ID: "gitlab", Name: "GitLab", StartPath: "/login/oauth2/gitlab/start"},
		},
	})
	_, authData := startDeviceAuthWithClient(t, env, "buf-cli")

	client := newCookieClient(t, env.srv.URL, false)
	req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/oauth2/device/verify?user_code="+authData.UserCode, nil)
	resp, body := doClientReq(t, client, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET verify status = %d\n%s", resp.StatusCode, body)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); csp != "default-src 'self'" {
		t.Errorf("CSP = %q, want default-src 'self'", csp)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	wantNext := url.QueryEscape("/oauth2/device/verify?user_code=" + authData.UserCode)
	for _, want := range []string{
		`href="/login/oauth2/github/start?next=` + wantNext + `"`,
		`<svg class="oauth-icon"`,
		`</svg><span>Sign in with GitHub</span>`,
		`href="/login/oauth2/gitlab/start?next=` + wantNext + `"><span>Sign in with GitLab</span>`,
		`name="password"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("signed-out verify page missing %q\n%s", want, body)
		}
	}
	if got := strings.Count(body, `class="oauth-icon"`); got != 1 {
		t.Errorf("verify page oauth-icon count = %d, want 1 (github only)", got)
	}
	if strings.Contains(body, "Approve device login") {
		t.Errorf("signed-out verify page should not render session approval button\n%s", body)
	}

	// Without user_code, next points to /oauth2/device/verify.
	reqNoCode, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/oauth2/device/verify", nil)
	respNoCode, bodyNoCode := doClientReq(t, client, reqNoCode)
	if respNoCode.StatusCode != http.StatusOK {
		t.Fatalf("GET verify (no code) status = %d", respNoCode.StatusCode)
	}
	wantBareNext := url.QueryEscape("/oauth2/device/verify")
	if !strings.Contains(bodyNoCode, `href="/login/oauth2/github/start?next=`+wantBareNext+`"`) {
		t.Errorf("verify (no code) missing bare next link:\n%s", bodyNoCode)
	}
}

func TestVerifySessionApproveAndTokenExchange(t *testing.T) {
	env, setSession := newSessionTestEnv(t, Options{
		OAuth2Providers: []OAuth2Link{
			{ID: "github", Name: "GitHub", StartPath: "/login/oauth2/github/start"},
		},
	})
	alice, err := auth.CreateUser(context.Background(), env.meta, "alice", false)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	setSession(alice, true)

	clientID, authData := startDeviceAuthWithClient(t, env, "buf-session-test")
	client := newCookieClient(t, env.srv.URL, true)

	// GET verify shows signed-in banner, CSRF-protected Approve device login form,
	// and hides password/OAuth2 sign-in controls.
	req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/oauth2/device/verify?user_code="+authData.UserCode, nil)
	resp, body := doClientReq(t, client, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET verify = %d\n%s", resp.StatusCode, body)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); csp != "default-src 'self'" {
		t.Errorf("CSP = %q, want default-src 'self'", csp)
	}
	for _, want := range []string{
		"Signed in as <strong>alice</strong>",
		"Approve device login",
		`name="auth_mode" value="session"`,
		`name="user_code" value="` + authData.UserCode + `"`,
		"buf-session-test",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("signed-in verify page missing %q\n%s", want, body)
		}
	}
	for _, forbid := range []string{`name="password"`, "Sign in with GitHub"} {
		if strings.Contains(body, forbid) {
			t.Errorf("signed-in verify page unexpectedly contains %q\n%s", forbid, body)
		}
	}
	csrf := extractDeviceCSRF(t, body)

	// POST approve with session cookie + CSRF cookie + CSRF token succeeds.
	form := url.Values{
		"auth_mode":  {"session"},
		"csrf_token": {csrf},
		"user_code":  {authData.UserCode},
		"action":     {"approve"},
	}
	postReq, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/oauth2/device/verify", strings.NewReader(form.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.Header.Set("Sec-Fetch-Site", "same-origin")
	postResp, postBody := doClientReq(t, client, postReq)
	if postResp.StatusCode != http.StatusOK || !strings.Contains(postBody, "Device Authorized") || !strings.Contains(postBody, "alice") {
		t.Fatalf("POST verify session approve = %d\n%s", postResp.StatusCode, postBody)
	}

	// Token exchange returns a valid bearer token for alice.
	tokResp, tokBody := postForm(t, env.srv.URL+"/oauth2/device/token", url.Values{
		"client_id":   {clientID},
		"device_code": {authData.DeviceCode},
		"grant_type":  {grantTypeDeviceCode},
	})
	if tokResp.StatusCode != http.StatusOK {
		t.Fatalf("token exchange status = %d body = %s", tokResp.StatusCode, tokBody)
	}
	var tok tokenResponse
	if err := json.Unmarshal(tokBody, &tok); err != nil {
		t.Fatalf("unmarshal token: %v", err)
	}
	if !strings.HasPrefix(tok.AccessToken, auth.TokenPrefix) {
		t.Fatalf("unexpected access token %q", tok.AccessToken)
	}
	authn := auth.NewAuthenticator(env.meta, auth.Config{Now: env.currentTime})
	p, err := authn.Authenticate(context.Background(), tok.AccessToken)
	if err != nil || p.UserID != alice.ID || p.Username != "alice" {
		t.Fatalf("Authenticate minted token = (%+v, %v), want alice", p, err)
	}
}

func TestVerifySessionDenyAndManualCodeEntry(t *testing.T) {
	env, setSession := newSessionTestEnv(t, Options{})
	alice, err := auth.CreateUser(context.Background(), env.meta, "alice", false)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	setSession(alice, true)

	clientID, authData := startDeviceAuthWithClient(t, env, "buf-deny")
	client := newCookieClient(t, env.srv.URL, true)

	// Visit verify without ?user_code — should still render session form with editable user_code input.
	req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/oauth2/device/verify", nil)
	resp, body := doClientReq(t, client, req)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `id="user_code"`) || !strings.Contains(body, "Signed in as <strong>alice</strong>") {
		t.Fatalf("GET verify without code = %d\n%s", resp.StatusCode, body)
	}
	csrf := extractDeviceCSRF(t, body)

	form := url.Values{
		"auth_mode":  {"session"},
		"csrf_token": {csrf},
		"user_code":  {authData.UserCode},
		"action":     {"deny"},
	}
	postReq, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/oauth2/device/verify", strings.NewReader(form.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.Header.Set("Sec-Fetch-Site", "same-origin")
	postResp, postBody := doClientReq(t, client, postReq)
	if postResp.StatusCode != http.StatusOK || !strings.Contains(postBody, "Authorization Denied") {
		t.Fatalf("POST deny = %d\n%s", postResp.StatusCode, postBody)
	}

	tokResp, tokBody := postForm(t, env.srv.URL+"/oauth2/device/token", url.Values{
		"client_id":   {clientID},
		"device_code": {authData.DeviceCode},
		"grant_type":  {grantTypeDeviceCode},
	})
	if tokResp.StatusCode != http.StatusBadRequest || !strings.Contains(string(tokBody), `"access_denied"`) {
		t.Fatalf("token exchange after deny = %d %s", tokResp.StatusCode, tokBody)
	}
}

func TestVerifySessionSecurityChecks(t *testing.T) {
	env, setSession := newSessionTestEnv(t, Options{
		OAuth2Providers: []OAuth2Link{
			{ID: "github", Name: "GitHub", StartPath: "/login/oauth2/github/start"},
		},
	})
	alice, err := auth.CreateUser(context.Background(), env.meta, "alice", false)
	if err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}
	bob, err := auth.CreateUser(context.Background(), env.meta, "bob", false)
	if err != nil {
		t.Fatalf("CreateUser bob: %v", err)
	}
	setSession(alice, true)

	_, authData := startDeviceAuthWithClient(t, env, "buf-sec")
	client := newCookieClient(t, env.srv.URL, true)

	req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/oauth2/device/verify?user_code="+authData.UserCode, nil)
	_, body := doClientReq(t, client, req)
	csrf := extractDeviceCSRF(t, body)

	// 1. Cross-site Sec-Fetch-Site rejected with 403.
	t.Run("cross-site", func(t *testing.T) {
		form := url.Values{
			"auth_mode":  {"session"},
			"csrf_token": {csrf},
			"user_code":  {authData.UserCode},
			"action":     {"approve"},
		}
		r, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/oauth2/device/verify", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		resp, _ := doClientReq(t, client, r)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("cross-site status = %d, want 403", resp.StatusCode)
		}
	})

	// 2. Forged CSRF token rejected with 403.
	t.Run("forged-csrf", func(t *testing.T) {
		bad := "x" + csrf[1:]
		if bad == csrf {
			bad = "y" + csrf[1:]
		}
		form := url.Values{
			"auth_mode":  {"session"},
			"csrf_token": {bad},
			"user_code":  {authData.UserCode},
			"action":     {"approve"},
		}
		r, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/oauth2/device/verify", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		resp, _ := doClientReq(t, client, r)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("forged csrf status = %d, want 403", resp.StatusCode)
		}
	})

	// 3. Missing CSRF cookie (fresh client with only session cookie) rejected with 403.
	t.Run("missing-csrf-cookie", func(t *testing.T) {
		noCSRFCookieClient := newCookieClient(t, env.srv.URL, true)
		form := url.Values{
			"auth_mode":  {"session"},
			"csrf_token": {csrf},
			"user_code":  {authData.UserCode},
			"action":     {"approve"},
		}
		r, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/oauth2/device/verify", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		resp, _ := doClientReq(t, noCSRFCookieClient, r)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("missing csrf cookie status = %d, want 403", resp.StatusCode)
		}
	})

	// 4. CSRF token bound to alice cannot be used if session switched to bob.
	t.Run("user-mismatch-csrf", func(t *testing.T) {
		setSession(bob, true)
		defer setSession(alice, true)
		form := url.Values{
			"auth_mode":  {"session"},
			"csrf_token": {csrf},
			"user_code":  {authData.UserCode},
			"action":     {"approve"},
		}
		r, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/oauth2/device/verify", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		resp, _ := doClientReq(t, client, r)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("user mismatch csrf status = %d, want 403", resp.StatusCode)
		}
	})

	// 5. Session revoked/expired before POST re-verifies SessionAuth and returns 401.
	t.Run("expired-session-on-post", func(t *testing.T) {
		setSession(storage.User{}, false)
		defer setSession(alice, true)
		form := url.Values{
			"auth_mode":  {"session"},
			"csrf_token": {csrf},
			"user_code":  {authData.UserCode},
			"action":     {"approve"},
		}
		r, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/oauth2/device/verify", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		resp, respBody := doClientReq(t, client, r)
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(respBody, "Sign in with GitHub") {
			t.Fatalf("expired session POST = %d\n%s", resp.StatusCode, respBody)
		}
	})

	// Verify device authorization is still pending after all rejected attempts.
	rec, err := env.meta.GetDeviceAuthorizationByUserCode(context.Background(), NormalizeUserCode(authData.UserCode))
	if err != nil {
		t.Fatalf("GetDeviceAuthorizationByUserCode: %v", err)
	}
	if rec.Status != storage.DeviceAuthorizationPending {
		t.Fatalf("device authorization status = %v, want pending", rec.Status)
	}

	// 6. Existing password flow still works when not using session mode.
	env.createUserWithPassword(t, "carol", "carol-secret-pw", false)
	pwResp, pwBody := postForm(t, env.srv.URL+"/oauth2/device/verify", url.Values{
		"user_code": {authData.UserCode},
		"username":  {"carol"},
		"password":  {"carol-secret-pw"},
		"action":    {"approve"},
	})
	if pwResp.StatusCode != http.StatusOK || !strings.Contains(string(pwBody), "Device Authorized") {
		t.Fatalf("password verify still works = %d\n%s", pwResp.StatusCode, pwBody)
	}
}

func TestVerifyDisablePasswordLogin(t *testing.T) {
	env, setSession := newSessionTestEnv(t, Options{
		DisablePasswordLogin: true,
		OAuth2Providers: []OAuth2Link{
			{ID: "github", Name: "GitHub", StartPath: "/login/oauth2/github/start"},
		},
	})
	alice := env.createUserWithPassword(t, "alice", "alice-secret-pw", false)
	clientID, authData := startDeviceAuthWithClient(t, env, "buf-oauth-only")

	// 1. Signed-out GET /oauth2/device/verify hides password form & divider, shows OAuth2 link.
	anonClient := newCookieClient(t, env.srv.URL, false)
	req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/oauth2/device/verify?user_code="+authData.UserCode, nil)
	resp, body := doClientReq(t, anonClient, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET verify = %d\n%s", resp.StatusCode, body)
	}
	wantNext := url.QueryEscape("/oauth2/device/verify?user_code=" + authData.UserCode)
	for _, want := range []string{
		`href="/login/oauth2/github/start?next=` + wantNext + `"`,
		"Sign in with GitHub",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET verify missing %q\n%s", want, body)
		}
	}
	for _, forbid := range []string{`name="password"`, `name="username"`, `class="divider"`} {
		if strings.Contains(body, forbid) {
			t.Errorf("GET verify unexpectedly contains %q\n%s", forbid, body)
		}
	}

	// 2. POST /oauth2/device/verify with valid username & password is rejected (403) and keeps authorization pending.
	pwResp, pwBody := postForm(t, env.srv.URL+"/oauth2/device/verify", url.Values{
		"user_code": {authData.UserCode},
		"username":  {"alice"},
		"password":  {"alice-secret-pw"},
		"action":    {"approve"},
	})
	if pwResp.StatusCode != http.StatusForbidden || !strings.Contains(string(pwBody), "password sign-in is disabled") {
		t.Fatalf("POST password verify = %d\n%s", pwResp.StatusCode, pwBody)
	}
	rec, err := env.meta.GetDeviceAuthorizationByUserCode(context.Background(), NormalizeUserCode(authData.UserCode))
	if err != nil {
		t.Fatalf("GetDeviceAuthorizationByUserCode: %v", err)
	}
	if rec.Status != storage.DeviceAuthorizationPending {
		t.Fatalf("device authorization status after rejected password POST = %v, want pending", rec.Status)
	}

	// 3. Signed-in Web UI session approval still works when password login is disabled.
	setSession(alice, true)
	sessionClient := newCookieClient(t, env.srv.URL, true)
	sReq, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/oauth2/device/verify?user_code="+authData.UserCode, nil)
	sResp, sBody := doClientReq(t, sessionClient, sReq)
	if sResp.StatusCode != http.StatusOK || !strings.Contains(sBody, "Approve device login") {
		t.Fatalf("signed-in GET verify = %d\n%s", sResp.StatusCode, sBody)
	}
	csrf := extractDeviceCSRF(t, sBody)
	approveForm := url.Values{
		"auth_mode":  {"session"},
		"csrf_token": {csrf},
		"user_code":  {authData.UserCode},
		"action":     {"approve"},
	}
	pReq, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/oauth2/device/verify", strings.NewReader(approveForm.Encode()))
	pReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	pReq.Header.Set("Sec-Fetch-Site", "same-origin")
	pResp, pBody := doClientReq(t, sessionClient, pReq)
	if pResp.StatusCode != http.StatusOK || !strings.Contains(pBody, "Device Authorized") {
		t.Fatalf("session approve POST = %d\n%s", pResp.StatusCode, pBody)
	}

	// Token exchange succeeds for the session-approved code.
	tokResp, tokBody := postForm(t, env.srv.URL+"/oauth2/device/token", url.Values{
		"client_id":   {clientID},
		"device_code": {authData.DeviceCode},
		"grant_type":  {grantTypeDeviceCode},
	})
	if tokResp.StatusCode != http.StatusOK || !strings.Contains(string(tokBody), "protobay_") {
		t.Fatalf("token exchange = %d %s", tokResp.StatusCode, tokBody)
	}
}
