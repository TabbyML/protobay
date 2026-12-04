package deviceflow

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"buf.build/gen/go/bufbuild/buf/connectrpc/go/buf/alpha/registry/v1alpha1/registryv1alpha1connect"
	registryv1alpha1 "buf.build/gen/go/bufbuild/buf/protocolbuffers/go/buf/alpha/registry/v1alpha1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/config"
	"github.com/icycodes/protobay/internal/connectapi"
	"github.com/icycodes/protobay/internal/loginthrottle"
	"github.com/icycodes/protobay/internal/storage"
	"github.com/icycodes/protobay/internal/storage/sqlite"
)

type testEnv struct {
	meta    storage.MetadataStore
	handler *Handler
	srv     *httptest.Server
	nowMu   sync.Mutex
	now     time.Time
}

func newTestEnv(t *testing.T, modifyCfg func(*config.Config)) *testEnv {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	meta, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = meta.Close() })

	cfg := config.Default()
	cfg.Server.PublicHost = "bsr.example.test"
	cfg.Auth.DeviceFlow.CodeTTL = config.Duration(10 * time.Minute)
	cfg.Auth.DeviceFlow.PollInterval = config.Duration(5 * time.Second)
	cfg.Auth.DeviceFlow.TokenTTL = config.Duration(24 * time.Hour)
	if modifyCfg != nil {
		modifyCfg(&cfg)
	}

	env := &testEnv{
		meta: meta,
		now:  time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
	}
	h := New(meta, cfg, nil, loginthrottle.New(loginthrottle.Config{Now: env.currentTime}))
	h.now = env.currentTime
	h.failDelay = 0 // overridden explicitly in the delay test
	env.handler = h

	mux := http.NewServeMux()
	h.Register(mux)

	authn := auth.NewAuthenticator(meta, auth.Config{Now: env.currentTime})
	connectapi.Register(mux, connectapi.Dependencies{Meta: meta}, connect.WithInterceptors(authn.Interceptor()))

	env.srv = httptest.NewServer(mux)
	t.Cleanup(env.srv.Close)
	return env
}

func (e *testEnv) currentTime() time.Time {
	e.nowMu.Lock()
	defer e.nowMu.Unlock()
	return e.now
}

func (e *testEnv) advance(d time.Duration) {
	e.nowMu.Lock()
	defer e.nowMu.Unlock()
	e.now = e.now.Add(d)
}

func (e *testEnv) createUserWithPassword(t *testing.T, username, password string, deactivated bool) storage.User {
	t.Helper()
	ctx := context.Background()
	u, err := auth.CreateUser(ctx, e.meta, username, false)
	if err != nil {
		t.Fatalf("CreateUser(%s): %v", username, err)
	}
	hash, err := hashPasswordWithIterations(password, 1000)
	if err != nil {
		t.Fatalf("hashPasswordWithIterations: %v", err)
	}
	if err := e.meta.SetUserPasswordHash(ctx, u.ID, hash, e.currentTime()); err != nil {
		t.Fatalf("SetUserPasswordHash: %v", err)
	}
	if deactivated {
		u.Deactivated = true
		u.UpdateTime = e.currentTime()
		if err := e.meta.UpdateUser(ctx, u); err != nil {
			t.Fatalf("UpdateUser(deactivated): %v", err)
		}
	}
	return u
}

func postJSON(t *testing.T, endpoint string, payload any) (*http.Response, []byte) {
	t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	resp, err := http.Post(endpoint, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("POST %s: %v", endpoint, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, body
}

func postForm(t *testing.T, endpoint string, vals url.Values) (*http.Response, []byte) {
	t.Helper()
	resp, err := http.PostForm(endpoint, vals)
	if err != nil {
		t.Fatalf("POST form %s: %v", endpoint, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, body
}

func TestDeviceFlowFullLifecycleFormAndJSON(t *testing.T) {
	for _, useJSON := range []bool{false, true} {
		mode := "form"
		if useJSON {
			mode = "json"
		}
		t.Run(mode, func(t *testing.T) {
			env := newTestEnv(t, nil)
			alice := env.createUserWithPassword(t, "alice", "alice-secret-pw", false)

			// 1. Registration
			regResp, regBody := postJSON(t, env.srv.URL+"/oauth2/device/registration", map[string]string{
				"client_name": "buf-cli-test",
			})
			if regResp.StatusCode != http.StatusOK {
				t.Fatalf("registration status = %d body = %s", regResp.StatusCode, regBody)
			}
			if cc := regResp.Header.Get("Cache-Control"); cc != "no-store" {
				t.Errorf("registration Cache-Control = %q, want no-store", cc)
			}
			var reg registrationResponse
			if err := json.Unmarshal(regBody, &reg); err != nil {
				t.Fatalf("unmarshal registration: %v", err)
			}
			if !strings.HasPrefix(reg.ClientID, "protobay-") {
				t.Fatalf("client_id = %q, want prefix protobay-", reg.ClientID)
			}
			if reg.ClientIDIssuedAt != env.currentTime().Unix() {
				t.Fatalf("client_id_issued_at = %d, want %d", reg.ClientIDIssuedAt, env.currentTime().Unix())
			}

			// 2. Authorization
			var authResp *http.Response
			var authBody []byte
			if useJSON {
				authResp, authBody = postJSON(t, env.srv.URL+"/oauth2/device/authorization", map[string]string{
					"client_id":     reg.ClientID,
					"client_secret": "ignored",
				})
			} else {
				authResp, authBody = postForm(t, env.srv.URL+"/oauth2/device/authorization", url.Values{
					"client_id":     {reg.ClientID},
					"client_secret": {"ignored"},
				})
			}
			if authResp.StatusCode != http.StatusOK {
				t.Fatalf("authorization status = %d body = %s", authResp.StatusCode, authBody)
			}
			var authData authorizationResponse
			if err := json.Unmarshal(authBody, &authData); err != nil {
				t.Fatalf("unmarshal authorization: %v", err)
			}
			if authData.DeviceCode == "" {
				t.Fatal("empty device_code")
			}
			if len(authData.UserCode) != 9 || authData.UserCode[4] != '-' {
				t.Fatalf("user_code = %q, want XXXX-XXXX", authData.UserCode)
			}
			wantURI := "https://bsr.example.test/oauth2/device/verify"
			if authData.VerificationURI != wantURI {
				t.Fatalf("verification_uri = %q, want %q", authData.VerificationURI, wantURI)
			}
			wantComplete := wantURI + "?user_code=" + authData.UserCode
			if authData.VerificationURIComplete != wantComplete {
				t.Fatalf("verification_uri_complete = %q, want %q", authData.VerificationURIComplete, wantComplete)
			}
			if authData.ExpiresIn != 600 || authData.Interval != 5 {
				t.Fatalf("expires_in=%d interval=%d, want 600 and 5", authData.ExpiresIn, authData.Interval)
			}

			// Helper to poll /oauth2/device/token in the active encoding.
			pollToken := func(grantType, clientID, deviceCode string) (*http.Response, []byte) {
				if useJSON {
					return postJSON(t, env.srv.URL+"/oauth2/device/token", map[string]string{
						"grant_type":  grantType,
						"client_id":   clientID,
						"device_code": deviceCode,
					})
				}
				return postForm(t, env.srv.URL+"/oauth2/device/token", url.Values{
					"grant_type":  {grantType},
					"client_id":   {clientID},
					"device_code": {deviceCode},
				})
			}

			// 3. Wrong grant_type => unsupported_grant_type
			badGrantResp, badGrantBody := pollToken("client_credentials", reg.ClientID, authData.DeviceCode)
			assertOAuthError(t, badGrantResp, badGrantBody, "unsupported_grant_type")

			// 4. First poll => authorization_pending
			p1Resp, p1Body := pollToken(grantTypeDeviceCode, reg.ClientID, authData.DeviceCode)
			assertOAuthError(t, p1Resp, p1Body, "authorization_pending")

			// 5. Immediate second poll (< interval) => slow_down
			env.advance(2 * time.Second)
			p2Resp, p2Body := pollToken(grantTypeDeviceCode, reg.ClientID, authData.DeviceCode)
			assertOAuthError(t, p2Resp, p2Body, "slow_down")

			// 6. Advance >= poll_interval => authorization_pending again
			env.advance(5 * time.Second)
			p3Resp, p3Body := pollToken(grantTypeDeviceCode, reg.ClientID, authData.DeviceCode)
			assertOAuthError(t, p3Resp, p3Body, "authorization_pending")

			// 7. Approve via verify POST using unformatted lowercase + spaces user code
			messyCode := strings.ToLower(strings.ReplaceAll(authData.UserCode, "-", "  "))
			vResp, vBody := postForm(t, env.srv.URL+"/oauth2/device/verify", url.Values{
				"user_code": {messyCode},
				"username":  {"alice"},
				"password":  {"alice-secret-pw"},
				"action":    {"approve"},
			})
			if vResp.StatusCode != http.StatusOK {
				t.Fatalf("verify POST status = %d body = %s", vResp.StatusCode, vBody)
			}
			if !strings.Contains(string(vBody), "Device Authorized") {
				t.Fatalf("verify approval body missing confirmation: %s", vBody)
			}

			// 8. Token exchange => 200 with protobay_ token
			tokResp, tokBody := pollToken(grantTypeDeviceCode, reg.ClientID, authData.DeviceCode)
			if tokResp.StatusCode != http.StatusOK {
				t.Fatalf("token status = %d body = %s", tokResp.StatusCode, tokBody)
			}
			var tok tokenResponse
			if err := json.Unmarshal(tokBody, &tok); err != nil {
				t.Fatalf("unmarshal token: %v", err)
			}
			if !strings.HasPrefix(tok.AccessToken, auth.TokenPrefix) {
				t.Fatalf("access_token = %q, want prefix %q", tok.AccessToken, auth.TokenPrefix)
			}
			if tok.TokenType != "Bearer" {
				t.Fatalf("token_type = %q, want Bearer", tok.TokenType)
			}
			if tok.ExpiresIn != int64((24*time.Hour)/time.Second) {
				t.Fatalf("expires_in = %d, want %d", tok.ExpiresIn, int64((24*time.Hour)/time.Second))
			}

			// Verify persisted token note & expiry.
			storedTokens, err := env.meta.ListTokensForUser(context.Background(), alice.ID)
			if err != nil || len(storedTokens) != 1 {
				t.Fatalf("ListTokensForUser = %v, %v; want 1 token", storedTokens, err)
			}
			if storedTokens[0].Note != "device login: buf-cli-test" {
				t.Fatalf("token note = %q, want %q", storedTokens[0].Note, "device login: buf-cli-test")
			}
			if storedTokens[0].ExpireTime == nil {
				t.Fatal("expected non-nil ExpireTime")
			}
			wantExp := env.currentTime().Add(24 * time.Hour)
			if !storedTokens[0].ExpireTime.Equal(wantExp) {
				t.Fatalf("ExpireTime = %v, want %v", storedTokens[0].ExpireTime, wantExp)
			}

			// 9. Second exchange with same device_code => invalid_grant
			replayResp, replayBody := pollToken(grantTypeDeviceCode, reg.ClientID, authData.DeviceCode)
			assertOAuthError(t, replayResp, replayBody, "invalid_grant")

			// 10. Verify minted token works against AuthnService.GetCurrentUser via Connect interceptor.
			authnClient := registryv1alpha1connect.NewAuthnServiceClient(env.srv.Client(), env.srv.URL)
			getReq := connect.NewRequest(&registryv1alpha1.GetCurrentUserRequest{})
			getReq.Header().Set("Authorization", "Bearer "+tok.AccessToken)
			getResp, err := authnClient.GetCurrentUser(context.Background(), getReq)
			if err != nil {
				t.Fatalf("GetCurrentUser with device token failed: %v", err)
			}
			if getResp.Msg.GetUser().GetUsername() != "alice" {
				t.Fatalf("GetCurrentUser username = %q, want alice", getResp.Msg.GetUser().GetUsername())
			}
		})
	}
}

func TestDeviceFlowDenyExpiryAndZeroTokenTTL(t *testing.T) {
	t.Run("deny", func(t *testing.T) {
		env := newTestEnv(t, nil)
		env.createUserWithPassword(t, "alice", "alice-secret-pw", false)

		_, regBody := postJSON(t, env.srv.URL+"/oauth2/device/registration", map[string]string{"client_name": "buf"})
		var reg registrationResponse
		_ = json.Unmarshal(regBody, &reg)

		_, authBody := postForm(t, env.srv.URL+"/oauth2/device/authorization", url.Values{"client_id": {reg.ClientID}})
		var authData authorizationResponse
		_ = json.Unmarshal(authBody, &authData)

		vResp, vBody := postForm(t, env.srv.URL+"/oauth2/device/verify", url.Values{
			"user_code": {authData.UserCode},
			"username":  {"alice"},
			"password":  {"alice-secret-pw"},
			"action":    {"deny"},
		})
		if vResp.StatusCode != http.StatusOK || !strings.Contains(string(vBody), "Authorization Denied") {
			t.Fatalf("deny verify status=%d body=%s", vResp.StatusCode, vBody)
		}

		for _, useJSON := range []bool{false, true} {
			var resp *http.Response
			var body []byte
			if useJSON {
				resp, body = postJSON(t, env.srv.URL+"/oauth2/device/token", map[string]string{
					"grant_type":  grantTypeDeviceCode,
					"client_id":   reg.ClientID,
					"device_code": authData.DeviceCode,
				})
			} else {
				resp, body = postForm(t, env.srv.URL+"/oauth2/device/token", url.Values{
					"grant_type":  {grantTypeDeviceCode},
					"client_id":   {reg.ClientID},
					"device_code": {authData.DeviceCode},
				})
			}
			assertOAuthError(t, resp, body, "access_denied")
		}
	})

	t.Run("expired", func(t *testing.T) {
		for _, useJSON := range []bool{false, true} {
			env := newTestEnv(t, nil)
			_, regBody := postJSON(t, env.srv.URL+"/oauth2/device/registration", map[string]string{"client_name": "buf"})
			var reg registrationResponse
			_ = json.Unmarshal(regBody, &reg)

			_, authBody := postForm(t, env.srv.URL+"/oauth2/device/authorization", url.Values{"client_id": {reg.ClientID}})
			var authData authorizationResponse
			_ = json.Unmarshal(authBody, &authData)

			env.advance(11 * time.Minute)
			var resp *http.Response
			var body []byte
			if useJSON {
				resp, body = postJSON(t, env.srv.URL+"/oauth2/device/token", map[string]string{
					"grant_type":  grantTypeDeviceCode,
					"client_id":   reg.ClientID,
					"device_code": authData.DeviceCode,
				})
			} else {
				resp, body = postForm(t, env.srv.URL+"/oauth2/device/token", url.Values{
					"grant_type":  {grantTypeDeviceCode},
					"client_id":   {reg.ClientID},
					"device_code": {authData.DeviceCode},
				})
			}
			assertOAuthError(t, resp, body, "expired_token")
		}
	})

	t.Run("zero_token_ttl_never_expires", func(t *testing.T) {
		env := newTestEnv(t, func(c *config.Config) {
			c.Auth.DeviceFlow.TokenTTL = 0
		})
		alice := env.createUserWithPassword(t, "alice", "alice-secret-pw", false)

		_, regBody := postJSON(t, env.srv.URL+"/oauth2/device/registration", map[string]string{"client_name": "my-ci"})
		var reg registrationResponse
		_ = json.Unmarshal(regBody, &reg)

		_, authBody := postForm(t, env.srv.URL+"/oauth2/device/authorization", url.Values{"client_id": {reg.ClientID}})
		var authData authorizationResponse
		_ = json.Unmarshal(authBody, &authData)

		postForm(t, env.srv.URL+"/oauth2/device/verify", url.Values{
			"user_code": {authData.UserCode},
			"username":  {"alice"},
			"password":  {"alice-secret-pw"},
			"action":    {"approve"},
		})

		tokResp, tokBody := postForm(t, env.srv.URL+"/oauth2/device/token", url.Values{
			"grant_type":  {grantTypeDeviceCode},
			"client_id":   {reg.ClientID},
			"device_code": {authData.DeviceCode},
		})
		if tokResp.StatusCode != http.StatusOK {
			t.Fatalf("token status = %d body = %s", tokResp.StatusCode, tokBody)
		}
		if strings.Contains(string(tokBody), "expires_in") {
			t.Fatalf("expected expires_in omitted for token_ttl=0, got %s", tokBody)
		}
		tokens, err := env.meta.ListTokensForUser(context.Background(), alice.ID)
		if err != nil || len(tokens) != 1 {
			t.Fatalf("ListTokensForUser = %v, %v", tokens, err)
		}
		if tokens[0].ExpireTime != nil {
			t.Fatalf("expected nil ExpireTime for token_ttl=0, got %v", tokens[0].ExpireTime)
		}
		if tokens[0].Note != "device login: my-ci" {
			t.Fatalf("token note = %q, want %q", tokens[0].Note, "device login: my-ci")
		}
	})
}

func TestVerifyPageRenderingHeadersAndAuthErrors(t *testing.T) {
	env := newTestEnv(t, nil)
	env.createUserWithPassword(t, "alice", "alice-secret-pw", false)
	env.createUserWithPassword(t, "ghost", "ghost-secret-pw", true)

	_, regBody := postJSON(t, env.srv.URL+"/oauth2/device/registration", map[string]string{"client_name": "buf-desktop"})
	var reg registrationResponse
	_ = json.Unmarshal(regBody, &reg)

	_, authBody := postForm(t, env.srv.URL+"/oauth2/device/authorization", url.Values{"client_id": {reg.ClientID}})
	var authData authorizationResponse
	_ = json.Unmarshal(authBody, &authData)

	// GET /oauth2/device/verify?user_code=... renders code, client name, form, and security headers.
	getResp, err := http.Get(env.srv.URL + "/oauth2/device/verify?user_code=" + authData.UserCode)
	if err != nil {
		t.Fatalf("GET verify: %v", err)
	}
	getBody, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()

	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET verify status = %d", getResp.StatusCode)
	}
	if got := getResp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", got)
	}
	if got := getResp.Header.Get("Content-Security-Policy"); got != "default-src 'self'" {
		t.Errorf("Content-Security-Policy = %q, want default-src 'self'", got)
	}
	if got := getResp.Header.Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy = %q, want no-referrer", got)
	}
	html := string(getBody)
	for _, want := range []string{
		authData.UserCode,
		"buf-desktop",
		`action="/oauth2/device/verify"`,
		`name="username"`,
		`name="password"`,
		`value="approve"`,
		`value="deny"`,
		`/oauth2/device/static/verify.css`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("verify GET HTML missing %q", want)
		}
	}
	if strings.Contains(html, "Sign in with SSO") {
		t.Error("verify GET HTML should not render SSO button when OIDC is disabled")
	}

	// Embedded CSS is served.
	cssResp, err := http.Get(env.srv.URL + "/oauth2/device/static/verify.css")
	if err != nil {
		t.Fatalf("GET verify.css: %v", err)
	}
	cssResp.Body.Close()
	if cssResp.StatusCode != http.StatusOK || !strings.Contains(cssResp.Header.Get("Content-Type"), "text/css") {
		t.Fatalf("verify.css status=%d content-type=%q", cssResp.StatusCode, cssResp.Header.Get("Content-Type"))
	}

	// Wrong password => generic error + fixed delay enforced.
	env.handler.failDelay = 50 * time.Millisecond
	start := time.Now()
	wrongResp, wrongBody := postForm(t, env.srv.URL+"/oauth2/device/verify", url.Values{
		"user_code": {authData.UserCode},
		"username":  {"alice"},
		"password":  {"wrong-password"},
		"action":    {"approve"},
	})
	elapsed := time.Since(start)
	env.handler.failDelay = 0
	if wrongResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password status = %d, want 401", wrongResp.StatusCode)
	}
	if !strings.Contains(string(wrongBody), "invalid username or password") {
		t.Fatalf("wrong password body missing generic error: %s", wrongBody)
	}
	if elapsed < 45*time.Millisecond {
		t.Errorf("failed password returned in %v, expected >= 45ms delay", elapsed)
	}

	// Deactivated user => rejected (403) and authorization stays pending.
	deactResp, deactBody := postForm(t, env.srv.URL+"/oauth2/device/verify", url.Values{
		"user_code": {authData.UserCode},
		"username":  {"ghost"},
		"password":  {"ghost-secret-pw"},
		"action":    {"approve"},
	})
	if deactResp.StatusCode != http.StatusForbidden {
		t.Fatalf("deactivated user status = %d, want 403 (body=%s)", deactResp.StatusCode, deactBody)
	}
	pollResp, pollBody := postForm(t, env.srv.URL+"/oauth2/device/token", url.Values{
		"grant_type":  {grantTypeDeviceCode},
		"client_id":   {reg.ClientID},
		"device_code": {authData.DeviceCode},
	})
	assertOAuthError(t, pollResp, pollBody, "authorization_pending")

	// Cross-site POST rejected with 403.
	csReq, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/oauth2/device/verify", strings.NewReader("user_code="+authData.UserCode))
	csReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	csReq.Header.Set("Sec-Fetch-Site", "cross-site")
	csResp, err := env.srv.Client().Do(csReq)
	if err != nil {
		t.Fatalf("cross-site POST: %v", err)
	}
	csResp.Body.Close()
	if csResp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site status = %d, want 403", csResp.StatusCode)
	}
}

func TestDeviceTokenExchangeSingleUseUnderConcurrency(t *testing.T) {
	env := newTestEnv(t, nil)
	env.createUserWithPassword(t, "alice", "alice-secret-pw", false)

	_, regBody := postJSON(t, env.srv.URL+"/oauth2/device/registration", map[string]string{"client_name": "race-test"})
	var reg registrationResponse
	_ = json.Unmarshal(regBody, &reg)

	_, authBody := postForm(t, env.srv.URL+"/oauth2/device/authorization", url.Values{"client_id": {reg.ClientID}})
	var authData authorizationResponse
	_ = json.Unmarshal(authBody, &authData)

	postForm(t, env.srv.URL+"/oauth2/device/verify", url.Values{
		"user_code": {authData.UserCode},
		"username":  {"alice"},
		"password":  {"alice-secret-pw"},
		"action":    {"approve"},
	})

	const workers = 8
	var (
		wg        sync.WaitGroup
		succeeded atomic.Int32
		invalid   atomic.Int32
	)
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			resp, body := postForm(t, env.srv.URL+"/oauth2/device/token", url.Values{
				"grant_type":  {grantTypeDeviceCode},
				"client_id":   {reg.ClientID},
				"device_code": {authData.DeviceCode},
			})
			if resp.StatusCode == http.StatusOK {
				succeeded.Add(1)
				return
			}
			var errResp oauthErrorResponse
			if json.Unmarshal(body, &errResp) == nil && errResp.Error == "invalid_grant" {
				invalid.Add(1)
			}
		}()
	}
	wg.Wait()
	if succeeded.Load() != 1 || invalid.Load() != workers-1 {
		t.Fatalf("concurrent exchange: succeeded=%d invalid_grant=%d (want 1 and %d)", succeeded.Load(), invalid.Load(), workers-1)
	}
}

func assertOAuthError(t *testing.T, resp *http.Response, body []byte, wantCode string) {
	t.Helper()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (body=%s)", resp.StatusCode, body)
	}
	var e oauthErrorResponse
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatalf("unmarshal oauth error %q: %v", body, err)
	}
	if e.Error != wantCode {
		t.Fatalf("error = %q, want %q (body=%s)", e.Error, wantCode, body)
	}
}

// newPendingUserCode registers a client and starts a device authorization,
// returning its formatted user code.
func newPendingUserCode(t *testing.T, env *testEnv) string {
	t.Helper()
	_, regBody := postJSON(t, env.srv.URL+"/oauth2/device/registration", map[string]string{"client_name": "throttle-test"})
	var reg registrationResponse
	if err := json.Unmarshal(regBody, &reg); err != nil {
		t.Fatalf("unmarshal registration: %v", err)
	}
	_, authBody := postForm(t, env.srv.URL+"/oauth2/device/authorization", url.Values{"client_id": {reg.ClientID}})
	var authData authorizationResponse
	if err := json.Unmarshal(authBody, &authData); err != nil {
		t.Fatalf("unmarshal authorization: %v", err)
	}
	return authData.UserCode
}

// verifyPost submits the device verify form for userCode.
func verifyPost(t *testing.T, env *testEnv, userCode, username, password string) (*http.Response, []byte) {
	t.Helper()
	return postForm(t, env.srv.URL+"/oauth2/device/verify", url.Values{
		"user_code": {userCode},
		"username":  {username},
		"password":  {password},
		"action":    {"approve"},
	})
}

// TestVerifyPostThrottled proves POST /oauth2/device/verify locks out repeated
// failures and throttles unknown accounts exactly like known ones.
func TestVerifyPostThrottled(t *testing.T) {
	env := newTestEnv(t, nil)
	env.createUserWithPassword(t, "alice", "alice-secret-pw", false)
	env.handler.throttle = loginthrottle.New(loginthrottle.Config{MaxAttempts: 3, Window: time.Minute, Lockout: time.Minute})
	userCode := newPendingUserCode(t, env)

	for _, username := range []string{"alice", "nobody"} {
		for i := 1; i < 3; i++ {
			resp, body := verifyPost(t, env, userCode, username, "wrong-password")
			if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(body), "invalid username or password") {
				t.Fatalf("%s: failure %d = %d\n%s", username, i, resp.StatusCode, body)
			}
		}
		if resp, _ := verifyPost(t, env, userCode, username, "wrong-password"); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: MaxAttempts-th failure = %d, want 401", username, resp.StatusCode)
		}
		resp, body := verifyPost(t, env, userCode, username, "alice-secret-pw")
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("%s: locked attempt = %d, want 429\n%s", username, resp.StatusCode, body)
		}
		if !strings.Contains(string(body), "Too many failed attempts") {
			t.Fatalf("%s: throttled body = %s", username, body)
		}
		ra := resp.Header.Get("Retry-After")
		if n, err := strconv.Atoi(ra); err != nil || n < 1 {
			t.Fatalf("%s: Retry-After = %q, want positive integer", username, ra)
		}
	}
	// A different account on the same pending code is not affected.
	if resp, _ := verifyPost(t, env, userCode, "ghost", "x"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unrelated account = %d, want 401", resp.StatusCode)
	}
}

// TestVerifyPostThrottleResetsOnSuccess proves a correct verify clears failures.
func TestVerifyPostThrottleResetsOnSuccess(t *testing.T) {
	env := newTestEnv(t, nil)
	env.createUserWithPassword(t, "alice", "alice-secret-pw", false)
	env.handler.throttle = loginthrottle.New(loginthrottle.Config{MaxAttempts: 3, Window: time.Minute, Lockout: time.Minute})

	first := newPendingUserCode(t, env)
	for i := 0; i < 2; i++ {
		if resp, _ := verifyPost(t, env, first, "alice", "wrong-password"); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("failure %d = %d, want 401", i, resp.StatusCode)
		}
	}
	if resp, body := verifyPost(t, env, first, "alice", "alice-secret-pw"); resp.StatusCode != http.StatusOK {
		t.Fatalf("successful verify = %d\n%s", resp.StatusCode, body)
	}
	// A fresh pending code: the failures before the success must not count.
	second := newPendingUserCode(t, env)
	for i := 0; i < 2; i++ {
		if resp, body := verifyPost(t, env, second, "alice", "wrong-password"); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("post-reset failure %d = %d, want 401 (throttle not reset)\n%s", i, resp.StatusCode, body)
		}
	}
}

func TestDeviceFlowTokenAuditLogging(t *testing.T) {
	env := newTestEnv(t, nil)
	var logBuf bytes.Buffer
	env.handler.logger = slog.New(slog.NewJSONHandler(&logBuf, nil))

	alice := env.createUserWithPassword(t, "alice", "alice-secret-pw", false)

	regResp, regBody := postJSON(t, env.srv.URL+"/oauth2/device/registration", map[string]string{
		"client_name": "buf-audit-test",
	})
	if regResp.StatusCode != http.StatusOK {
		t.Fatalf("registration status = %d body = %s", regResp.StatusCode, regBody)
	}
	var reg registrationResponse
	if err := json.Unmarshal(regBody, &reg); err != nil {
		t.Fatal(err)
	}

	authResp, authBody := postJSON(t, env.srv.URL+"/oauth2/device/authorization", map[string]string{
		"client_id": reg.ClientID,
	})
	if authResp.StatusCode != http.StatusOK {
		t.Fatalf("authorization status = %d body = %s", authResp.StatusCode, authBody)
	}
	var authz authorizationResponse
	if err := json.Unmarshal(authBody, &authz); err != nil {
		t.Fatal(err)
	}

	// Approve the device authorization directly in metadata store, then exchange for token.
	normCode := NormalizeUserCode(authz.UserCode)
	rec, err := env.meta.GetDeviceAuthorizationByUserCode(context.Background(), normCode)
	if err != nil {
		t.Fatal(err)
	}
	rec.Status = storage.DeviceAuthorizationApproved
	rec.UserID = alice.ID
	if err := env.meta.UpdateDeviceAuthorization(context.Background(), rec); err != nil {
		t.Fatal(err)
	}

	tokResp, tokBody := postJSON(t, env.srv.URL+"/oauth2/device/token", map[string]string{
		"client_id":   reg.ClientID,
		"device_code": authz.DeviceCode,
		"grant_type":  grantTypeDeviceCode,
	})
	if tokResp.StatusCode != http.StatusOK {
		t.Fatalf("token status = %d body = %s", tokResp.StatusCode, tokBody)
	}
	var tok tokenResponse
	if err := json.Unmarshal(tokBody, &tok); err != nil {
		t.Fatal(err)
	}

	raw := logBuf.String()
	if strings.Contains(raw, tok.AccessToken) {
		t.Fatal("deviceflow audit log leaked plaintext access token")
	}

	found := false
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("unmarshal log line %q: %v", line, err)
		}
		target, _ := m["target"].(string)
		if m["audit"] == true &&
			m["actor"] == "alice" &&
			m["action"] == "token.create" &&
			strings.HasPrefix(target, "token:") &&
			m["outcome"] == "success" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected deviceflow token.create audit record in:\n%s", raw)
	}
}
