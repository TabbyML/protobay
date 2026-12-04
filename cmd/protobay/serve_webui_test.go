package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	ownerv1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/owner/v1"
	"connectrpc.com/connect"
)

// startServeForWebUI runs `protobay serve` with the given extra YAML and returns its base URL.
func startServeForWebUI(t *testing.T, extraYAML string) (string, *http.Client, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "protobay.yaml")
	cfgYAML := fmt.Sprintf("server:\n  addr: %q\n  public_host: \"bsr.test\"\n  shutdown_timeout: 2s\nstorage:\n  data_dir: %q\n%s", addr, filepath.Join(dir, "data"), extraYAML)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PROTOBAY_ADMIN_TOKEN", "serve-webui-admin-token")
	t.Setenv("PROTOBAY_STORAGE_SQLITE_PATH", "")

	ctx, cancel := context.WithCancel(context.Background())
	var stderr bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- defaultCLI().run(ctx, []string{"serve", "--config", cfgPath}, io.Discard, &stderr) }()

	baseURL := "http://" + addr
	client := &http.Client{}
	waitForReady(t, client, baseURL+"/readyz")
	stop := func() {
		client.CloseIdleConnections()
		cancel()
		if code := <-done; code != 0 {
			t.Fatalf("serve exit=%d stderr=%q", code, stderr.String())
		}
	}
	return baseURL, client, stop
}

func getBody(t *testing.T, client *http.Client, url string) (int, string, string) {
	t.Helper()
	resp, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Content-Type"), string(b)
}

// TestServeMountsWebUI checks the Web UI is served at "/" next to the
// ConnectRPC services, health checks and JSON API without shadowing them.
func TestServeMountsWebUI(t *testing.T) {
	baseURL, client, stop := startServeForWebUI(t, "webui:\n  title: \"Acme <Registry>\"\n")
	defer stop()
	ctx := context.Background()

	modules := modulev1connect.NewModuleServiceClient(client, baseURL)
	createReq := connect.NewRequest(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{
		{OwnerRef: &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "admin"}}, Name: "weather", Description: "Weather API", Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC},
		{OwnerRef: &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "admin"}}, Name: "vault", Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PRIVATE},
	}})
	createReq.Header().Set("Authorization", "Bearer serve-webui-admin-token")
	if _, err := modules.CreateModules(ctx, createReq); err != nil {
		t.Fatalf("CreateModules: %v", err)
	}
	uploads := modulev1connect.NewUploadServiceClient(client, baseURL)
	uploadReq := connect.NewRequest(&modulev1.UploadRequest{Contents: []*modulev1.UploadRequest_Content{{
		ModuleRef: &modulev1.ModuleRef{Value: &modulev1.ModuleRef_Name_{Name: &modulev1.ModuleRef_Name{Owner: "admin", Module: "weather"}}},
		Files:     []*modulev1.File{{Path: "weather.proto", Content: []byte("syntax = \"proto3\";\npackage weather;\nmessage Forecast {}\n")}},
	}}})
	uploadReq.Header().Set("Authorization", "Bearer serve-webui-admin-token")
	if _, err := uploads.Upload(ctx, uploadReq); err != nil {
		t.Fatalf("Upload: %v", err)
	}

	status, ct, body := getBody(t, client, baseURL+"/")
	if status != http.StatusOK || ct != "text/html; charset=utf-8" || !strings.Contains(body, "Acme &lt;Registry&gt;") || !strings.Contains(body, "admin/weather") {
		t.Fatalf("GET / = %d %q\n%s", status, ct, body)
	}
	if strings.Contains(body, "admin/vault") {
		t.Fatal("home page lists a private module")
	}
	for p, want := range map[string]string{
		"/admin/weather":                          "buf export bsr.test/admin/weather",
		"/admin/weather/docs/main":                `id="weather.Forecast"`,
		"/admin/weather/files/main/weather.proto": "message Forecast {}",
	} {
		if status, _, body := getBody(t, client, baseURL+p); status != http.StatusOK || !strings.Contains(body, want) {
			t.Fatalf("GET %s = %d\n%s", p, status, body)
		}
	}
	if status, _, _ := getBody(t, client, baseURL+"/admin/vault"); status != http.StatusNotFound {
		t.Fatalf("GET private module page = %d, want 404", status)
	}
	for _, p := range []string{"/healthz", "/readyz"} {
		if status, _, body := getBody(t, client, baseURL+p); status != http.StatusOK || strings.Contains(body, "<html") {
			t.Fatalf("GET %s = %d %q", p, status, body)
		}
	}
	if status, ct, _ := getBody(t, client, baseURL+"/api/v1/orgs/nope/members"); status != http.StatusNotFound || !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("GET /api/v1 unknown org = %d %q, want JSON 404", status, ct)
	}
	got, err := modules.GetModules(ctx, connect.NewRequest(&modulev1.GetModulesRequest{ModuleRefs: []*modulev1.ModuleRef{
		{Value: &modulev1.ModuleRef_Name_{Name: &modulev1.ModuleRef_Name{Owner: "admin", Module: "weather"}}},
	}}))
	if err != nil || got.Msg.GetModules()[0].GetName() != "weather" {
		t.Fatalf("Connect GetModules with Web UI mounted: %v, %v", got, err)
	}
	// Unknown Connect procedures stay Connect 404s, not HTML pages.
	resp, err := client.Post(baseURL+"/buf.registry.module.v1.ModuleService/NoSuchMethod", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound || strings.Contains(string(b), "<html") {
		t.Fatalf("unknown Connect procedure = %d %q", resp.StatusCode, b)
	}
}

func TestServeWebUIDisabled(t *testing.T) {
	t.Setenv("PROTOBAY_WEBUI_ENABLED", "false")
	baseURL, client, stop := startServeForWebUI(t, "")
	defer stop()
	status, _, body := getBody(t, client, baseURL+"/")
	if status != http.StatusNotFound || strings.Contains(body, "<html") {
		t.Fatalf("GET / with webui disabled = %d %q", status, body)
	}
}

// TestServeWebUISignIn checks `protobay serve` wires browser sign-in: the
// bootstrap admin token pasted on /login yields a session that can browse a
// private module, with anonymous reads disabled.
func TestServeWebUISignIn(t *testing.T) {
	secret := strings.Repeat("x", 32)
	baseURL, client, stop := startServeForWebUI(t, "auth:\n  allow_anonymous_read: false\nwebui:\n  session_ttl: 1h\n  session_secret: \""+secret+"\"\n")
	defer stop()
	modules := modulev1connect.NewModuleServiceClient(client, baseURL)
	createReq := connect.NewRequest(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{
		{OwnerRef: &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "admin"}}, Name: "vault", Description: "Vault API", Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PRIVATE},
	}})
	createReq.Header().Set("Authorization", "Bearer serve-webui-admin-token")
	if _, err := modules.CreateModules(context.Background(), createReq); err != nil {
		t.Fatalf("CreateModules: %v", err)
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := browser.Get(baseURL + "/admin/vault")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login?next=%2Fadmin%2Fvault" {
		t.Fatalf("anonymous GET /admin/vault = %d %q, want 303 to sign-in", resp.StatusCode, resp.Header.Get("Location"))
	}
	status, _, body := getBody(t, browser, baseURL+"/login?next=%2Fadmin%2Fvault")
	m := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(body)
	if status != http.StatusOK || m == nil || !strings.Contains(body, `name="token"`) {
		t.Fatalf("GET /login = %d\n%s", status, body)
	}
	resp, err = browser.PostForm(baseURL+"/login", url.Values{"csrf_token": {m[1]}, "next": {"/admin/vault"}, "token": {"serve-webui-admin-token"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/admin/vault" {
		t.Fatalf("POST /login = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if c := resp.Header.Get("Set-Cookie"); !strings.Contains(c, "Max-Age=3600") || !strings.Contains(c, "HttpOnly") {
		t.Fatalf("session cookie = %q", resp.Header.Values("Set-Cookie"))
	}
	if status, _, body := getBody(t, browser, baseURL+"/admin/vault"); status != http.StatusOK || !strings.Contains(body, "Vault API") || !strings.Contains(body, "Signed in as") {
		t.Fatalf("signed-in GET /admin/vault = %d\n%s", status, body)
	}
}

// TestServeWebUIOIDCControl checks `protobay serve` wires auth.oidc into the Web
// UI: the SSO control appears on /login only when an issuer is configured.
func TestServeWebUIOIDCControl(t *testing.T) {
	baseURL, client, stop := startServeForWebUI(t, "auth:\n  oidc:\n    issuer: \"http://127.0.0.1:9\"\n    client_id: \"protobay\"\n    client_secret: \"secret\"\n    username_claim: \"preferred_username\"\n")
	defer stop()
	status, _, body := getBody(t, client, baseURL+"/login")
	if status != http.StatusOK || !strings.Contains(body, "Sign in with SSO") || !strings.Contains(body, "/login/oidc/start") {
		t.Fatalf("GET /login with OIDC = %d, SSO control missing\n%s", status, body)
	}

	plainURL, plainClient, plainStop := startServeForWebUI(t, "")
	defer plainStop()
	status, _, body = getBody(t, plainClient, plainURL+"/login")
	if status != http.StatusOK || strings.Contains(body, "Sign in with SSO") {
		t.Fatalf("GET /login without OIDC = %d, unexpected SSO control\n%s", status, body)
	}
}

// TestServeWebUIOAuth2Control checks `protobay serve` wires auth.oauth2 into
// the Web UI: configured providers render sign-in links on /login and absent
// configuration renders none.
func TestServeWebUIOAuth2Control(t *testing.T) {
	baseURL, client, stop := startServeForWebUI(t, "auth:\n  oauth2:\n    - id: \"github\"\n      client_id: \"cid\"\n      client_secret: \"secret\"\n")
	defer stop()
	status, _, body := getBody(t, client, baseURL+"/login")
	if status != http.StatusOK || !strings.Contains(body, "Sign in with GitHub") || !strings.Contains(body, "/login/oauth2/github/start") {
		t.Fatalf("GET /login with OAuth2 = %d, GitHub control missing\n%s", status, body)
	}

	plainURL, plainClient, plainStop := startServeForWebUI(t, "")
	defer plainStop()
	status, _, body = getBody(t, plainClient, plainURL+"/login")
	if status != http.StatusOK || strings.Contains(body, "/login/oauth2/") {
		t.Fatalf("GET /login without OAuth2 = %d, unexpected OAuth2 control\n%s", status, body)
	}
}

// TestServeDeviceFlowWithWebUIOAuth2AndSession exercises the full single-callback
// OAuth2 + Web UI session device-login flow wired in `protobay serve`:
//  1. Device registers & starts authorization.
//  2. Signed-out GET /oauth2/device/verify?user_code=... renders "Sign in with FakeHub"
//     pointing to /login/oauth2/fakehub/start?next=<escaped verify URL>.
//  3. Clicking it runs the Web UI OAuth2 flow via the single /login/oauth2/fakehub/callback
//     endpoint and redirects back to /oauth2/device/verify?user_code=... with a session cookie.
//  4. Signed-in GET /oauth2/device/verify?user_code=... shows "Signed in as" + CSRF-protected
//     "Approve device login" form; POST approves and /oauth2/device/token mints a working CLI token.
func TestServeDeviceFlowWithWebUIOAuth2AndSession(t *testing.T) {
	idpMux := http.NewServeMux()
	idpMux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.PostForm.Get("code") != "fake-code" {
			http.Error(w, "bad code", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "fake-access-token", "token_type": "Bearer"})
	})
	idpMux.HandleFunc("GET /user", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fake-access-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"login": "octocat", "id": 42})
	})
	idp := httptest.NewServer(idpMux)
	t.Cleanup(idp.Close)

	extraYAML := fmt.Sprintf(`auth:
  oauth2:
    - id: "fakehub"
      name: "FakeHub"
      client_id: "cid"
      client_secret: "secret"
      authorization_endpoint: %q
      token_endpoint: %q
      userinfo_endpoint: %q
      scopes: ["read:user"]
      username_claim: "login"
      subject_claim: "id"
      auto_create_users: true
`, idp.URL+"/authorize", idp.URL+"/token", idp.URL+"/user")

	baseURL, client, stop := startServeForWebUI(t, extraYAML)
	defer stop()

	// 1. Register device & start authorization.
	regResp, err := client.Post(baseURL+"/oauth2/device/registration", "application/json", strings.NewReader(`{"client_name":"buf-oauth2-test"}`))
	if err != nil {
		t.Fatal(err)
	}
	var reg struct {
		ClientID string `json:"client_id"`
	}
	if err := json.NewDecoder(regResp.Body).Decode(&reg); err != nil {
		t.Fatal(err)
	}
	_ = regResp.Body.Close()

	authResp, err := client.PostForm(baseURL+"/oauth2/device/authorization", url.Values{"client_id": {reg.ClientID}})
	if err != nil {
		t.Fatal(err)
	}
	var da struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
	}
	if err := json.NewDecoder(authResp.Body).Decode(&da); err != nil {
		t.Fatal(err)
	}
	_ = authResp.Body.Close()

	// 2. Signed-out browser visits /oauth2/device/verify?user_code=...
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	verifyPath := "/oauth2/device/verify?user_code=" + da.UserCode
	status, _, body := getBody(t, browser, baseURL+verifyPath)
	wantStartHref := "/login/oauth2/fakehub/start?next=" + url.QueryEscape(verifyPath)
	if status != http.StatusOK || !strings.Contains(body, "Sign in with FakeHub") || !strings.Contains(body, `href="`+wantStartHref+`"`) {
		t.Fatalf("signed-out GET verify = %d, missing OAuth2 link %q:\n%s", status, wantStartHref, body)
	}

	// 3. Start Web UI OAuth2 flow -> redirects to fake provider with signed state.
	startResp, err := browser.Get(baseURL + wantStartHref)
	if err != nil {
		t.Fatal(err)
	}
	_ = startResp.Body.Close()
	if startResp.StatusCode != http.StatusFound {
		t.Fatalf("GET oauth2 start = %d, want 302", startResp.StatusCode)
	}
	idpAuthURL, err := url.Parse(startResp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state := idpAuthURL.Query().Get("state")
	if state == "" {
		t.Fatalf("missing state in %q", startResp.Header.Get("Location"))
	}
	// Verify the single Web UI callback URL is used (not a second device callback).
	if gotRedir := idpAuthURL.Query().Get("redirect_uri"); !strings.HasSuffix(gotRedir, "/login/oauth2/fakehub/callback") {
		t.Fatalf("redirect_uri = %q, want Web UI callback", gotRedir)
	}

	// Complete Web UI OAuth2 callback -> redirects back to /oauth2/device/verify?user_code=...
	cbResp, err := browser.Get(baseURL + "/login/oauth2/fakehub/callback?code=fake-code&state=" + url.QueryEscape(state))
	if err != nil {
		t.Fatal(err)
	}
	_ = cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusSeeOther || cbResp.Header.Get("Location") != verifyPath {
		t.Fatalf("oauth2 callback = %d Location=%q, want 303 %q", cbResp.StatusCode, cbResp.Header.Get("Location"), verifyPath)
	}

	// 4. Signed-in browser visits /oauth2/device/verify?user_code=... -> sees session approval form.
	status, _, body = getBody(t, browser, baseURL+verifyPath)
	csrfMatch := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(body)
	if status != http.StatusOK || csrfMatch == nil || !strings.Contains(body, "Signed in as <strong>octocat</strong>") || !strings.Contains(body, "Approve device login") {
		t.Fatalf("signed-in GET verify = %d:\n%s", status, body)
	}

	// Approve device login via active Web UI session.
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/oauth2/device/verify", strings.NewReader(url.Values{
		"auth_mode":  {"session"},
		"csrf_token": {csrfMatch[1]},
		"user_code":  {da.UserCode},
		"action":     {"approve"},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	approveResp, err := browser.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	approveBytes, _ := io.ReadAll(approveResp.Body)
	_ = approveResp.Body.Close()
	if approveResp.StatusCode != http.StatusOK || !strings.Contains(string(approveBytes), "Device Authorized") {
		t.Fatalf("POST verify session approve = %d:\n%s", approveResp.StatusCode, approveBytes)
	}

	// 5. Device polls /oauth2/device/token and uses minted token against ConnectRPC API.
	tokResp, err := client.PostForm(baseURL+"/oauth2/device/token", url.Values{
		"client_id":   {reg.ClientID},
		"device_code": {da.DeviceCode},
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(tokResp.Body).Decode(&tok); err != nil {
		t.Fatal(err)
	}
	_ = tokResp.Body.Close()
	if !strings.HasPrefix(tok.AccessToken, "protobay_") {
		t.Fatalf("device token = %q, want protobay_ prefix", tok.AccessToken)
	}

	modules := modulev1connect.NewModuleServiceClient(client, baseURL)
	createReq := connect.NewRequest(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{
		{OwnerRef: &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "octocat"}}, Name: "hello", Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC},
	}})
	createReq.Header().Set("Authorization", "Bearer "+tok.AccessToken)
	if _, err := modules.CreateModules(context.Background(), createReq); err != nil {
		t.Fatalf("CreateModules with device-flow token for octocat: %v", err)
	}
}

// TestServeWebUITokensSelfService exercises `/settings/tokens` end-to-end
// against `protobay serve`: sign in, create a token, use it on ConnectRPC,
// revoke it, and confirm ConnectRPC immediately rejects it.
func TestServeWebUITokensSelfService(t *testing.T) {
	baseURL, client, stop := startServeForWebUI(t, "")
	defer stop()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// Anonymous GET /settings/tokens redirects 303 to /login.
	unauthResp, err := browser.Get(baseURL + "/settings/tokens")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusSeeOther || unauthResp.Header.Get("Location") != "/login?next=%2Fsettings%2Ftokens" {
		t.Fatalf("anonymous GET /settings/tokens = %d %q", unauthResp.StatusCode, unauthResp.Header.Get("Location"))
	}

	// Sign in via /login using bootstrap admin token.
	status, _, loginBody := getBody(t, browser, baseURL+"/login?next=%2Fsettings%2Ftokens")
	loginCSRF := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(loginBody)
	if status != http.StatusOK || loginCSRF == nil {
		t.Fatalf("GET /login = %d\n%s", status, loginBody)
	}
	loginResp, err := browser.PostForm(baseURL+"/login", url.Values{
		"csrf_token": {loginCSRF[1]},
		"next":       {"/settings/tokens"},
		"token":      {"serve-webui-admin-token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusSeeOther || loginResp.Header.Get("Location") != "/settings/tokens" {
		t.Fatalf("POST /login = %d %q", loginResp.StatusCode, loginResp.Header.Get("Location"))
	}

	// GET /settings/tokens shows Tokens nav link and create form.
	getTokResp, err := browser.Get(baseURL + "/settings/tokens")
	if err != nil {
		t.Fatal(err)
	}
	tokPageBytes, _ := io.ReadAll(getTokResp.Body)
	_ = getTokResp.Body.Close()
	tokPage := string(tokPageBytes)
	if getTokResp.StatusCode != http.StatusOK || getTokResp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("GET /settings/tokens = %d cc=%q", getTokResp.StatusCode, getTokResp.Header.Get("Cache-Control"))
	}
	if !strings.Contains(tokPage, `href="/settings/tokens">Tokens</a>`) {
		t.Fatalf("missing Tokens nav link:\n%s", tokPage)
	}
	tokCSRF := regexp.MustCompile(`action="/settings/tokens"[^>]*>\s*<input type="hidden" name="csrf_token" value="([^"]+)"`).FindStringSubmatch(tokPage)
	if tokCSRF == nil {
		t.Fatalf("missing /settings/tokens csrf_token:\n%s", tokPage)
	}

	// Create token via POST /settings/tokens.
	createReq, _ := http.NewRequest(http.MethodPost, baseURL+"/settings/tokens", strings.NewReader(url.Values{
		"csrf_token": {tokCSRF[1]},
		"note":       {"serve-e2e"},
		"expires":    {"24h"},
	}.Encode()))
	createReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	createReq.Header.Set("Sec-Fetch-Site", "same-origin")
	createResp, err := browser.Do(createReq)
	if err != nil {
		t.Fatal(err)
	}
	createBytes, _ := io.ReadAll(createResp.Body)
	_ = createResp.Body.Close()
	createBody := string(createBytes)
	if createResp.StatusCode != http.StatusOK || createResp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("POST /settings/tokens = %d cc=%q\n%s", createResp.StatusCode, createResp.Header.Get("Cache-Control"), createBody)
	}
	rawTok := regexp.MustCompile(`protobay_[A-Za-z0-9_-]{43}`).FindString(createBody)
	if rawTok == "" {
		t.Fatalf("POST /settings/tokens did not render raw token:\n%s", createBody)
	}
	wantEscapedCmd := "echo &#39;" + rawTok + "&#39; | buf registry login bsr.test --token-stdin"
	if !strings.Contains(createBody, wantEscapedCmd) {
		t.Fatalf("POST /settings/tokens missing buf login command:\n%s", createBody)
	}
	tokenIDMatch := regexp.MustCompile(`name="token_id" value="([^"]+)"`).FindStringSubmatch(createBody)
	if tokenIDMatch == nil {
		t.Fatalf("missing revoke token_id:\n%s", createBody)
	}

	// Minted token works against ConnectRPC API.
	modules := modulev1connect.NewModuleServiceClient(client, baseURL)
	rpcReq := connect.NewRequest(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{
		{OwnerRef: &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "admin"}}, Name: "selfservice", Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC},
	}})
	rpcReq.Header().Set("Authorization", "Bearer "+rawTok)
	if _, err := modules.CreateModules(context.Background(), rpcReq); err != nil {
		t.Fatalf("CreateModules with self-service token: %v", err)
	}

	// Revoke token via POST /settings/tokens/revoke -> 303 /settings/tokens.
	revReq, _ := http.NewRequest(http.MethodPost, baseURL+"/settings/tokens/revoke", strings.NewReader(url.Values{
		"csrf_token": {tokCSRF[1]},
		"token_id":   {tokenIDMatch[1]},
	}.Encode()))
	revReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revReq.Header.Set("Sec-Fetch-Site", "same-origin")
	revResp, err := browser.Do(revReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = revResp.Body.Close()
	if revResp.StatusCode != http.StatusSeeOther || revResp.Header.Get("Location") != "/settings/tokens" {
		t.Fatalf("POST /settings/tokens/revoke = %d %q", revResp.StatusCode, revResp.Header.Get("Location"))
	}

	// Revoked token is immediately rejected by ConnectRPC.
	rpcReq2 := connect.NewRequest(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{
		{OwnerRef: &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "admin"}}, Name: "after-revoke", Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC},
	}})
	rpcReq2.Header().Set("Authorization", "Bearer "+rawTok)
	if _, err := modules.CreateModules(context.Background(), rpcReq2); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("CreateModules with revoked token err = %v, want CodeUnauthenticated", err)
	}
}

// TestServeDisablePasswordLoginWiring checks `auth.disable_password_login: true`
// is wired through `protobay serve` to both /login and /oauth2/device/verify.
func TestServeDisablePasswordLoginWiring(t *testing.T) {
	baseURL, client, stop := startServeForWebUI(t, "auth:\n  disable_password_login: true\n  oauth2:\n    - id: \"github\"\n      client_id: \"cid\"\n      client_secret: \"secret\"\n")
	defer stop()

	// GET /login hides password form and shows GitHub button.
	status, _, body := getBody(t, client, baseURL+"/login")
	if status != http.StatusOK || !strings.Contains(body, "Sign in with GitHub") || strings.Contains(body, `name="password"`) {
		t.Fatalf("GET /login = %d\n%s", status, body)
	}

	// POST /login rejects password login with 403.
	resp, err := client.PostForm(baseURL+"/login", url.Values{"username": {"admin"}, "password": {"anything"}})
	if err != nil {
		t.Fatal(err)
	}
	postBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(postBody), "password sign-in is disabled") {
		t.Fatalf("POST /login = %d\n%s", resp.StatusCode, postBody)
	}

	// GET /oauth2/device/verify hides password form and shows GitHub button.
	vStatus, _, vBody := getBody(t, client, baseURL+"/oauth2/device/verify")
	if vStatus != http.StatusOK || !strings.Contains(vBody, "Sign in with GitHub") || strings.Contains(vBody, `name="password"`) {
		t.Fatalf("GET /oauth2/device/verify = %d\n%s", vStatus, vBody)
	}

	// POST /oauth2/device/verify rejects password submission with 403.
	vResp, err := client.PostForm(baseURL+"/oauth2/device/verify", url.Values{
		"user_code": {"AAAA-BBBB"},
		"username":  {"admin"},
		"password":  {"anything"},
		"action":    {"approve"},
	})
	if err != nil {
		t.Fatal(err)
	}
	vPostBody, _ := io.ReadAll(vResp.Body)
	_ = vResp.Body.Close()
	if vResp.StatusCode != http.StatusForbidden || !strings.Contains(string(vPostBody), "password sign-in is disabled") {
		t.Fatalf("POST /oauth2/device/verify = %d\n%s", vResp.StatusCode, vPostBody)
	}
}
