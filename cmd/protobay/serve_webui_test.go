package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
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
