//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	devicePassword  = "correct horse battery staple"
	deviceGrantType = "urn:ietf:params:oauth:grant-type:device_code"
)

// userCodePattern matches a displayed device-flow user code (XXXX-XXXX).
var userCodePattern = regexp.MustCompile(`\b[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}\b`)

// deviceAuthorization is the /oauth2/device/authorization response.
type deviceAuthorization struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int64  `json:"expires_in"`
	Interval                int64  `json:"interval"`
}

// TestDeviceFlowHTTP drives the OAuth2 device flow over raw HTTP the way buf
// does (registration -> authorization -> token polling), approves it through
// the local-password verify page, and uses the issued token with real buf.
func TestDeviceFlowHTTP(t *testing.T) {
	h := newHarness(t)
	setPassword(t, h, "acme")

	resp := h.httpDo(t, http.MethodPost, "/oauth2/device/registration", "", "application/json", []byte(`{"client_name":"e2e-http"}`))
	var reg struct {
		ClientID         string `json:"client_id"`
		ClientIDIssuedAt int64  `json:"client_id_issued_at"`
	}
	decodeOAuthJSON(t, resp, http.StatusOK, &reg)
	if !strings.HasPrefix(reg.ClientID, "protobay-") || reg.ClientIDIssuedAt == 0 {
		t.Fatalf("registration response = %+v", reg)
	}

	form := url.Values{"client_id": {reg.ClientID}}
	resp = h.httpDo(t, http.MethodPost, "/oauth2/device/authorization", "", "application/x-www-form-urlencoded", []byte(form.Encode()))
	var da deviceAuthorization
	decodeOAuthJSON(t, resp, http.StatusOK, &da)
	if !userCodePattern.MatchString(da.UserCode) || da.DeviceCode == "" {
		t.Fatalf("authorization response = %+v", da)
	}
	if da.VerificationURI != h.baseURL+"/oauth2/device/verify" ||
		da.VerificationURIComplete != da.VerificationURI+"?user_code="+da.UserCode {
		t.Fatalf("verification URIs = %q / %q", da.VerificationURI, da.VerificationURIComplete)
	}
	if da.Interval != 1 || da.ExpiresIn != 600 {
		t.Fatalf("interval/expires_in = %d/%d, want 1/600", da.Interval, da.ExpiresIn)
	}

	tokenForm := url.Values{"client_id": {reg.ClientID}, "device_code": {da.DeviceCode}, "grant_type": {deviceGrantType}}
	pollToken := func() httpResponse {
		return h.httpDo(t, http.MethodPost, "/oauth2/device/token", "", "application/x-www-form-urlencoded", []byte(tokenForm.Encode()))
	}
	assertOAuthError(t, pollToken(), "authorization_pending")
	assertOAuthError(t, pollToken(), "slow_down")

	resp = h.httpDo(t, http.MethodGet, "/oauth2/device/verify?user_code="+da.UserCode, "", "", nil)
	if resp.status != http.StatusOK || !strings.Contains(string(resp.body), da.UserCode) || !strings.Contains(string(resp.body), "e2e-http") {
		t.Fatalf("GET verify = %d, want page with code and client name:\n%s", resp.status, resp.body)
	}
	if got := resp.header.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("verify X-Frame-Options = %q, want DENY", got)
	}

	resp = postVerify(t, h, da.UserCode, "acme", "wrong password", "approve")
	if resp.status != http.StatusUnauthorized || !strings.Contains(string(resp.body), "invalid username or password") {
		t.Fatalf("verify with a wrong password = %d:\n%s", resp.status, resp.body)
	}
	time.Sleep(1100 * time.Millisecond)
	assertOAuthError(t, pollToken(), "authorization_pending")

	resp = postVerify(t, h, da.UserCode, "acme", devicePassword, "approve")
	if resp.status != http.StatusOK || !strings.Contains(string(resp.body), "Device Authorized") {
		t.Fatalf("verify approve = %d:\n%s", resp.status, resp.body)
	}

	time.Sleep(1100 * time.Millisecond)
	var tok struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	decodeOAuthJSON(t, pollToken(), http.StatusOK, &tok)
	if !strings.HasPrefix(tok.AccessToken, "protobay_") || tok.TokenType != "Bearer" || tok.ExpiresIn != int64((2160*time.Hour)/time.Second) {
		t.Fatalf("token response = %+v", tok)
	}
	assertOAuthError(t, pollToken(), "invalid_grant")

	p := h.newProfile(t, "device-http")
	p.extraEnv = []string{"BUF_TOKEN=" + tok.AccessToken}
	res := p.mustRun(t, p.home, "registry", "whoami", h.host)
	if !strings.Contains(res.stdout, "acme") {
		t.Fatalf("whoami with the device-flow token does not mention acme: %s", res)
	}
	if listed := h.protobay(t, "token", "list", "--user", "acme"); !strings.Contains(listed, "\tdevice login: e2e-http\t") {
		t.Fatalf("token list lacks the device-login token:\n%s", listed)
	}

	t.Run("deny", func(t *testing.T) {
		resp := h.httpDo(t, http.MethodPost, "/oauth2/device/authorization", "", "application/json", []byte(`{"client_id":"`+reg.ClientID+`"}`))
		var da deviceAuthorization
		decodeOAuthJSON(t, resp, http.StatusOK, &da)
		resp = postVerify(t, h, da.UserCode, "acme", devicePassword, "deny")
		if resp.status != http.StatusOK || !strings.Contains(string(resp.body), "Authorization Denied") {
			t.Fatalf("verify deny = %d:\n%s", resp.status, resp.body)
		}
		body, _ := json.Marshal(map[string]string{"client_id": reg.ClientID, "device_code": da.DeviceCode, "grant_type": deviceGrantType})
		assertOAuthError(t, h.httpDo(t, http.MethodPost, "/oauth2/device/token", "", "application/json", body), "access_denied")
	})
}

// TestBufRegistryLogin runs the real `buf registry login <host>` device flow:
// buf registers a client, requests a device authorization, opens the
// verification URL in a browser and polls the token endpoint. buf insists on
// launching a browser (xdg-open & co. on Linux), so the profile's PATH starts
// with a fake xdg-open that records the URL; the test then approves the user
// code from that URL through the verify page and expects buf to write the
// issued token to the profile's netrc.
func TestBufRegistryLogin(t *testing.T) {
	h := newHarness(t)
	setPassword(t, h, "acme")
	p := h.newProfile(t, "device-login")

	browserDir := filepath.Join(p.home, "fake-browser")
	urlFile := filepath.Join(browserDir, "opened-url")
	writeFile(t, browserDir, "xdg-open", "#!/bin/sh\nprintf '%s\\n' \"$1\" >> '"+urlFile+"'\n")
	if err := os.Chmod(filepath.Join(browserDir, "xdg-open"), 0o755); err != nil {
		t.Fatal(err)
	}
	env := p.env()
	for i, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			env[i] = "PATH=" + browserDir + string(os.PathListSeparator) + strings.TrimPrefix(kv, "PATH=")
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, h.bufBin, "registry", "login", h.host)
	cmd.Dir = p.home
	cmd.Env = env
	out := &lockedBuffer{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start buf registry login: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	var openedURL string
	for openedURL == "" {
		select {
		case err := <-done:
			t.Fatalf("buf registry login exited before opening the verification URL (err=%v):\n%s", err, out.String())
		case <-time.After(100 * time.Millisecond):
			if data, err := os.ReadFile(urlFile); err == nil {
				openedURL = strings.TrimSpace(string(data))
			}
		}
	}
	t.Logf("buf opened %s; output so far:\n%s", openedURL, out.String())
	if !strings.HasPrefix(openedURL, h.baseURL+"/oauth2/device/verify?user_code=") {
		t.Fatalf("buf opened %q, want the server's verification_uri_complete", openedURL)
	}
	userCode := userCodePattern.FindString(openedURL)
	if userCode == "" {
		t.Fatalf("no user code in opened URL %q", openedURL)
	}
	if !strings.Contains(out.String(), openedURL) {
		t.Fatalf("buf output does not show the verification URL %s:\n%s", openedURL, out.String())
	}

	resp := postVerify(t, h, userCode, "acme", devicePassword, "approve")
	if resp.status != http.StatusOK || !strings.Contains(string(resp.body), "Device Authorized") {
		t.Fatalf("verify approve = %d:\n%s", resp.status, resp.body)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("buf registry login failed: %v\n%s", err, out.String())
		}
	case <-ctx.Done():
		t.Fatalf("buf registry login did not finish after approval:\n%s", out.String())
	}
	t.Logf("buf registry login output:\n%s", out.String())
	if !strings.Contains(out.String(), "Logged in as acme.") {
		t.Fatalf("buf registry login did not report the acme login:\n%s", out.String())
	}

	netrc := readFile(t, p.home, ".netrc")
	if !strings.Contains(netrc, "machine "+h.host+"\n") || !strings.Contains(netrc, "login acme\n") ||
		!strings.Contains(netrc, "password protobay_") {
		t.Fatalf("netrc lacks the device-login credentials for %s:\n%s", h.host, netrc)
	}
	res := p.mustRun(t, p.home, "registry", "whoami", h.host)
	if !strings.Contains(res.stdout, "acme") {
		t.Fatalf("whoami after device login does not mention acme: %s", res)
	}
	if listed := h.protobay(t, "token", "list", "--user", "acme"); !strings.Contains(listed, "\tdevice login: ") {
		t.Fatalf("token list lacks the device-login token:\n%s", listed)
	}
}

// setPassword runs `protobay user set-password <user> --password-stdin`.
func setPassword(t *testing.T, h *harness, username string) {
	t.Helper()
	res := h.runProtobay(t, devicePassword+"\n", "user", "set-password", username, "--password-stdin")
	if res.err != nil || strings.TrimSpace(res.stdout) != "updated password for user "+username {
		t.Fatalf("set-password: %s", res)
	}
}

// postVerify submits the device verify form with a local password.
func postVerify(t *testing.T, h *harness, userCode, username, password, action string) httpResponse {
	t.Helper()
	form := url.Values{"user_code": {userCode}, "username": {username}, "password": {password}, "action": {action}}
	return h.httpDo(t, http.MethodPost, "/oauth2/device/verify", "", "application/x-www-form-urlencoded", []byte(form.Encode()))
}

// decodeOAuthJSON checks the status and no-store caching of an OAuth2 JSON
// response and decodes it into v.
func decodeOAuthJSON(t *testing.T, resp httpResponse, status int, v any) {
	t.Helper()
	if resp.status != status {
		t.Fatalf("status = %d, want %d: %s", resp.status, status, resp.body)
	}
	if got := resp.header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if err := json.NewDecoder(bytes.NewReader(resp.body)).Decode(v); err != nil {
		t.Fatalf("decode %s: %v", resp.body, err)
	}
}

// assertOAuthError checks an RFC 8628 token-endpoint error response.
func assertOAuthError(t *testing.T, resp httpResponse, code string) {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	decodeOAuthJSON(t, resp, http.StatusBadRequest, &body)
	if body.Error != code {
		t.Fatalf("token error = %q, want %q: %s", body.Error, code, resp.body)
	}
}
