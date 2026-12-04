package webui

import (
	"context"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/config"
	"github.com/TabbyML/protobay/internal/digest"
	"github.com/TabbyML/protobay/internal/loginthrottle"
	"github.com/TabbyML/protobay/internal/registry"
	"github.com/TabbyML/protobay/internal/storage"
)

const (
	alicePassword      = "correct horse battery staple"
	testBootstrapToken = "protobay_test_bootstrap_admin_token"
)

// testPasswordHash returns a deviceflow-compatible PBKDF2-SHA256 hash with few
// iterations, keeping password tests fast under -race.
func testPasswordHash(t *testing.T, password string) string {
	t.Helper()
	salt := []byte("0123456789abcdef")
	key, err := pbkdf2.Key(sha256.New, password, salt, 1000, 32)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("pbkdf2-sha256$1000$%s$%s", base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
}

// browser is an HTTP client with a cookie jar that does not follow redirects.
type browser struct {
	base   string
	client *http.Client
}

func newBrowser(t *testing.T, base string) *browser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &browser{base: base, client: &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (b *browser) do(t *testing.T, req *http.Request, headers []string) response {
	t.Helper()
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := b.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response{status: resp.StatusCode, header: resp.Header, body: string(body)}
}

func (b *browser) get(t *testing.T, path string, headers ...string) response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, b.base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	return b.do(t, req, headers)
}

func (b *browser) post(t *testing.T, path string, form url.Values, headers ...string) response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, b.base+path, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return b.do(t, req, headers)
}

// cookie returns the jar's value of the named cookie ("" if unset).
func (b *browser) cookie(t *testing.T, name string) string {
	t.Helper()
	u, err := url.Parse(b.base)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range b.client.Jar.Cookies(u) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

var csrfField = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

// csrfToken extracts the first CSRF token field of a page.
func csrfToken(t *testing.T, r response) string {
	t.Helper()
	m := csrfField.FindStringSubmatch(r.body)
	if m == nil {
		t.Fatalf("page has no csrf_token field:\n%s", r.body)
	}
	return m[1]
}

// forgedCSRF returns a CSRF token guaranteed to differ from tok. CSRF tokens are
// unpadded base64url, so blindly overwriting the first character can reproduce
// the original token (e.g. "x"+"xyz"[1:] == "xyz"), intermittently letting a
// forged token pass validation. Picking a different replacement when tok already
// starts with the chosen character keeps the result distinct.
func forgedCSRF(tok string) string {
	first := byte('x')
	if tok[0] == first {
		first = 'y'
	}
	return string(first) + tok[1:]
}

// loginForm loads /login and returns its CSRF token.
func (b *browser) loginForm(t *testing.T) string {
	t.Helper()
	r := b.get(t, "/login")
	wantPage(t, r, "/login", http.StatusOK, `action="/login"`)
	return csrfToken(t, r)
}

// signIn submits the sign-in form with the given field pairs and requires success.
func (b *browser) signIn(t *testing.T, next string, fields ...string) response {
	t.Helper()
	form := url.Values{"csrf_token": {b.loginForm(t)}, "next": {next}}
	for i := 0; i+1 < len(fields); i += 2 {
		form.Set(fields[i], fields[i+1])
	}
	r := b.post(t, "/login", form, "Sec-Fetch-Site", "same-origin")
	if r.status != http.StatusSeeOther || b.cookie(t, sessionCookieName) == "" {
		t.Fatalf("sign-in = %d (session cookie %q)\n%s", r.status, b.cookie(t, sessionCookieName), r.body)
	}
	return r
}

// setCookieHeader returns the Set-Cookie header for name.
func setCookieHeader(r response, name string) string {
	for _, v := range r.header.Values("Set-Cookie") {
		if strings.HasPrefix(v, name+"=") {
			return v
		}
	}
	return ""
}

var privatePaths = []string{
	"/acme/secret",
	"/acme/secret/commits",
	"/acme/secret/labels",
	"/acme/secret/labels/main",
	"/acme/secret/files/main",
	"/acme/secret/files/main/acme/secret/v1/secret.proto",
	"/acme/secret/files/main/acme/secret/v1/secret.proto?raw=1",
	"/acme/secret/deps/main",
	"/acme/secret/docs/main",
}

func TestLoginPage(t *testing.T) {
	env := newTestEnv(t)
	r := newBrowser(t, env.server.URL).get(t, "/login?next=%2Facme%2Fweather")
	wantPage(t, r, "/login", http.StatusOK, `name="username"`, `name="password"`, `name="token"`, `name="next" value="/acme/weather"`, `<a class="button primary nav-signin" href="/login">Sign in</a>`)
	wantAbsent(t, r, "/login", "protobay user set-password")
	if cc := r.header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	if csp := r.header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "form-action 'self'") {
		t.Errorf("CSP = %q", csp)
	}
	c := setCookieHeader(r, loginCSRFCookieName)
	for _, attr := range []string{"Path=/", "HttpOnly", "SameSite=Lax"} {
		if !strings.Contains(c, attr) {
			t.Errorf("login CSRF cookie %q lacks %s", c, attr)
		}
	}
	if strings.Contains(c, "Secure") {
		t.Errorf("login CSRF cookie %q is Secure on plain HTTP", c)
	}
	// An unsafe next falls back to "/".
	for _, next := range []string{"https://evil.example/", "//evil.example/", `/\evil.example`, "javascript:alert(1)"} {
		r := newBrowser(t, env.server.URL).get(t, "/login?next="+url.QueryEscape(next))
		wantPage(t, r, "/login", http.StatusOK, `name="next" value="/"`)
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "/",
		"/":                      "/",
		"/acme/weather?raw=1":    "/acme/weather?raw=1",
		"acme":                   "/",
		"//evil.example/x":       "/",
		"/\\evil.example":        "/",
		"https://evil.example/x": "/",
		"/a\r\nSet-Cookie: x=1":  "/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestPasswordSignInBrowsesPrivateModule covers the owner path: password
// sign-in, the session cookie attributes, listings with the private badge and
// every module tab of a private module.
func TestPasswordSignInBrowsesPrivateModule(t *testing.T) {
	env := newTestEnv(t)
	alice := newBrowser(t, env.server.URL)
	r := alice.signIn(t, "/acme", "username", "alice", "password", alicePassword)
	if loc := r.header.Get("Location"); loc != "/acme" {
		t.Fatalf("sign-in Location = %q, want /acme", loc)
	}
	c := setCookieHeader(r, sessionCookieName)
	for _, attr := range []string{"Path=/", "HttpOnly", "SameSite=Lax", fmt.Sprintf("Max-Age=%d", int(defaultSessionTTL/time.Second))} {
		if !strings.Contains(c, attr) {
			t.Errorf("session cookie %q lacks %s", c, attr)
		}
	}
	if strings.Contains(c, "Secure") || strings.Contains(c, alicePassword) {
		t.Errorf("session cookie %q", c)
	}
	if !strings.Contains(setCookieHeader(r, loginCSRFCookieName), "Max-Age=0") {
		t.Errorf("sign-in does not clear the login CSRF cookie: %q", r.header.Values("Set-Cookie"))
	}

	for _, p := range []string{"/", "/acme"} {
		r := alice.get(t, p)
		wantPage(t, r, p, http.StatusOK, `href="/acme/secret"`, `<span class="badge private">private</span>`, `<details class="user-menu">`, `<strong id="viewer-name">alice</strong>`, `href="/alice">Profile</a>`, `href="/settings/tokens">Tokens</a>`, `action="/logout"`)
		if r.header.Get("Cache-Control") != "no-store" {
			t.Errorf("GET %s signed in: Cache-Control = %q, want no-store", p, r.header.Get("Cache-Control"))
		}
	}
	want := map[string]string{
		"/acme/secret":                                        "Hidden module",
		"/acme/secret/commits":                                "alice",
		"/acme/secret/labels":                                 "main",
		"/acme/secret/labels/main":                            "main",
		"/acme/secret/files/main":                             "secret.proto",
		"/acme/secret/deps/main":                              "0 direct, 0 total",
		"/acme/secret/docs/main":                              "TOPSECRET payload.",
		"/acme/secret/files/main/acme/secret/v1/secret.proto": "message Classified",
	}
	for p, s := range want {
		r := alice.get(t, p)
		wantPage(t, r, p, http.StatusOK, s, `<span class="badge private">private</span>`)
		if r.header.Get("Cache-Control") != "no-store" {
			t.Errorf("GET %s: Cache-Control = %q, want no-store", p, r.header.Get("Cache-Control"))
		}
	}
	raw := alice.get(t, "/acme/secret/files/main/acme/secret/v1/secret.proto?raw=1")
	if raw.status != http.StatusOK || raw.body != secretProto || raw.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("raw private file = %d cache=%q\n%s", raw.status, raw.header.Get("Cache-Control"), raw.body)
	}
}

// TestTokenSignIn signs in with a minted protobay_ token (org member and admin) and
// with the bootstrap admin token; the raw token never appears in a cookie.
func TestTokenSignIn(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	bobTok, _, err := auth.CreateToken(ctx, env.meta, "bob", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for name, tok := range map[string]string{"bob": bobTok, "admin": env.adminTok, "bootstrap": testBootstrapToken} {
		b := newBrowser(t, env.server.URL)
		r := b.signIn(t, "/", "token", tok)
		if strings.Contains(strings.Join(r.header.Values("Set-Cookie"), "\n"), tok) || strings.Contains(b.cookie(t, sessionCookieName), tok) {
			t.Fatalf("%s: raw token stored in a cookie", name)
		}
		user := name
		if name == "bootstrap" {
			user = "admin"
		}
		wantPage(t, b.get(t, "/"), "/", http.StatusOK, "acme/secret", `id="viewer-name">`+user+`<`)
		wantPage(t, b.get(t, "/acme/secret/docs/main"), "docs", http.StatusOK, "TOPSECRET payload.")
	}
}

// TestSignedInNonMemberGets404 checks a signed-in user outside the owning org
// gets the anonymous 404 page byte for byte and no listing entries.
func TestSignedInNonMemberGets404(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	if _, err := auth.CreateUser(ctx, env.meta, "carol", false); err != nil {
		t.Fatal(err)
	}
	carolTok, _, err := auth.CreateToken(ctx, env.meta, "carol", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	carol := newBrowser(t, env.server.URL)
	carol.signIn(t, "/", "token", carolTok)
	anonMissing := env.get(t, "/acme/nonexistent")
	if r := carol.get(t, "/acme/nonexistent"); r.status != http.StatusNotFound || r.body != anonMissing.body {
		t.Fatalf("signed-in 404 differs from anonymous 404:\n%s\n---\n%s", r.body, anonMissing.body)
	}
	for _, p := range privatePaths {
		for _, hdr := range [][]string{nil, {"Authorization", "Bearer " + env.adminTok}} {
			r := carol.get(t, p, hdr...)
			if r.status != http.StatusNotFound || r.body != anonMissing.body {
				t.Fatalf("GET %s as carol (headers %v) = %d; body identical to anonymous 404: %v", p, hdr, r.status, r.body == anonMissing.body)
			}
		}
	}
	for _, p := range []string{"/", "/acme"} {
		r := carol.get(t, p)
		wantPage(t, r, p, http.StatusOK, `id="viewer-name">carol<`, "acme/weather")
		wantAbsent(t, r, p, "acme/secret", "Hidden module")
	}
}

func TestSignInRejectsBadCredentials(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	if _, err := auth.CreateUser(ctx, env.meta, "nopass", false); err != nil {
		t.Fatal(err)
	}
	for name, fields := range map[string][]string{
		"wrong password":    {"username", "alice", "password", "wrong password!"},
		"unknown user":      {"username", "nobody", "password", alicePassword},
		"no password set":   {"username", "nopass", "password", alicePassword},
		"empty":             {},
		"invalid token":     {"token", "protobay_not_a_real_token"},
		"password as token": {"token", alicePassword},
	} {
		b := newBrowser(t, env.server.URL)
		form := url.Values{"csrf_token": {b.loginForm(t)}, "next": {"/acme/secret"}}
		for i := 0; i+1 < len(fields); i += 2 {
			form.Set(fields[i], fields[i+1])
		}
		r := b.post(t, "/login", form)
		wantPage(t, r, name, http.StatusUnauthorized, msgInvalidCredentials, `name="next" value="/acme/secret"`)
		wantAbsent(t, r, name, alicePassword, "protobay_not_a_real_token")
		if setCookieHeader(r, sessionCookieName) != "" || b.cookie(t, sessionCookieName) != "" {
			t.Fatalf("%s: session cookie issued", name)
		}
		if r := b.get(t, "/acme/secret"); r.status != http.StatusNotFound {
			t.Fatalf("%s: private module = %d after failed sign-in", name, r.status)
		}
	}
}

func TestSignInDeactivatedUserRejected(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	alice := newBrowser(t, env.server.URL)
	alice.signIn(t, "/", "username", "alice", "password", alicePassword)
	u, err := env.meta.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	u.Deactivated = true
	if err := env.meta.UpdateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	r := alice.get(t, "/acme/secret")
	if r.status != http.StatusNotFound {
		t.Fatalf("deactivated user's session still reads private module: %d", r.status)
	}
	if !strings.Contains(setCookieHeader(r, sessionCookieName), "Max-Age=0") {
		t.Errorf("rejected session cookie not cleared: %q", r.header.Values("Set-Cookie"))
	}
	b := newBrowser(t, env.server.URL)
	form := url.Values{"csrf_token": {b.loginForm(t)}, "username": {"alice"}, "password": {alicePassword}}
	wantPage(t, b.post(t, "/login", form), "deactivated sign-in", http.StatusUnauthorized, msgInvalidCredentials)
}

func TestLoginCSRF(t *testing.T) {
	env := newTestEnv(t)
	creds := url.Values{"username": {"alice"}, "password": {alicePassword}}
	with := func(extra url.Values) url.Values {
		form := url.Values{}
		for k, v := range creds {
			form[k] = v
		}
		for k, v := range extra {
			form[k] = v
		}
		return form
	}

	// No CSRF cookie at all (form token from another browser).
	other := newBrowser(t, env.server.URL)
	stolen := other.loginForm(t)
	fresh := newBrowser(t, env.server.URL)
	r := fresh.post(t, "/login", with(url.Values{"csrf_token": {stolen}}))
	wantPage(t, r, "no csrf cookie", http.StatusForbidden, msgCSRFRejected)

	b := newBrowser(t, env.server.URL)
	tok := b.loginForm(t)
	for name, form := range map[string]url.Values{
		"missing token": with(nil),
		"wrong token":   with(url.Values{"csrf_token": {stolen}}),
		"session token": with(url.Values{"csrf_token": {forgedCSRF(tok)}}),
	} {
		r := b.post(t, "/login", form)
		wantPage(t, r, name, http.StatusForbidden, msgCSRFRejected)
		if b.cookie(t, sessionCookieName) != "" {
			t.Fatalf("%s: session issued", name)
		}
	}
	r = b.post(t, "/login", with(url.Values{"csrf_token": {tok}}), "Sec-Fetch-Site", "cross-site")
	wantPage(t, r, "cross-site", http.StatusForbidden, msgCrossSite)
	if b.cookie(t, sessionCookieName) != "" {
		t.Fatal("cross-site sign-in issued a session")
	}
	// The same form succeeds from the same origin.
	r = b.post(t, "/login", with(url.Values{"csrf_token": {tok}}), "Sec-Fetch-Site", "same-origin")
	if r.status != http.StatusSeeOther || b.cookie(t, sessionCookieName) == "" {
		t.Fatalf("same-origin sign-in = %d\n%s", r.status, r.body)
	}
}

func TestLogout(t *testing.T) {
	env := newTestEnv(t)
	alice := newBrowser(t, env.server.URL)
	alice.signIn(t, "/", "username", "alice", "password", alicePassword)
	stolen := alice.cookie(t, sessionCookieName)
	home := alice.get(t, "/")
	csrf := csrfToken(t, home)

	for name, tc := range map[string]struct {
		form    url.Values
		headers []string
	}{
		"cross-site":    {url.Values{"csrf_token": {csrf}}, []string{"Sec-Fetch-Site", "cross-site"}},
		"missing token": {url.Values{}, nil},
		"wrong token":   {url.Values{"csrf_token": {forgedCSRF(csrf)}}, nil},
	} {
		r := alice.post(t, "/logout", tc.form, tc.headers...)
		wantPage(t, r, name, http.StatusForbidden, "Request rejected")
		if r := alice.get(t, "/acme/secret"); r.status != http.StatusOK {
			t.Fatalf("%s: rejected sign-out ended the session (%d)", name, r.status)
		}
	}

	r := alice.post(t, "/logout", url.Values{"csrf_token": {csrf}}, "Sec-Fetch-Site", "same-origin")
	if r.status != http.StatusSeeOther || r.header.Get("Location") != "/" {
		t.Fatalf("sign-out = %d Location=%q", r.status, r.header.Get("Location"))
	}
	if c := setCookieHeader(r, sessionCookieName); !strings.Contains(c, "Max-Age=0") || !strings.Contains(c, "HttpOnly") {
		t.Fatalf("sign-out cookie = %q, want cleared", c)
	}
	if alice.cookie(t, sessionCookieName) != "" {
		t.Fatal("session cookie kept after sign-out")
	}
	anonMissing := env.get(t, "/acme/nonexistent")
	if r := alice.get(t, "/acme/secret"); r.status != http.StatusNotFound || r.body != anonMissing.body {
		t.Fatalf("private module after sign-out = %d", r.status)
	}
	wantPage(t, alice.get(t, "/"), "/", http.StatusOK, `href="/login">Sign in</a>`)

	// Replaying the signed-out cookie is anonymous too.
	replay := env.get(t, "/acme/secret", "Cookie", sessionCookieName+"="+stolen)
	if replay.status != http.StatusNotFound || replay.body != anonMissing.body {
		t.Fatalf("replayed signed-out session = %d", replay.status)
	}
	// Sign-out without a session just redirects.
	if r := newBrowser(t, env.server.URL).post(t, "/logout", url.Values{}); r.status != http.StatusSeeOther {
		t.Fatalf("anonymous sign-out = %d", r.status)
	}
}

func TestForgedSessionCookieIsAnonymous(t *testing.T) {
	env := newTestEnv(t)
	alice, err := env.meta.GetUserByUsername(context.Background(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	other := newSessionManager([]byte(strings.Repeat("k", 32)), time.Hour)
	forged, _, err := other.issue(alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{forged, "garbage", alice.ID, "." + forged} {
		r := env.get(t, "/acme/secret", "Cookie", sessionCookieName+"="+v)
		if r.status != http.StatusNotFound {
			t.Fatalf("cookie %q = %d, want 404", v, r.status)
		}
		if !strings.Contains(setCookieHeader(r, sessionCookieName), "Max-Age=0") {
			t.Errorf("invalid cookie %q not cleared", v)
		}
	}
}

func TestSessionManager(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	m := newSessionManager(nil, time.Hour)
	m.now = func() time.Time { return now }
	value, s, err := m.issue("user-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.key) != sessionKeyBytes || len(s.Nonce) < 43 {
		t.Fatalf("key %d bytes, nonce %q", len(m.key), s.Nonce)
	}
	got, ok := m.parse(value)
	if !ok || got != s || got.ExpiresAt != now.Add(time.Hour) {
		t.Fatalf("parse = %+v %v, want %+v", got, ok, s)
	}
	encoded, sig, _ := strings.Cut(value, ".")
	for name, v := range map[string]string{
		"tampered payload": base64.RawURLEncoding.EncodeToString([]byte("v1|user-2|"+s.Nonce+"|0|9999999999")) + "." + sig,
		"tampered sig":     encoded + ".AAAA",
		"logout csrf mac":  encoded + "." + m.logoutCSRFToken(s),
		"no sig":           encoded,
	} {
		if _, ok := m.parse(v); ok {
			t.Errorf("%s accepted", name)
		}
	}
	if _, ok := newSessionManager(nil, time.Hour).parse(value); ok {
		t.Error("session accepted under another key")
	}

	now = now.Add(time.Hour)
	if _, ok := m.parse(value); ok {
		t.Error("expired session accepted")
	}
	now = now.Add(-time.Minute)
	m.revoke(s)
	if _, ok := m.parse(value); ok {
		t.Error("revoked session accepted")
	}
	// Expired revocations are pruned on the next revoke.
	now = now.Add(2 * time.Hour)
	_, s2, _ := m.issue("user-2")
	m.revoke(s2)
	if _, ok := m.revoked[s.Nonce]; ok || len(m.revoked) != 1 {
		t.Errorf("revoked = %v, want only the live session", m.revoked)
	}
	if m.loginCSRFToken("a") == m.logoutCSRFToken(session{Nonce: "a"}) {
		t.Error("login and logout CSRF tokens collide")
	}
}

func TestSessionTTLOption(t *testing.T) {
	env := newTestEnv(t)
	srv := httptest.NewServer(env.newHandler(env.reg, Options{SessionTTL: 5 * time.Minute}))
	defer srv.Close()
	r := newBrowser(t, srv.URL).signIn(t, "/", "username", "alice", "password", alicePassword)
	if c := setCookieHeader(r, sessionCookieName); !strings.Contains(c, "Max-Age=300") {
		t.Fatalf("session cookie = %q, want Max-Age=300", c)
	}
}

func TestSecureCookies(t *testing.T) {
	env := newTestEnv(t)
	tlsSrv := httptest.NewTLSServer(env.newHandler(env.reg, Options{}))
	defer tlsSrv.Close()
	b := newBrowser(t, tlsSrv.URL)
	b.client.Transport = tlsSrv.Client().Transport
	r := b.get(t, "/login")
	if c := setCookieHeader(r, loginCSRFCookieName); !strings.Contains(c, "Secure") {
		t.Fatalf("CSRF cookie over TLS = %q, want Secure", c)
	}
	r = b.signIn(t, "/", "username", "alice", "password", alicePassword)
	if c := setCookieHeader(r, sessionCookieName); !strings.Contains(c, "Secure") || !strings.Contains(c, "HttpOnly") {
		t.Fatalf("session cookie over TLS = %q, want Secure HttpOnly", c)
	}

	// Behind a TLS-terminating listener configured on the server.
	srv := httptest.NewServer(env.newHandler(env.reg, Options{SecureCookies: true}))
	defer srv.Close()
	if c := setCookieHeader(newBrowser(t, srv.URL).get(t, "/login"), loginCSRFCookieName); !strings.Contains(c, "Secure") {
		t.Fatalf("CSRF cookie with SecureCookies = %q, want Secure", c)
	}
}

func TestSignedInLoginPageAndMethods(t *testing.T) {
	env := newTestEnv(t)
	alice := newBrowser(t, env.server.URL)
	alice.signIn(t, "/", "username", "alice", "password", alicePassword)
	r := alice.get(t, "/login?next=%2Facme")
	wantPage(t, r, "/login", http.StatusOK, "You are signed in as <strong>alice</strong>", `href="/acme"`)
	wantAbsent(t, r, "/login", `action="/login"`)

	for _, p := range []string{"/login", "/logout"} {
		req, _ := http.NewRequest(http.MethodPut, env.server.URL+p, nil)
		r := alice.do(t, req, nil)
		if r.status != http.StatusMethodNotAllowed || r.header.Get("Allow") != "GET, HEAD, POST" {
			t.Errorf("PUT %s = %d Allow=%q", p, r.status, r.header.Get("Allow"))
		}
	}
	if r := alice.post(t, "/acme/weather", url.Values{}); r.status != http.StatusMethodNotAllowed {
		t.Errorf("POST module page = %d, want 405", r.status)
	}
}

// TestDocsCachePerPrincipal keeps a signed-in user's cached docs (which may
// link to private dependencies) away from other principals.
func TestDocsCachePerPrincipal(t *testing.T) {
	env := newTestEnv(t)
	env.get(t, "/acme/weather/docs/main")
	alice := newBrowser(t, env.server.URL)
	alice.signIn(t, "/", "username", "alice", "password", alicePassword)
	alice.get(t, "/acme/weather/docs/main")
	if n := env.handler.docs.Len(); n != 2 {
		t.Fatalf("doc cache entries = %d, want 2 (anonymous and alice)", n)
	}
}

// TestPrivateDependencyDocsNotLeaked checks that a public module depending on
// a private one never exposes the dependency through cached docs.
func TestPrivateDependencyDocsNotLeaked(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	alice, err := env.meta.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	actx := auth.WithPrincipal(ctx, auth.Principal{UserID: alice.ID, Username: "alice"})
	if _, err := env.reg.CreateModules(actx, []registry.CreateModuleInput{{
		Owner: registry.OwnerRefInput{Name: "acme"}, Name: "leaky", Visibility: storage.VisibilityPublic,
	}}); err != nil {
		t.Fatal(err)
	}
	secret, err := env.reg.ResolveCommit(actx, registry.ResourceRefInput{Owner: "acme", Module: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.reg.Upload(actx, registry.UploadInput{
		Contents: []registry.UploadContent{{
			Module: registry.ModuleRefInput{Owner: "acme", Module: "leaky"},
			Files: []digest.File{{Path: "acme/leaky/v1/leaky.proto", Content: []byte(
				"syntax = \"proto3\";\npackage acme.leaky.v1;\nimport \"acme/secret/v1/secret.proto\";\nmessage Leak { acme.secret.v1.Classified c = 1; }\n")}},
		}},
		DepCommitIDs: []string{secret.ID},
	}); err != nil {
		t.Fatal(err)
	}
	b := newBrowser(t, env.server.URL)
	b.signIn(t, "/", "username", "alice", "password", alicePassword)
	wantPage(t, b.get(t, "/acme/leaky/docs/main"), "alice docs", http.StatusOK, "/acme/secret/docs/")
	r := env.get(t, "/acme/leaky/docs/main")
	wantPage(t, r, "anonymous docs", http.StatusNotFound)
	wantAbsent(t, r, "anonymous docs", "/acme/secret", "Classified")
}

// throttleTestHandler serves env with a throttle configured for fast lockouts.
func throttleTestHandler(t *testing.T, env *testEnv, cfg loginthrottle.Config) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(env.newHandler(env.reg, Options{Throttle: loginthrottle.New(cfg)}))
	t.Cleanup(srv.Close)
	return srv
}

// postSignIn submits a username/password sign-in and returns the response.
func postSignIn(t *testing.T, base, username, password string) response {
	t.Helper()
	b := newBrowser(t, base)
	form := url.Values{"csrf_token": {b.loginForm(t)}, "username": {username}, "password": {password}}
	return b.post(t, "/login", form, "Sec-Fetch-Site", "same-origin")
}

// TestSignInThrottled proves POST /login locks out repeated failures and that an
// unknown account is throttled exactly like a known one.
func TestSignInThrottled(t *testing.T) {
	env := newTestEnv(t)
	srv := throttleTestHandler(t, env, loginthrottle.Config{MaxAttempts: 3, Window: time.Minute, Lockout: time.Minute})

	for _, username := range []string{"alice", "nobody"} {
		// MaxAttempts-1 failures are generic 401s.
		for i := 1; i < 3; i++ {
			r := postSignIn(t, srv.URL, username, "wrong password")
			if r.status != http.StatusUnauthorized || !strings.Contains(r.body, msgInvalidCredentials) {
				t.Fatalf("%s: failure %d = %d\n%s", username, i, r.status, r.body)
			}
		}
		// The MaxAttempts-th failure still reports invalid credentials but arms the lockout.
		if r := postSignIn(t, srv.URL, username, "wrong password"); r.status != http.StatusUnauthorized {
			t.Fatalf("%s: MaxAttempts-th failure = %d, want 401", username, r.status)
		}
		// The next attempt is refused with 429 + Retry-After, even with the correct password.
		r := postSignIn(t, srv.URL, username, alicePassword)
		if r.status != http.StatusTooManyRequests {
			t.Fatalf("%s: locked attempt = %d, want 429\n%s", username, r.status, r.body)
		}
		if !strings.Contains(r.body, msgTooManyAttempts) || strings.Contains(r.body, msgInvalidCredentials) {
			t.Fatalf("%s: throttled body = %s", username, r.body)
		}
		ra := r.header.Get("Retry-After")
		if n, err := strconv.Atoi(ra); err != nil || n < 1 {
			t.Fatalf("%s: Retry-After = %q, want positive integer", username, ra)
		}
	}
	// A different account is not affected by another key's lockout.
	if r := postSignIn(t, srv.URL, "bob", "wrong password"); r.status != http.StatusUnauthorized {
		t.Fatalf("unrelated account = %d, want 401", r.status)
	}
}

// TestSignInThrottleResetsOnSuccess proves a correct sign-in clears failures.
func TestSignInThrottleResetsOnSuccess(t *testing.T) {
	env := newTestEnv(t)
	srv := throttleTestHandler(t, env, loginthrottle.Config{MaxAttempts: 3, Window: time.Minute, Lockout: time.Minute})

	for i := 0; i < 2; i++ {
		if r := postSignIn(t, srv.URL, "alice", "wrong password"); r.status != http.StatusUnauthorized {
			t.Fatalf("failure %d = %d, want 401", i, r.status)
		}
	}
	b := newBrowser(t, srv.URL)
	b.signIn(t, "/", "username", "alice", "password", alicePassword)
	// The two failures before the successful sign-in must not count afterwards.
	for i := 0; i < 2; i++ {
		if r := postSignIn(t, srv.URL, "alice", "wrong password"); r.status != http.StatusUnauthorized {
			t.Fatalf("post-reset failure %d = %d, want 401 (throttle not reset)\n%s", i, r.status, r.body)
		}
	}
}

func TestDisablePasswordLogin(t *testing.T) {
	env := newTestEnv(t)
	gh := config.OAuth2Provider{
		ID:                    "github",
		Name:                  "GitHub",
		ClientID:              "cid",
		ClientSecret:          "secret",
		AuthorizationEndpoint: "https://github.com/login/oauth/authorize",
		TokenEndpoint:         "https://github.com/login/oauth/access_token",
		UserinfoEndpoint:      "https://api.github.com/user",
		Scopes:                []string{"read:user"},
		UsernameClaim:         "login",
		SubjectClaim:          "id",
	}

	// OAuth-only mode: hides password form and divider, shows full-width accent OAuth button, rejects POST /login.
	oauthOnly := httptest.NewServer(env.newHandler(env.reg, Options{
		OAuth2:               []config.OAuth2Provider{gh},
		DisablePasswordLogin: true,
	}))
	defer oauthOnly.Close()

	b := newBrowser(t, oauthOnly.URL)
	getResp := b.get(t, "/login?next=%2Facme")
	wantPage(t, getResp, "/login", http.StatusOK,
		`class="button primary oauth-button"`,
		`href="/login/oauth2/github/start?next=%2Facme"`,
		`<svg class="oauth-icon"`,
		`</svg><span>Sign in with GitHub</span>`,
	)
	wantAbsent(t, getResp, "/login",
		`name="username"`,
		`name="password"`,
		`name="token"`,
		`class="auth-divider"`,
		`action="/login"`,
		"protobay user set-password",
	)

	// POST /login with valid password credentials is rejected with 403 and no session cookie.
	postResp := b.post(t, "/login", url.Values{
		"username": {"alice"},
		"password": {alicePassword},
		"next":     {"/acme"},
	}, "Sec-Fetch-Site", "same-origin")
	wantPage(t, postResp, "POST /login", http.StatusForbidden, "password sign-in is disabled", "Sign in with GitHub")
	if b.cookie(t, sessionCookieName) != "" {
		t.Fatal("POST /login issued a session cookie when password login is disabled")
	}

	// Empty POST /login is also rejected with 403.
	emptyResp := b.post(t, "/login", url.Values{}, "Sec-Fetch-Site", "same-origin")
	wantPage(t, emptyResp, "POST /login (empty)", http.StatusForbidden, "password sign-in is disabled")

	// When DisablePasswordLogin is false with GitHub + non-GitHub OAuth2 providers,
	// both OAuth buttons, divider, and form render, and only GitHub gets the octocat SVG icon.
	gl := gh
	gl.ID = "gitlab"
	gl.Name = "GitLab"
	bothSrv := httptest.NewServer(env.newHandler(env.reg, Options{
		OAuth2:               []config.OAuth2Provider{gh, gl},
		DisablePasswordLogin: false,
	}))
	defer bothSrv.Close()
	bothResp := newBrowser(t, bothSrv.URL).get(t, "/login")
	wantPage(t, bothResp, "/login", http.StatusOK,
		`class="button primary oauth-button"`,
		`</svg><span>Sign in with GitHub</span>`,
		`href="/login/oauth2/gitlab/start?next=%2F"><span>Sign in with GitLab</span>`,
		`class="auth-divider"`,
		`name="username"`,
		`name="password"`,
	)
	if got := strings.Count(bothResp.body, `class="oauth-icon"`); got != 1 {
		t.Errorf("oauth-icon count = %d, want 1 (github only)", got)
	}
	wantAbsent(t, bothResp, "/login", "protobay user set-password")
}

// TestMultiReplicaServerSideSessionRevocation verifies that sessions are backed
// by web_sessions so logging out on one replica immediately revokes the cookie
// on all other replicas even if replayed, and forged/unknown session IDs signed
// with the same secret are rejected.
func TestMultiReplicaServerSideSessionRevocation(t *testing.T) {
	env := newTestEnv(t)
	secret := []byte(strings.Repeat("s", 32))

	hA := env.newHandler(env.reg, Options{SessionSecret: secret})
	hB := env.newHandler(env.reg, Options{SessionSecret: secret})
	srvA := httptest.NewServer(hA)
	defer srvA.Close()
	srvB := httptest.NewServer(hB)
	defer srvB.Close()

	// Sign in on replica A.
	aliceA := newBrowser(t, srvA.URL)
	aliceA.signIn(t, "/", "username", "alice", "password", alicePassword)
	cookieVal := aliceA.cookie(t, sessionCookieName)
	if cookieVal == "" {
		t.Fatal("missing session cookie after sign-in")
	}

	// Cookie is valid on both replica A and replica B.
	if r := newBrowser(t, srvA.URL).get(t, "/acme/secret", "Cookie", sessionCookieName+"="+cookieVal); r.status != http.StatusOK {
		t.Fatalf("replica A GET /acme/secret = %d, want 200", r.status)
	}
	if r := newBrowser(t, srvB.URL).get(t, "/acme/secret", "Cookie", sessionCookieName+"="+cookieVal); r.status != http.StatusOK {
		t.Fatalf("replica B GET /acme/secret = %d, want 200", r.status)
	}
	authReq := httptest.NewRequest(http.MethodGet, "/", nil)
	authReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: cookieVal})
	if u, ok := hB.AuthenticateSession(authReq); !ok || u.Username != "alice" {
		t.Fatalf("replica B AuthenticateSession = (%+v, %v), want alice", u, ok)
	}

	// Log out on replica A.
	csrf := csrfToken(t, aliceA.get(t, "/"))
	r := aliceA.post(t, "/logout", url.Values{"csrf_token": {csrf}}, "Sec-Fetch-Site", "same-origin")
	if r.status != http.StatusSeeOther {
		t.Fatalf("replica A POST /logout = %d, want 303", r.status)
	}

	// Replaying the cookie on BOTH replica A and replica B is immediately rejected.
	for name, base := range map[string]string{"replica A": srvA.URL, "replica B": srvB.URL} {
		replay := newBrowser(t, base).get(t, "/acme/secret", "Cookie", sessionCookieName+"="+cookieVal)
		if replay.status != http.StatusNotFound {
			t.Fatalf("%s accepted replayed signed-out cookie: status=%d", name, replay.status)
		}
		if !strings.Contains(setCookieHeader(replay, sessionCookieName), "Max-Age=0") {
			t.Errorf("%s did not clear revoked cookie: %q", name, replay.header.Values("Set-Cookie"))
		}
	}
	if _, ok := hA.AuthenticateSession(authReq); ok {
		t.Fatal("replica A AuthenticateSession accepted revoked cookie")
	}
	if _, ok := hB.AuthenticateSession(authReq); ok {
		t.Fatal("replica B AuthenticateSession accepted revoked cookie")
	}

	// Even a cookie validly HMAC-signed with the shared secret is rejected if its
	// session ID does not exist in web_sessions.
	alice, err := env.meta.GetUserByUsername(context.Background(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	unpersisted, _, err := newSessionManager(secret, time.Hour).issue(alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if r := newBrowser(t, srvB.URL).get(t, "/acme/secret", "Cookie", sessionCookieName+"="+unpersisted); r.status != http.StatusNotFound {
		t.Fatalf("unpersisted signed cookie accepted: status=%d", r.status)
	}
}

// TestPasswordChangeAndUserDeleteRevokeSessions verifies that changing a user's
// password or deleting the user revokes all existing Web UI sessions across replicas.
func TestPasswordChangeAndUserDeleteRevokeSessions(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	secret := []byte(strings.Repeat("p", 32))

	hA := env.newHandler(env.reg, Options{SessionSecret: secret})
	hB := env.newHandler(env.reg, Options{SessionSecret: secret})
	srvA := httptest.NewServer(hA)
	defer srvA.Close()
	srvB := httptest.NewServer(hB)
	defer srvB.Close()

	// Alice signs in on replica A and gets a working session on both replicas.
	aliceA := newBrowser(t, srvA.URL)
	aliceA.signIn(t, "/", "username", "alice", "password", alicePassword)
	oldCookie := aliceA.cookie(t, sessionCookieName)
	if r := newBrowser(t, srvB.URL).get(t, "/acme/secret", "Cookie", sessionCookieName+"="+oldCookie); r.status != http.StatusOK {
		t.Fatalf("pre-password-change GET /acme/secret = %d, want 200", r.status)
	}

	// Change alice's password.
	alice, err := env.meta.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	const newPassword = "new secret passphrase 42"
	if err := env.meta.SetUserPasswordHash(ctx, alice.ID, testPasswordHash(t, newPassword), time.Now().UTC()); err != nil {
		t.Fatalf("SetUserPasswordHash: %v", err)
	}

	// Old session cookie is immediately invalidated on both replicas.
	for name, base := range map[string]string{"replica A": srvA.URL, "replica B": srvB.URL} {
		if r := newBrowser(t, base).get(t, "/acme/secret", "Cookie", sessionCookieName+"="+oldCookie); r.status != http.StatusNotFound {
			t.Fatalf("%s accepted session after password change: status=%d", name, r.status)
		}
	}
	authReq := httptest.NewRequest(http.MethodGet, "/", nil)
	authReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: oldCookie})
	if _, ok := hB.AuthenticateSession(authReq); ok {
		t.Fatal("AuthenticateSession accepted session after password change")
	}

	// Signing in with the new password issues a fresh valid session.
	aliceNew := newBrowser(t, srvA.URL)
	aliceNew.signIn(t, "/", "username", "alice", "password", newPassword)
	if r := aliceNew.get(t, "/acme/secret"); r.status != http.StatusOK {
		t.Fatalf("new session after password change = %d, want 200", r.status)
	}

	// Deleting a user cascades web_sessions and invalidates their cookie immediately.
	tempUser, err := auth.CreateUser(ctx, env.meta, "tempuser", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.meta.SetUserPasswordHash(ctx, tempUser.ID, testPasswordHash(t, "temp-pass-123"), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	tempBrowser := newBrowser(t, srvA.URL)
	tempBrowser.signIn(t, "/", "username", "tempuser", "password", "temp-pass-123")
	tempCookie := tempBrowser.cookie(t, sessionCookieName)
	tempSess, ok := hA.sessions.parse(tempCookie)
	if !ok {
		t.Fatal("failed to parse tempuser cookie")
	}
	if _, err := env.meta.GetWebSession(ctx, tempSess.Nonce); err != nil {
		t.Fatalf("expected web_sessions row for tempuser: %v", err)
	}
	if err := env.meta.DeleteUser(ctx, tempUser.ID); err != nil {
		t.Fatalf("DeleteUser(tempuser): %v", err)
	}
	if _, err := env.meta.GetWebSession(ctx, tempSess.Nonce); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expected tempuser web_sessions row deleted on cascade, got %v", err)
	}
	tempReq := httptest.NewRequest(http.MethodGet, "/", nil)
	tempReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: tempCookie})
	if _, ok := hB.AuthenticateSession(tempReq); ok {
		t.Fatal("AuthenticateSession accepted session after user delete")
	}
}

type sessionLookupSpyStore struct {
	storage.MetadataStore
	getCalls atomic.Int64
}

func (s *sessionLookupSpyStore) GetWebSession(ctx context.Context, id string) (storage.WebSession, error) {
	s.getCalls.Add(1)
	return s.MetadataStore.GetWebSession(ctx, id)
}

// TestForgedCookieRejectedWithoutDBLookup confirms HMAC validation runs before
// querying web_sessions so forged or expired cookies never hit the database.
func TestForgedCookieRejectedWithoutDBLookup(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	spy := &sessionLookupSpyStore{MetadataStore: env.meta}
	secret := []byte(strings.Repeat("q", 32))
	mgr := newSessionManagerWithStore(secret, time.Hour, spy)

	alice, err := env.meta.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	forged, _, err := newSessionManager([]byte(strings.Repeat("z", 32)), time.Hour).issue(alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "garbage", forged, forged + "x"} {
		if _, ok, err := mgr.verify(ctx, bad); err != nil || ok {
			t.Fatalf("verify(%q) = (%v, %v), want (false, nil)", bad, ok, err)
		}
	}
	if got := spy.getCalls.Load(); got != 0 {
		t.Fatalf("GetWebSession called %d times for forged cookies, want 0", got)
	}

	valid, _, err := mgr.create(ctx, alice.ID)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, ok, err := mgr.verify(ctx, valid); err != nil || !ok {
		t.Fatalf("verify(valid) = (%v, %v), want (true, nil)", ok, err)
	}
	if got := spy.getCalls.Load(); got != 1 {
		t.Fatalf("GetWebSession called %d times after valid cookie, want 1", got)
	}
}

// TestOpportunisticExpiredSessionPruning verifies that expired web_sessions rows
// are pruned opportunistically on sign-in while live sessions remain intact.
func TestOpportunisticExpiredSessionPruning(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	alice, err := env.meta.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}

	expiredID := "expired-session-to-prune"
	if err := env.meta.CreateWebSession(ctx, storage.WebSession{
		ID:        expiredID,
		UserID:    alice.ID,
		CreatedAt: time.Now().UTC().Add(-2 * time.Hour),
		ExpiresAt: time.Now().UTC().Add(-time.Minute),
	}); err != nil {
		t.Fatalf("CreateWebSession(expired): %v", err)
	}

	// Sign-in triggers opportunistic pruning of expired rows.
	b := newBrowser(t, env.server.URL)
	b.signIn(t, "/", "username", "alice", "password", alicePassword)

	if _, err := env.meta.GetWebSession(ctx, expiredID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expired session still present after sign-in prune: %v", err)
	}
	// Newly issued session is still valid.
	if r := b.get(t, "/acme/secret"); r.status != http.StatusOK {
		t.Fatalf("fresh session after prune = %d, want 200", r.status)
	}
}
