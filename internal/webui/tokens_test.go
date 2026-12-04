package webui

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/registry"
)

var (
	tokensFormCSRFRe = regexp.MustCompile(`action="/settings/tokens"[^>]*>\s*<input type="hidden" name="csrf_token" value="([^"]+)"`)
	rawTokenRe       = regexp.MustCompile(`protobay_[A-Za-z0-9_-]{43}`)
)

func tokensCSRF(t *testing.T, r response) string {
	t.Helper()
	m := tokensFormCSRFRe.FindStringSubmatch(r.body)
	if m == nil {
		t.Fatalf("page has no /settings/tokens csrf_token:\n%s", r.body)
	}
	return m[1]
}

func TestAuthenticateSession(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	alice, err := env.meta.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	aliceTok, _, err := auth.CreateToken(ctx, env.meta, "alice", "seed", 0)
	if err != nil {
		t.Fatal(err)
	}

	// No cookie -> false.
	req := httptest.NewRequest(http.MethodGet, "/oauth2/device/verify", nil)
	if u, ok := env.handler.AuthenticateSession(req); ok || u.ID != "" {
		t.Fatalf("AuthenticateSession(no cookie) = (%+v, %v), want false", u, ok)
	}

	// Bearer Authorization header without session cookie -> false.
	reqBearer := httptest.NewRequest(http.MethodGet, "/oauth2/device/verify", nil)
	reqBearer.Header.Set("Authorization", "Bearer "+aliceTok)
	if u, ok := env.handler.AuthenticateSession(reqBearer); ok {
		t.Fatalf("AuthenticateSession(bearer header) = (%+v, true), want false", u)
	}

	// Valid session cookie -> (alice, true).
	b := newBrowser(t, env.server.URL)
	b.signIn(t, "/", "token", aliceTok)
	sessCookie := b.cookie(t, sessionCookieName)
	reqAuth := httptest.NewRequest(http.MethodGet, "/oauth2/device/verify", nil)
	reqAuth.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessCookie})
	u, ok := env.handler.AuthenticateSession(reqAuth)
	if !ok || u.ID != alice.ID || u.Username != "alice" {
		t.Fatalf("AuthenticateSession(valid) = (%+v, %v), want alice", u, ok)
	}

	// Tampered cookie -> false.
	reqBad := httptest.NewRequest(http.MethodGet, "/oauth2/device/verify", nil)
	reqBad.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sessCookie + "x"})
	if _, ok := env.handler.AuthenticateSession(reqBad); ok {
		t.Fatal("AuthenticateSession(tampered) = true, want false")
	}

	// Deactivated user -> false immediately.
	alice.Deactivated = true
	alice.UpdateTime = time.Now().UTC()
	if err := env.meta.UpdateUser(ctx, alice); err != nil {
		t.Fatal(err)
	}
	if _, ok := env.handler.AuthenticateSession(reqAuth); ok {
		t.Fatal("AuthenticateSession(deactivated user) = true, want false")
	}

	// Reactivate, then sign out -> revoked session returns false.
	alice.Deactivated = false
	alice.UpdateTime = time.Now().UTC()
	if err := env.meta.UpdateUser(ctx, alice); err != nil {
		t.Fatal(err)
	}
	if _, ok := env.handler.AuthenticateSession(reqAuth); !ok {
		t.Fatal("AuthenticateSession(reactivated) = false, want true")
	}
	home := b.get(t, "/")
	b.post(t, "/logout", url.Values{"csrf_token": {csrfToken(t, home)}}, "Sec-Fetch-Site", "same-origin")
	if _, ok := env.handler.AuthenticateSession(reqAuth); ok {
		t.Fatal("AuthenticateSession(after logout) = true, want false")
	}
}

func TestTokensNavLink(t *testing.T) {
	env := newTestEnv(t)
	aliceTok, _, err := auth.CreateToken(context.Background(), env.meta, "alice", "seed", 0)
	if err != nil {
		t.Fatal(err)
	}

	// Anonymous visitor does not see the Tokens nav link.
	anonHome := newBrowser(t, env.server.URL).get(t, "/")
	if anonHome.status != http.StatusOK {
		t.Fatalf("anon GET / = %d", anonHome.status)
	}
	if strings.Contains(anonHome.body, `href="/settings/tokens"`) {
		t.Fatal("anonymous home page unexpectedly renders /settings/tokens nav link")
	}

	// Signed-in visitor sees the Tokens link inside the header dropdown menu.
	alice := newBrowser(t, env.server.URL)
	alice.signIn(t, "/", "token", aliceTok)
	signedHome := alice.get(t, "/")
	wantPage(t, signedHome, "/", http.StatusOK, `<details class="user-menu">`, `href="/settings/tokens">Tokens</a>`)
}

func TestTokensUnauthenticatedRedirects(t *testing.T) {
	env := newTestEnv(t)
	anon := newBrowser(t, env.server.URL)

	for _, name := range []string{"allow_anon_true", "allow_anon_false"} {
		t.Run(name, func(t *testing.T) {
			b := anon
			if name == "allow_anon_false" {
				reg := registry.New(env.meta, env.blobs, registry.Options{PublicHost: testHost, AllowAnonymousRead: false})
				srv := httptest.NewServer(env.newHandler(reg, Options{}))
				t.Cleanup(srv.Close)
				b = newBrowser(t, srv.URL)
			}
			r := b.get(t, "/settings/tokens")
			if r.status != http.StatusSeeOther || r.header.Get("Location") != "/login?next=%2Fsettings%2Ftokens" {
				t.Fatalf("unauth GET /settings/tokens = %d %q", r.status, r.header.Get("Location"))
			}
			if cc := r.header.Get("Cache-Control"); cc != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", cc)
			}
			rPost := b.post(t, "/settings/tokens", url.Values{"note": {"x"}}, "Sec-Fetch-Site", "same-origin")
			if rPost.status != http.StatusSeeOther || rPost.header.Get("Location") != "/login?next=%2Fsettings%2Ftokens" {
				t.Fatalf("unauth POST /settings/tokens = %d %q", rPost.status, rPost.header.Get("Location"))
			}
			rRev := b.post(t, "/settings/tokens/revoke", url.Values{"token_id": {"any"}}, "Sec-Fetch-Site", "same-origin")
			if rRev.status != http.StatusSeeOther || rRev.header.Get("Location") != "/login?next=%2Fsettings%2Ftokens" {
				t.Fatalf("unauth POST /settings/tokens/revoke = %d %q", rRev.status, rRev.header.Get("Location"))
			}
		})
	}
}

func TestTokensCreateListRevokeAndIsolation(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	aliceSeedPlain, aliceSeedTok, err := auth.CreateToken(ctx, env.meta, "alice", "alice-seed", 0)
	if err != nil {
		t.Fatal(err)
	}
	bobPlain, bobTok, err := auth.CreateToken(ctx, env.meta, "bob", "bob-private-token", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	alice := newBrowser(t, env.server.URL)
	alice.signIn(t, "/settings/tokens", "token", aliceSeedPlain)

	// GET /settings/tokens lists Alice's token, never Bob's, and never leaks hashes or secrets.
	r := alice.get(t, "/settings/tokens")
	wantPage(t, r, "/settings/tokens", http.StatusOK,
		aliceSeedTok.ID, "alice-seed",
		`action="/settings/tokens"`, `action="/settings/tokens/revoke"`,
		`>Revoke<`,
	)
	if cc := r.header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("GET /settings/tokens Cache-Control = %q, want no-store", cc)
	}
	if csp := r.header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Errorf("CSP = %q", csp)
	}
	for _, secret := range []string{
		aliceSeedPlain,
		hex.EncodeToString(aliceSeedTok.Hash),
		base64.RawURLEncoding.EncodeToString(aliceSeedTok.Hash),
		base64.StdEncoding.EncodeToString(aliceSeedTok.Hash),
		bobTok.ID,
		"bob-private-token",
		bobPlain,
	} {
		if strings.Contains(r.body, secret) {
			t.Errorf("GET /settings/tokens leaked forbidden value %q", secret)
		}
	}

	csrf := tokensCSRF(t, r)
	logoutCSRF := csrfToken(t, r)
	if csrf == logoutCSRF {
		t.Fatal("tokens CSRF token collided with logout CSRF token")
	}

	// POST /settings/tokens creates a token, shows it ONCE with buf login snippet and no-store.
	created := alice.post(t, "/settings/tokens", url.Values{
		"csrf_token": {csrf},
		"note":       {"laptop-cli"},
		"expires":    {"30d"},
	}, "Sec-Fetch-Site", "same-origin")
	if created.status != http.StatusOK {
		t.Fatalf("POST /settings/tokens = %d\n%s", created.status, created.body)
	}
	if cc := created.header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("POST /settings/tokens Cache-Control = %q, want no-store", cc)
	}
	rawTok := rawTokenRe.FindString(created.body)
	if rawTok == "" {
		t.Fatalf("POST /settings/tokens did not display raw protobay_ token:\n%s", created.body)
	}
	wantSnippet := "echo '" + rawTok + "' | buf registry login " + testHost + " --token-stdin"
	// html/template escapes ' as &#39; in HTML text.
	wantEscapedSnippet := "echo &#39;" + rawTok + "&#39; | buf registry login " + testHost + " --token-stdin"
	if !strings.Contains(created.body, wantSnippet) && !strings.Contains(created.body, wantEscapedSnippet) {
		t.Fatalf("POST /settings/tokens missing buf login snippet %q:\n%s", wantSnippet, created.body)
	}
	if !strings.Contains(created.body, "laptop-cli") {
		t.Fatalf("POST /settings/tokens missing token note:\n%s", created.body)
	}

	// The minted token authenticates as alice.
	authn := auth.NewAuthenticator(env.meta, auth.Config{})
	p, err := authn.Authenticate(ctx, rawTok)
	if err != nil || p.Username != "alice" {
		t.Fatalf("Authenticate(new token) = (%+v, %v), want alice", p, err)
	}

	// Subsequent GET /settings/tokens shows the token's note but NEVER shows the raw secret again.
	after := alice.get(t, "/settings/tokens")
	wantPage(t, after, "/settings/tokens", http.StatusOK, "laptop-cli")
	if strings.Contains(after.body, rawTok) {
		t.Fatal("GET /settings/tokens re-displayed raw token after creation")
	}

	// Find the new token's ID in storage and verify expiry was set (~30d).
	aliceUser, err := env.meta.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	list, err := env.meta.ListTokensForUser(ctx, aliceUser.ID)
	if err != nil {
		t.Fatal(err)
	}
	var createdID string
	for _, tok := range list {
		if tok.Note == "laptop-cli" {
			createdID = tok.ID
			if tok.ExpireTime == nil || tok.ExpireTime.Sub(tok.CreateTime) != 30*24*time.Hour {
				t.Errorf("created token expire = %v (create %v), want +30d", tok.ExpireTime, tok.CreateTime)
			}
		}
	}
	if createdID == "" {
		t.Fatal("newly created token not found in metadata store")
	}

	// Alice cannot revoke Bob's token even with Alice's valid CSRF token.
	crossRevoke := alice.post(t, "/settings/tokens/revoke", url.Values{
		"csrf_token": {csrf},
		"token_id":   {bobTok.ID},
	}, "Sec-Fetch-Site", "same-origin")
	if crossRevoke.status != http.StatusNotFound {
		t.Fatalf("cross-user revoke = %d, want 404", crossRevoke.status)
	}
	if _, err := authn.Authenticate(ctx, bobPlain); err != nil {
		t.Fatalf("Bob's token was revoked by Alice: %v", err)
	}

	// Alice revokes her own newly created token -> 303 -> /settings/tokens.
	rev := alice.post(t, "/settings/tokens/revoke", url.Values{
		"csrf_token": {csrf},
		"token_id":   {createdID},
	}, "Sec-Fetch-Site", "same-origin")
	if rev.status != http.StatusSeeOther || rev.header.Get("Location") != "/settings/tokens" {
		t.Fatalf("revoke own token = %d %q, want 303 /settings/tokens", rev.status, rev.header.Get("Location"))
	}
	if cc := rev.header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("revoke Cache-Control = %q, want no-store", cc)
	}
	if _, err := authn.Authenticate(ctx, rawTok); err == nil {
		t.Fatal("revoked token still authenticates")
	}
	afterRevoke := alice.get(t, "/settings/tokens")
	if strings.Contains(afterRevoke.body, createdID) {
		t.Fatal("revoked token still listed on /settings/tokens")
	}
}

func TestTokensCSRFAndValidationErrors(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	alicePlain, aliceTok, err := auth.CreateToken(ctx, env.meta, "alice", "seed", 0)
	if err != nil {
		t.Fatal(err)
	}
	alice := newBrowser(t, env.server.URL)
	alice.signIn(t, "/settings/tokens", "token", alicePlain)
	r := alice.get(t, "/settings/tokens")
	csrf := tokensCSRF(t, r)
	logoutCSRF := csrfToken(t, r)

	// Cross-site, missing CSRF, forged CSRF, and logout CSRF all rejected with 403 on create & revoke.
	badCases := []struct {
		name    string
		csrf    string
		headers []string
	}{
		{"cross-site", csrf, []string{"Sec-Fetch-Site", "cross-site"}},
		{"missing-csrf", "", []string{"Sec-Fetch-Site", "same-origin"}},
		{"forged-csrf", forgedCSRF(csrf), []string{"Sec-Fetch-Site", "same-origin"}},
		{"wrong-purpose-logout-csrf", logoutCSRF, []string{"Sec-Fetch-Site", "same-origin"}},
	}
	for _, tc := range badCases {
		t.Run("create/"+tc.name, func(t *testing.T) {
			resp := alice.post(t, "/settings/tokens", url.Values{
				"csrf_token": {tc.csrf},
				"note":       {"should-not-exist"},
			}, tc.headers...)
			if resp.status != http.StatusForbidden {
				t.Fatalf("POST /settings/tokens (%s) = %d, want 403", tc.name, resp.status)
			}
		})
		t.Run("revoke/"+tc.name, func(t *testing.T) {
			resp := alice.post(t, "/settings/tokens/revoke", url.Values{
				"csrf_token": {tc.csrf},
				"token_id":   {aliceTok.ID},
			}, tc.headers...)
			if resp.status != http.StatusForbidden {
				t.Fatalf("POST /settings/tokens/revoke (%s) = %d, want 403", tc.name, resp.status)
			}
		})
	}

	// Validation errors on create: bad expiry, negative expiry, overly long note.
	for _, tc := range []struct {
		name    string
		note    string
		expires string
	}{
		{"invalid-expiry", "x", "bogus"},
		{"negative-expiry", "x", "-10h"},
		{"long-note", strings.Repeat("a", maxTokenNoteBytes+1), "never"},
	} {
		t.Run("validate/"+tc.name, func(t *testing.T) {
			resp := alice.post(t, "/settings/tokens", url.Values{
				"csrf_token": {csrf},
				"note":       {tc.note},
				"expires":    {tc.expires},
			}, "Sec-Fetch-Site", "same-origin")
			if resp.status != http.StatusBadRequest {
				t.Fatalf("POST /settings/tokens (%s) = %d, want 400", tc.name, resp.status)
			}
		})
	}

	// Never-expiring token succeeds with ExpireTime == nil.
	respNever := alice.post(t, "/settings/tokens", url.Values{
		"csrf_token": {csrf},
		"note":       {"no-expiry"},
		"expires":    {"never"},
	}, "Sec-Fetch-Site", "same-origin")
	if respNever.status != http.StatusOK || !rawTokenRe.MatchString(respNever.body) {
		t.Fatalf("create never-expiring token = %d\n%s", respNever.status, respNever.body)
	}

	// Disallowed HTTP method on /settings/tokens returns 405 with Allow header.
	req, _ := http.NewRequest(http.MethodPut, env.server.URL+"/settings/tokens", nil)
	putResp := alice.do(t, req, nil)
	if putResp.status != http.StatusMethodNotAllowed || putResp.header.Get("Allow") != "GET, HEAD, POST" {
		t.Fatalf("PUT /settings/tokens = %d Allow=%q", putResp.status, putResp.header.Get("Allow"))
	}

	// Seed token was never revoked by any failed attempt.
	if _, err := env.meta.GetTokenByID(ctx, aliceTok.ID); err != nil {
		t.Fatalf("seed token missing: %v", err)
	}
}
