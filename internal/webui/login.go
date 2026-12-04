package webui

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/deviceflow"
	"github.com/TabbyML/protobay/internal/loginthrottle"
	"github.com/TabbyML/protobay/internal/oauth2"
	"github.com/TabbyML/protobay/internal/oidc"
	"github.com/TabbyML/protobay/internal/storage"
)

const (
	// defaultSignInFailDelay matches the device verify page's delay after a failed sign-in.
	defaultSignInFailDelay = 500 * time.Millisecond
	// maxAuthFormBytes bounds POST /login and POST /logout bodies.
	maxAuthFormBytes = 64 << 10

	msgInvalidCredentials = "Invalid username, password or token."
	msgTooManyAttempts    = "Too many failed sign-in attempts. Please wait and try again."
	msgCSRFRejected       = "Your sign-in form expired or was not submitted from this site. Please try again."
	msgCrossSite          = "Cross-site request rejected."
	msgPasswordDisabled   = "password sign-in is disabled"
)

// Web UI OIDC and OAuth2 sign-in (T022, T030). The state token is HMAC-signed
// with the session key and bound to a double-submit cookie, mirroring the CSRF
// protection of the other sign-in forms.
const (
	authStateTTL      = 10 * time.Minute
	authStateVersion  = "v1"
	pkceVerifierBytes = 32

	msgOIDCUnavailable   = "Sign-in with SSO is currently unavailable."
	msgOIDCFailed        = "Sign-in with SSO failed. Please try again."
	msgOIDCStateRejected = "Your SSO sign-in expired or was not started from this site. Please try again."
	msgOIDCCrossSite     = "Cross-site sign-in rejected. Please try again."
	msgOIDCNoAccount     = "No registry account exists for this SSO user."
	msgOIDCDeactivated   = "This user account is deactivated."
	msgOIDCInvalidUser   = "The identity provider returned an invalid or reserved username."

	msgOAuth2Unavailable   = "Sign-in with this provider is currently unavailable."
	msgOAuth2Failed        = "Sign-in with this provider failed. Please try again."
	msgOAuth2StateRejected = "Your sign-in expired or was not started from this site. Please try again."
	msgOAuth2CrossSite     = "Cross-site sign-in rejected. Please try again."
	msgOAuth2NoAccount     = "No registry account exists for this provider user."
	msgOAuth2Deactivated   = "This user account is deactivated."
	msgOAuth2InvalidUser   = "The identity provider returned an invalid or reserved username."
	msgOAuth2Conflict      = "This username is already linked to another sign-in provider."
)

var errInvalidAuthState = errors.New("webui: invalid auth state")

var errInvalidCredentials = errors.New("webui: invalid credentials")

// loginData is the data of login.html.
type loginData struct {
	CSRFToken        string
	Next             string
	Username         string
	Error            string
	TokenSignIn      bool
	PasswordDisabled bool
	// SignedInAs is set when the visitor already has a session.
	SignedInAs string
	// OIDCEnabled shows the "Sign in with SSO" control when a provider is configured.
	OIDCEnabled bool
	// OIDCStartURL is the SSO start link, carrying the safe next parameter.
	OIDCStartURL string
	// OAuth2Providers are the configured generic OAuth2 sign-in buttons (T030).
	OAuth2Providers []oauth2Button
}

// oauth2Button is one "Sign in with <name>" link on the login page.
type oauth2Button struct {
	ID       string
	Name     string
	StartURL string
}

// crossSite reports whether the browser marked r as a cross-site request.
func crossSite(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site")
}

// safeNext returns next when it is a same-origin absolute path, else "/".
func safeNext(next string) string {
	if next == "" || next[0] != '/' || strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\\\r\n\t") {
		return "/"
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return "/"
	}
	return next
}

func (h *Handler) loginPage(w http.ResponseWriter, r *http.Request) {
	data := loginData{Next: safeNext(r.URL.Query().Get("next"))}
	if v := viewerFrom(r.Context()); v.Username != "" {
		data.SignedInAs = v.Username
	}
	h.renderLogin(w, r, http.StatusOK, data)
}

// renderLogin renders the sign-in form with a CSRF token bound to the login
// CSRF cookie, setting a fresh cookie when the request has none.
func (h *Handler) renderLogin(w http.ResponseWriter, r *http.Request, status int, data loginData) {
	data.PasswordDisabled = h.opts.DisablePasswordLogin
	if data.SignedInAs == "" && !data.PasswordDisabled {
		value := ""
		if c, err := r.Cookie(loginCSRFCookieName); err == nil && len(c.Value) == loginCSRFValueLen {
			value = c.Value
		} else {
			var err error
			if value, err = randomToken(sessionNonceBytes); err != nil {
				h.logger.Error("webui login csrf", "error", err)
				h.renderError(w, r, http.StatusInternalServerError)
				return
			}
			h.setCookie(w, r, loginCSRFCookieName, value, loginCSRFTTL)
		}
		data.CSRFToken = h.sessions.loginCSRFToken(value)
	}
	data.TokenSignIn = h.opts.Authenticator != nil && !data.PasswordDisabled
	if h.oidcClient != nil {
		data.OIDCEnabled = true
		data.OIDCStartURL = "/login/oidc/start?next=" + url.QueryEscape(data.Next)
	}
	for _, p := range h.opts.OAuth2 {
		c, ok := h.oauth2Clients[p.ID]
		if !ok {
			continue
		}
		name := c.Name()
		if name == "" {
			name = c.ID()
		}
		data.OAuth2Providers = append(data.OAuth2Providers, oauth2Button{
			ID:       c.ID(),
			Name:     name,
			StartURL: "/login/oauth2/" + url.PathEscape(c.ID()) + "/start?next=" + url.QueryEscape(data.Next),
		})
	}
	h.render(w, r, status, "login", "Sign in", data)
}

// loginCSRFValueLen is the base64url length of a login CSRF cookie value.
var loginCSRFValueLen = base64.RawURLEncoding.EncodedLen(sessionNonceBytes)

func (h *Handler) loginSubmit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if crossSite(r) {
		h.renderLogin(w, r, http.StatusForbidden, loginData{Next: "/", Error: msgCrossSite})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthFormBytes)
	if err := r.ParseForm(); err != nil {
		h.renderLogin(w, r, http.StatusBadRequest, loginData{Next: "/", Error: "Invalid form submission."})
		return
	}
	data := loginData{Next: safeNext(r.PostForm.Get("next")), Username: strings.TrimSpace(r.PostForm.Get("username"))}
	token := strings.TrimSpace(r.PostForm.Get("token"))
	if h.opts.DisablePasswordLogin && (token == "" || r.PostForm.Get("password") != "") {
		data.Error = msgPasswordDisabled
		h.renderLogin(w, r, http.StatusForbidden, data)
		return
	}
	c, err := r.Cookie(loginCSRFCookieName)
	if err != nil || c.Value == "" || !h.sessions.validMAC(purposeLoginCSRF, c.Value, r.PostForm.Get("csrf_token")) {
		data.Error = msgCSRFRejected
		h.renderLogin(w, r, http.StatusForbidden, data)
		return
	}

	method := "password"
	var (
		userID string
		key    string
	)
	if token != "" {
		method = "token"
		userID, err = h.verifyToken(ctx, token)
	} else {
		key = loginthrottle.Key(data.Username)
		if retryAfter, ok := h.throttle.Allow(key); !ok {
			h.renderThrottled(w, r, data, retryAfter)
			return
		}
		userID, err = h.verifyPassword(ctx, data.Username, r.PostForm.Get("password"))
	}
	if err != nil {
		if !errors.Is(err, errInvalidCredentials) {
			h.logger.Error("webui sign-in failed", "method", method, "error", err)
			h.renderError(w, r, http.StatusInternalServerError)
			return
		}
		if method == "password" {
			h.throttle.Fail(key)
		}
		h.logger.Info("webui sign-in rejected", "method", method)
		sleepContext(ctx, h.signInFailDelay)
		data.Error = msgInvalidCredentials
		h.renderLogin(w, r, http.StatusUnauthorized, data)
		return
	}
	if method == "password" {
		h.throttle.Reset(key)
	}

	value, s, err := h.issueSession(ctx, userID)
	if err != nil {
		h.logger.Error("webui issue session", "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return
	}
	h.setCookie(w, r, sessionCookieName, value, s.ExpiresAt.Sub(s.IssuedAt))
	h.clearCookie(w, r, loginCSRFCookieName)
	h.logger.Info("webui sign-in", "method", method, "user_id", userID)
	h.redirect(w, r, data.Next)
}

// renderThrottled answers a sign-in refused by the failed-login throttle with
// 429 and a Retry-After header. The body is identical for known and unknown
// accounts so the response never reveals whether the account exists.
func (h *Handler) renderThrottled(w http.ResponseWriter, r *http.Request, data loginData, retryAfter time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(loginthrottle.RetryAfterSeconds(retryAfter)))
	data.Error = msgTooManyAttempts
	h.renderLogin(w, r, http.StatusTooManyRequests, data)
}

// verifyToken resolves a pasted API token (protobay_… or the bootstrap admin
// token) through the bearer-token authenticator. The token itself never
// reaches the cookie.
func (h *Handler) verifyToken(ctx context.Context, token string) (string, error) {
	if h.opts.Authenticator == nil {
		return "", errInvalidCredentials
	}
	p, err := h.opts.Authenticator.Authenticate(ctx, token)
	if errors.Is(err, auth.ErrUnauthenticated) {
		return "", errInvalidCredentials
	}
	if err != nil {
		return "", err
	}
	// Do not allow restricted (read-only or owner-scoped) tokens to mint a
	// full-scope browser session cookie.
	if p.TokenScope == storage.TokenScopeRead || p.TokenOwnerID != "" {
		return "", errInvalidCredentials
	}
	return p.UserID, nil
}

// verifyPassword checks a username and password against the PBKDF2-SHA256
// hash set with `protobay user set-password`. Unknown users and users without a
// password still run one PBKDF2 derivation so timing does not reveal them.
func (h *Handler) verifyPassword(ctx context.Context, username, password string) (string, error) {
	if username == "" || password == "" {
		return "", errInvalidCredentials
	}
	user, err := h.meta.GetUserByUsername(ctx, username)
	if errors.Is(err, storage.ErrNotFound) {
		deviceflow.VerifyPassword(dummyPasswordHash(), password)
		return "", errInvalidCredentials
	}
	if err != nil {
		return "", err
	}
	hash, err := h.meta.GetUserPasswordHash(ctx, user.ID)
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return "", err
	}
	if hash == "" {
		deviceflow.VerifyPassword(dummyPasswordHash(), password)
		return "", errInvalidCredentials
	}
	if !deviceflow.VerifyPassword(hash, password) || user.Deactivated {
		return "", errInvalidCredentials
	}
	return user.ID, nil
}

// dummyPasswordHash is a valid hash of a random password, computed once.
var dummyPasswordHash = sync.OnceValue(func() string {
	pw, err := randomToken(24)
	if err != nil {
		return ""
	}
	hash, err := deviceflow.HashPassword(pw)
	if err != nil {
		return ""
	}
	return hash
})

func (h *Handler) logoutSubmit(w http.ResponseWriter, r *http.Request) {
	if crossSite(r) {
		h.renderError(w, r, http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthFormBytes)
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, http.StatusBadRequest)
		return
	}
	v := viewerFrom(r.Context())
	if v.Username == "" {
		// No valid session: nothing to protect, just drop any stale cookie.
		h.clearCookie(w, r, sessionCookieName)
		h.redirect(w, r, "/")
		return
	}
	if !h.sessions.validMAC(purposeLogoutCSRF, v.session.Nonce, r.PostForm.Get("csrf_token")) {
		h.renderError(w, r, http.StatusForbidden)
		return
	}
	if err := h.sessions.revokeSession(r.Context(), v.session); err != nil {
		h.logger.ErrorContext(r.Context(), "webui revoke session", "user_id", v.session.UserID, "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return
	}
	h.clearCookie(w, r, sessionCookieName)
	h.logger.Info("webui sign-out", "user_id", v.session.UserID)
	h.redirect(w, r, "/")
}

// redirect answers with 303 See Other to a same-origin path.
func (h *Handler) redirect(w http.ResponseWriter, r *http.Request, to string) {
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func sleepContext(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// oidcStart begins the Web UI OpenID Connect authorization-code flow: it signs
// a state token, binds it to a double-submit cookie and redirects to the
// provider. PKCE protects the code exchange; the code verifier travels inside
// the signed state.
func (h *Handler) oidcStart(w http.ResponseWriter, r *http.Request) {
	if h.oidcClient == nil {
		h.renderError(w, r, http.StatusNotFound)
		return
	}
	next := safeNext(r.URL.Query().Get("next"))
	ctx := r.Context()
	doc, err := h.oidcClient.Discover(ctx)
	if err != nil {
		h.logger.ErrorContext(ctx, "webui oidc discovery failed", "error", err)
		h.renderLogin(w, r, http.StatusBadGateway, loginData{Next: next, Error: msgOIDCUnavailable})
		return
	}
	nonce, err := randomToken(sessionNonceBytes)
	if err != nil {
		h.logger.Error("webui oidc nonce", "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return
	}
	verifier, err := randomToken(pkceVerifierBytes)
	if err != nil {
		h.logger.Error("webui oidc pkce", "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return
	}
	state, err := h.signAuthState(purposeOIDCState, nonce, next, verifier)
	if err != nil {
		h.logger.Error("webui oidc state", "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return
	}
	authURL, err := h.oidcClient.AuthorizationURL(doc, state, nonce, pkceCodeChallenge(verifier))
	if err != nil {
		h.logger.ErrorContext(ctx, "webui oidc authorization url", "error", err)
		h.renderLogin(w, r, http.StatusBadGateway, loginData{Next: next, Error: msgOIDCUnavailable})
		return
	}
	h.setCookie(w, r, oidcStateCookieName, nonce, authStateTTL)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, authURL, http.StatusFound)
}

// oidcCallback completes the Web UI OIDC flow: it verifies the state and its
// double-submit cookie, exchanges the code, resolves the user and issues the
// same browser session as the other sign-in forms.
func (h *Handler) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if h.oidcClient == nil {
		h.renderError(w, r, http.StatusNotFound)
		return
	}
	q := r.URL.Query()
	if idpErr := q.Get("error"); idpErr != "" {
		h.clearCookie(w, r, oidcStateCookieName)
		h.renderLogin(w, r, http.StatusBadRequest, loginData{Next: "/", Error: "SSO sign-in failed: " + idpErr})
		return
	}
	code := strings.TrimSpace(q.Get("code"))
	state := strings.TrimSpace(q.Get("state"))
	if code == "" || state == "" {
		h.clearCookie(w, r, oidcStateCookieName)
		h.renderLogin(w, r, http.StatusBadRequest, loginData{Next: "/", Error: "Missing authorization code or state."})
		return
	}
	nonce, nextRaw, verifier, err := h.verifyAuthState(purposeOIDCState, state)
	if err != nil {
		h.clearCookie(w, r, oidcStateCookieName)
		h.renderLogin(w, r, http.StatusBadRequest, loginData{Next: "/", Error: msgOIDCStateRejected})
		return
	}
	next := safeNext(nextRaw)
	c, cerr := r.Cookie(oidcStateCookieName)
	if cerr != nil || c.Value == "" || !hmac.Equal([]byte(c.Value), []byte(nonce)) {
		h.clearCookie(w, r, oidcStateCookieName)
		h.renderLogin(w, r, http.StatusForbidden, loginData{Next: next, Error: msgOIDCCrossSite})
		return
	}

	ctx := r.Context()
	doc, err := h.oidcClient.Discover(ctx)
	if err != nil {
		h.clearCookie(w, r, oidcStateCookieName)
		h.logger.ErrorContext(ctx, "webui oidc discovery failed", "error", err)
		h.renderLogin(w, r, http.StatusBadGateway, loginData{Next: next, Error: msgOIDCUnavailable})
		return
	}
	tokens, err := h.oidcClient.ExchangeCodeForTokens(ctx, doc.TokenEndpoint, code, verifier)
	if err != nil {
		h.clearCookie(w, r, oidcStateCookieName)
		h.logger.WarnContext(ctx, "webui oidc code exchange failed", "error", err)
		h.renderLogin(w, r, http.StatusBadGateway, loginData{Next: next, Error: msgOIDCFailed})
		return
	}
	info, err := h.oidcClient.FetchUserInfo(ctx, doc.UserinfoEndpoint, tokens.AccessToken, tokens.IDToken)
	if err != nil {
		h.clearCookie(w, r, oidcStateCookieName)
		h.logger.WarnContext(ctx, "webui oidc userinfo fetch failed", "error", err)
		h.renderLogin(w, r, http.StatusBadGateway, loginData{Next: next, Error: msgOIDCFailed})
		return
	}
	username := info.Username
	if err := oidc.ValidateUsername(username); err != nil {
		h.clearCookie(w, r, oidcStateCookieName)
		h.logger.WarnContext(ctx, "webui oidc username rejected", "username", username, "error", err)
		h.renderLogin(w, r, http.StatusBadRequest, loginData{Next: next, Error: msgOIDCInvalidUser})
		return
	}
	user, err := h.oidcClient.ResolveUser(ctx, h.meta, username)
	switch {
	case errors.Is(err, oidc.ErrNoAccount):
		h.clearCookie(w, r, oidcStateCookieName)
		h.renderLogin(w, r, http.StatusForbidden, loginData{Next: next, Error: msgOIDCNoAccount})
		return
	case errors.Is(err, oidc.ErrDeactivated):
		h.clearCookie(w, r, oidcStateCookieName)
		h.renderLogin(w, r, http.StatusForbidden, loginData{Next: next, Error: msgOIDCDeactivated})
		return
	case err != nil:
		h.clearCookie(w, r, oidcStateCookieName)
		h.logger.ErrorContext(ctx, "webui oidc resolve user", "username", username, "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return
	}
	if h.oidcClient.GroupSyncEnabled() {
		if err := auth.SyncUserGroups(ctx, h.meta, h.oidcClient.GroupSyncConfig(), user, info.Groups); err != nil {
			h.clearCookie(w, r, oidcStateCookieName)
			h.logger.ErrorContext(ctx, "webui oidc group sync failed", "username", user.Username, "error", err)
			h.renderError(w, r, http.StatusInternalServerError)
			return
		}
	}

	h.finishSignIn(w, r, "oidc", user.ID, next, oidcStateCookieName)
}

// finishSignIn issues the browser session for userID and redirects to next,
// clearing the named sign-in state cookie. It is shared by the OIDC and OAuth2
// callbacks so both establish the same session as the password/token forms.
func (h *Handler) finishSignIn(w http.ResponseWriter, r *http.Request, method, userID, next, stateCookie string) {
	value, s, err := h.issueSession(r.Context(), userID)
	if err != nil {
		h.logger.Error("webui issue session", "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return
	}
	h.clearCookie(w, r, stateCookie)
	h.setCookie(w, r, sessionCookieName, value, s.ExpiresAt.Sub(s.IssuedAt))
	h.logger.Info("webui sign-in", "method", method, "user_id", userID)
	h.redirect(w, r, next)
}

// signAuthState binds the nonce, target path and PKCE verifier into an
// HMAC-signed, expiring state token. The verifier is opaque to the provider and
// only the holder of the state can complete the code exchange.
func (h *Handler) signAuthState(purpose, nonce, next, verifier string) (string, error) {
	exp := h.sessions.now().UTC().Add(authStateTTL).Unix()
	payload := strings.Join([]string{
		authStateVersion, nonce, strconv.FormatInt(exp, 10), verifier, next,
	}, "|")
	encoded := base64.RawURLEncoding.EncodeToString([]byte(payload))
	return encoded + "." + h.sessions.mac(purpose, encoded), nil
}

// verifyAuthState checks the signature, format and expiry of a state token and
// returns its nonce, target path and PKCE verifier.
func (h *Handler) verifyAuthState(purpose, state string) (nonce, next, verifier string, err error) {
	encoded, sig, ok := strings.Cut(state, ".")
	if !ok || !h.sessions.validMAC(purpose, encoded, sig) {
		return "", "", "", errInvalidAuthState
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return "", "", "", errInvalidAuthState
	}
	parts := strings.SplitN(string(raw), "|", 5)
	if len(parts) != 5 || parts[0] != authStateVersion || parts[1] == "" || parts[3] == "" {
		return "", "", "", errInvalidAuthState
	}
	exp, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || h.sessions.now().UTC().Unix() > exp {
		return "", "", "", errInvalidAuthState
	}
	return parts[1], parts[4], parts[3], nil
}

// pkceCodeChallenge is the PKCE S256 challenge for verifier.
func pkceCodeChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// oauth2Start begins the generic OAuth2 authorization-code flow for the
// provider named in the path: it signs a state token, binds it to a
// double-submit cookie and redirects to the provider. PKCE protects the code
// exchange when the provider enables it; the verifier travels inside the state.
func (h *Handler) oauth2Start(w http.ResponseWriter, r *http.Request, provider string) {
	client := h.oauth2Clients[provider]
	if client == nil {
		h.renderError(w, r, http.StatusNotFound)
		return
	}
	next := safeNext(r.URL.Query().Get("next"))
	nonce, err := randomToken(sessionNonceBytes)
	if err != nil {
		h.logger.Error("webui oauth2 nonce", "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return
	}
	verifier, err := randomToken(pkceVerifierBytes)
	if err != nil {
		h.logger.Error("webui oauth2 pkce", "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return
	}
	state, err := h.signAuthState(purposeOAuth2State+":"+client.ID(), nonce, next, verifier)
	if err != nil {
		h.logger.Error("webui oauth2 state", "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return
	}
	challenge := ""
	if client.PKCE() {
		challenge = pkceCodeChallenge(verifier)
	}
	authURL, err := client.AuthorizationURL(state, challenge)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "webui oauth2 authorization url", "provider", client.ID(), "error", err)
		h.renderLogin(w, r, http.StatusBadGateway, loginData{Next: next, Error: msgOAuth2Unavailable})
		return
	}
	h.setCookie(w, r, oauth2StateCookieName, nonce, authStateTTL)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, authURL, http.StatusFound)
}

// oauth2Callback completes the generic OAuth2 flow: it verifies the state and
// its double-submit cookie, exchanges the code, maps the configured claims to a
// validated username, resolves the (provider, subject) identity and issues the
// same browser session as the other sign-in forms.
func (h *Handler) oauth2Callback(w http.ResponseWriter, r *http.Request, provider string) {
	client := h.oauth2Clients[provider]
	if client == nil {
		h.renderError(w, r, http.StatusNotFound)
		return
	}
	q := r.URL.Query()
	if idpErr := q.Get("error"); idpErr != "" {
		h.clearCookie(w, r, oauth2StateCookieName)
		h.renderLogin(w, r, http.StatusBadRequest, loginData{Next: "/", Error: "OAuth2 sign-in failed: " + idpErr})
		return
	}
	code := strings.TrimSpace(q.Get("code"))
	state := strings.TrimSpace(q.Get("state"))
	if code == "" || state == "" {
		h.clearCookie(w, r, oauth2StateCookieName)
		h.renderLogin(w, r, http.StatusBadRequest, loginData{Next: "/", Error: "Missing authorization code or state."})
		return
	}
	nonce, nextRaw, verifier, err := h.verifyAuthState(purposeOAuth2State+":"+client.ID(), state)
	if err != nil {
		h.clearCookie(w, r, oauth2StateCookieName)
		h.renderLogin(w, r, http.StatusBadRequest, loginData{Next: "/", Error: msgOAuth2StateRejected})
		return
	}
	next := safeNext(nextRaw)
	c, cerr := r.Cookie(oauth2StateCookieName)
	if cerr != nil || c.Value == "" || !hmac.Equal([]byte(c.Value), []byte(nonce)) {
		h.clearCookie(w, r, oauth2StateCookieName)
		h.renderLogin(w, r, http.StatusForbidden, loginData{Next: next, Error: msgOAuth2CrossSite})
		return
	}

	ctx := r.Context()
	codeVerifier := ""
	if client.PKCE() {
		codeVerifier = verifier
	}
	accessToken, err := client.ExchangeCode(ctx, code, codeVerifier)
	if err != nil {
		h.clearCookie(w, r, oauth2StateCookieName)
		h.logger.WarnContext(ctx, "webui oauth2 code exchange failed", "provider", client.ID(), "error", err)
		h.renderLogin(w, r, http.StatusBadGateway, loginData{Next: next, Error: msgOAuth2Failed})
		return
	}
	identity, err := client.FetchUserInfo(ctx, accessToken)
	if err != nil {
		h.clearCookie(w, r, oauth2StateCookieName)
		h.logger.WarnContext(ctx, "webui oauth2 userinfo fetch failed", "provider", client.ID(), "error", err)
		h.renderLogin(w, r, http.StatusBadGateway, loginData{Next: next, Error: msgOAuth2Failed})
		return
	}
	username := strings.ToLower(strings.TrimSpace(identity.Username))
	if err := oidc.ValidateUsername(username); err != nil {
		h.clearCookie(w, r, oauth2StateCookieName)
		h.logger.WarnContext(ctx, "webui oauth2 username rejected", "provider", client.ID(), "username", username, "error", err)
		h.renderLogin(w, r, http.StatusBadRequest, loginData{Next: next, Error: msgOAuth2InvalidUser})
		return
	}
	user, err := client.ResolveUser(ctx, h.meta, username, identity.Subject)
	switch {
	case errors.Is(err, oauth2.ErrNoAccount):
		h.clearCookie(w, r, oauth2StateCookieName)
		h.renderLogin(w, r, http.StatusForbidden, loginData{Next: next, Error: msgOAuth2NoAccount})
		return
	case errors.Is(err, oauth2.ErrDeactivated):
		h.clearCookie(w, r, oauth2StateCookieName)
		h.renderLogin(w, r, http.StatusForbidden, loginData{Next: next, Error: msgOAuth2Deactivated})
		return
	case errors.Is(err, oauth2.ErrIdentityConflict):
		h.clearCookie(w, r, oauth2StateCookieName)
		h.logger.WarnContext(ctx, "webui oauth2 identity conflict", "provider", client.ID(), "username", username)
		h.renderLogin(w, r, http.StatusForbidden, loginData{Next: next, Error: msgOAuth2Conflict})
		return
	case err != nil:
		h.clearCookie(w, r, oauth2StateCookieName)
		h.logger.ErrorContext(ctx, "webui oauth2 resolve user", "provider", client.ID(), "username", username, "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return
	}
	if client.GroupSyncEnabled() {
		if err := auth.SyncUserGroups(ctx, h.meta, client.GroupSyncConfig(), user, identity.Groups); err != nil {
			h.clearCookie(w, r, oauth2StateCookieName)
			h.logger.ErrorContext(ctx, "webui oauth2 group sync failed", "provider", client.ID(), "username", user.Username, "error", err)
			h.renderError(w, r, http.StatusInternalServerError)
			return
		}
	}

	h.finishSignIn(w, r, "oauth2/"+client.ID(), user.ID, next, oauth2StateCookieName)
}
