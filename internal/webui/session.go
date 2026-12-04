package webui

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/storage"
)

const (
	// sessionCookieName holds the HMAC-signed browser session.
	sessionCookieName = "protobay_session"
	// loginCSRFCookieName holds the random value the sign-in form's CSRF token is bound to.
	loginCSRFCookieName = "protobay_login_csrf"
	// oidcStateCookieName holds the nonce the Web UI OIDC state is bound to
	// (double-submit CSRF protection for the callback).
	oidcStateCookieName = "protobay_oidc_state"
	// oauth2StateCookieName holds the nonce the Web UI OAuth2 state is bound to.
	oauth2StateCookieName = "protobay_oauth2_state"
	// loginCSRFTTL bounds how long a rendered sign-in form stays submittable.
	loginCSRFTTL = time.Hour

	// defaultSessionTTL applies when Options.SessionTTL is zero.
	defaultSessionTTL = 12 * time.Hour
	// defaultSessionPruneInterval bounds how often expired web_sessions rows
	// are opportunistically pruned on sign-in.
	defaultSessionPruneInterval = 5 * time.Minute
	// sessionKeyBytes is the size of the random key generated when no secret is configured.
	sessionKeyBytes = 32
	// sessionNonceBytes is the random part of a session (256 bits, unguessable).
	sessionNonceBytes = 32
	// sessionVersion prefixes the signed payload so the format can change safely.
	sessionVersion = "v1"
)

// HMAC purposes keep tokens of one kind from being replayed as another.
const (
	purposeSession            = "session"
	purposeLoginCSRF          = "login-csrf"
	purposeLogoutCSRF         = "logout-csrf"
	purposeTokensCSRF         = "tokens-csrf"
	purposeNewCSRF            = "new-csrf"
	purposeModuleSettingsCSRF = "module-settings-csrf"
	purposeOrgSettingsCSRF    = "org-settings-csrf"
	purposeOIDCState          = "oidc-state"
	purposeOAuth2State        = "oauth2-state"
)

// session is a verified browser session. The cookie carries the user ID,
// a random 32-byte base64url session ID (Nonce), and issue/expiry times,
// signed with HMAC-SHA256. When a MetadataStore is configured, Nonce is also
// persisted in web_sessions for server-side revocation across replicas.
type session struct {
	UserID    string
	Nonce     string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// sessionManager signs and verifies session cookies and CSRF tokens. When meta
// is non-nil, sessions are persisted in web_sessions so sign-out, user
// deletion, and password changes revoke cookies immediately across all
// replicas; forged or expired cookies are still rejected by HMAC verification
// before touching the database. When meta is nil, an in-memory revocation map
// serves as a single-process fallback.
type sessionManager struct {
	key           []byte
	ttl           time.Duration
	now           func() time.Time
	meta          storage.MetadataStore
	pruneInterval time.Duration

	mu        sync.Mutex
	revoked   map[string]time.Time // nonce => session expiry (fallback when meta == nil)
	lastPrune time.Time
}

// newSessionManager returns a store-less manager keyed by secret, or by a
// random key when secret is empty.
func newSessionManager(secret []byte, ttl time.Duration) *sessionManager {
	return newSessionManagerWithStore(secret, ttl, nil)
}

// newSessionManagerWithStore returns a sessionManager backed by meta when
// non-nil, keyed by secret (or a random key when secret is empty).
func newSessionManagerWithStore(secret []byte, ttl time.Duration, meta storage.MetadataStore) *sessionManager {
	key := secret
	if len(key) == 0 {
		key = make([]byte, sessionKeyBytes)
		if _, err := rand.Read(key); err != nil {
			panic(fmt.Sprintf("webui: generate session key: %v", err))
		}
	}
	if ttl <= 0 {
		ttl = defaultSessionTTL
	}
	return &sessionManager{
		key:           key,
		ttl:           ttl,
		now:           time.Now,
		meta:          meta,
		pruneInterval: defaultSessionPruneInterval,
		revoked:       map[string]time.Time{},
	}
}

// mac returns the base64url HMAC-SHA256 of payload under purpose.
func (m *sessionManager) mac(purpose, payload string) string {
	h := hmac.New(sha256.New, m.key)
	h.Write([]byte(purpose))
	h.Write([]byte{0})
	h.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// validMAC reports in constant time whether got is the MAC of payload under purpose.
func (m *sessionManager) validMAC(purpose, payload, got string) bool {
	return hmac.Equal([]byte(m.mac(purpose, payload)), []byte(got))
}

// issue creates a new session for userID and returns its cookie value. Every
// sign-in gets a fresh nonce, so a pre-set cookie can never be fixated.
func (m *sessionManager) issue(userID string) (string, session, error) {
	nonce, err := randomToken(sessionNonceBytes)
	if err != nil {
		return "", session{}, err
	}
	now := m.now().UTC().Truncate(time.Second)
	s := session{UserID: userID, Nonce: nonce, IssuedAt: now, ExpiresAt: now.Add(m.ttl)}
	payload := strings.Join([]string{
		sessionVersion, userID, nonce,
		strconv.FormatInt(s.IssuedAt.Unix(), 10), strconv.FormatInt(s.ExpiresAt.Unix(), 10),
	}, "|")
	encoded := base64.RawURLEncoding.EncodeToString([]byte(payload))
	return encoded + "." + m.mac(purposeSession, encoded), s, nil
}

// parse verifies a session cookie value: signature, format, expiry and that
// the session was not signed out.
func (m *sessionManager) parse(value string) (session, bool) {
	encoded, sig, ok := strings.Cut(value, ".")
	if !ok || !m.validMAC(purposeSession, encoded, sig) {
		return session{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return session{}, false
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) != 5 || parts[0] != sessionVersion || parts[1] == "" || parts[2] == "" {
		return session{}, false
	}
	issued, err1 := strconv.ParseInt(parts[3], 10, 64)
	expires, err2 := strconv.ParseInt(parts[4], 10, 64)
	if err1 != nil || err2 != nil {
		return session{}, false
	}
	s := session{UserID: parts[1], Nonce: parts[2], IssuedAt: time.Unix(issued, 0).UTC(), ExpiresAt: time.Unix(expires, 0).UTC()}
	if !m.now().Before(s.ExpiresAt) {
		return session{}, false
	}
	m.mu.Lock()
	_, revoked := m.revoked[s.Nonce]
	m.mu.Unlock()
	if revoked {
		return session{}, false
	}
	return s, true
}

// create issues a new session cookie and, when a MetadataStore is configured,
// persists its session ID in web_sessions.
func (m *sessionManager) create(ctx context.Context, userID string) (string, session, error) {
	value, s, err := m.issue(userID)
	if err != nil {
		return "", session{}, err
	}
	if m.meta != nil {
		if err := m.meta.CreateWebSession(ctx, storage.WebSession{
			ID:        s.Nonce,
			UserID:    s.UserID,
			ExpiresAt: s.ExpiresAt,
			CreatedAt: s.IssuedAt,
		}); err != nil {
			return "", session{}, fmt.Errorf("create web session: %w", err)
		}
	}
	return value, s, nil
}

// maybePrune deletes expired web_sessions rows at most once per pruneInterval.
func (m *sessionManager) maybePrune(ctx context.Context) error {
	if m.meta == nil {
		return nil
	}
	now := m.now().UTC()
	m.mu.Lock()
	if !m.lastPrune.IsZero() && now.Sub(m.lastPrune) < m.pruneInterval {
		m.mu.Unlock()
		return nil
	}
	m.lastPrune = now
	m.mu.Unlock()
	_, err := m.meta.DeleteExpiredWebSessions(ctx, now)
	return err
}

// verify checks a session cookie's HMAC signature, format, and expiry first
// (rejecting forged or expired cookies without hitting the database), then
// confirms the session ID still exists and is unexpired in web_sessions when
// a MetadataStore is configured.
func (m *sessionManager) verify(ctx context.Context, value string) (session, bool, error) {
	s, ok := m.parse(value)
	if !ok {
		return session{}, false, nil
	}
	if m.meta == nil {
		return s, true, nil
	}
	ws, err := m.meta.GetWebSession(ctx, s.Nonce)
	if errors.Is(err, storage.ErrNotFound) {
		return session{}, false, nil
	}
	if err != nil {
		return session{}, false, err
	}
	if ws.UserID != s.UserID || !m.now().Before(ws.ExpiresAt) {
		return session{}, false, nil
	}
	return s, true, nil
}

// revokeSession deletes s from web_sessions when backed by a MetadataStore,
// or records it in the in-memory revocation map otherwise.
func (m *sessionManager) revokeSession(ctx context.Context, s session) error {
	if m.meta != nil {
		return m.meta.DeleteWebSession(ctx, s.Nonce)
	}
	m.revoke(s)
	return nil
}

// revoke rejects s from now on in memory and forgets revocations that have expired.
func (m *sessionManager) revoke(s session) {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for nonce, exp := range m.revoked {
		if !now.Before(exp) {
			delete(m.revoked, nonce)
		}
	}
	m.revoked[s.Nonce] = s.ExpiresAt
}

// logoutCSRFToken is the sign-out form token bound to session s.
func (m *sessionManager) logoutCSRFToken(s session) string {
	return m.mac(purposeLogoutCSRF, s.Nonce)
}

// tokensCSRFToken is the /settings/tokens form token bound to session s.
func (m *sessionManager) tokensCSRFToken(s session) string {
	return m.mac(purposeTokensCSRF, s.Nonce)
}

// newCSRFToken is the /new form token bound to session s.
func (m *sessionManager) newCSRFToken(s session) string {
	return m.mac(purposeNewCSRF, s.Nonce)
}

// moduleSettingsCSRFToken is the /{owner}/{module}/settings form token bound to session s and moduleID.
func (m *sessionManager) moduleSettingsCSRFToken(s session, moduleID string) string {
	return m.mac(purposeModuleSettingsCSRF, s.Nonce+"|"+moduleID)
}

// orgSettingsCSRFToken is the /{org}/settings form token bound to session s and orgID.
func (m *sessionManager) orgSettingsCSRFToken(s session, orgID string) string {
	return m.mac(purposeOrgSettingsCSRF, s.Nonce+"|"+orgID)
}

// loginCSRFToken is the sign-in form token bound to the login CSRF cookie value.
func (m *sessionManager) loginCSRFToken(cookieValue string) string {
	return m.mac(purposeLoginCSRF, cookieValue)
}

// randomToken returns n random bytes as unpadded base64url.
func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("webui: generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// viewer is the signed-in user of a request, available to page templates.
// The zero value is an anonymous visitor.
type viewer struct {
	Username string
	// CSRFToken is the token of the sign-out form.
	CSRFToken string
	session   session
}

type viewerContextKey struct{}

func withViewer(ctx context.Context, v viewer) context.Context {
	return context.WithValue(ctx, viewerContextKey{}, v)
}

func viewerFrom(ctx context.Context) viewer {
	v, _ := ctx.Value(viewerContextKey{}).(viewer)
	return v
}

// issueSession creates a signed session cookie (persisted in web_sessions when
// meta is configured) and opportunistically prunes expired session rows.
func (h *Handler) issueSession(ctx context.Context, userID string) (string, session, error) {
	value, s, err := h.sessions.create(ctx, userID)
	if err != nil {
		return "", session{}, err
	}
	if pruneErr := h.sessions.maybePrune(ctx); pruneErr != nil {
		h.logger.WarnContext(ctx, "webui prune expired sessions failed", "error", pruneErr)
	}
	return value, s, nil
}

// sessionPrincipal resolves the request's session cookie. A missing, invalid,
// expired or signed-out cookie, or one whose user was deleted or deactivated,
// yields the anonymous principal; clear reports whether a cookie should be
// cleared. The user is re-read on every request so deactivation and admin
// changes apply immediately.
func (h *Handler) sessionPrincipal(r *http.Request) (p auth.Principal, v viewer, clear bool, err error) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return auth.Principal{}, viewer{}, false, nil
	}
	s, ok, err := h.sessions.verify(r.Context(), c.Value)
	if err != nil {
		return auth.Principal{}, viewer{}, false, fmt.Errorf("verify session: %w", err)
	}
	if !ok {
		return auth.Principal{}, viewer{}, true, nil
	}
	user, err := h.meta.GetUserByID(r.Context(), s.UserID)
	if errors.Is(err, storage.ErrNotFound) {
		return auth.Principal{}, viewer{}, true, nil
	}
	if err != nil {
		return auth.Principal{}, viewer{}, false, fmt.Errorf("load session user: %w", err)
	}
	if user.Deactivated {
		return auth.Principal{}, viewer{}, true, nil
	}
	p = auth.Principal{UserID: user.ID, Username: user.Username, Admin: user.Admin}
	return p, viewer{Username: user.Username, CSRFToken: h.sessions.logoutCSRFToken(s), session: s}, false, nil
}

// AuthenticateSession verifies the Web UI session cookie on r and returns the
// active (non-deactivated) user. Authorization headers are ignored.
func (h *Handler) AuthenticateSession(r *http.Request) (storage.User, bool) {
	if h == nil {
		return storage.User{}, false
	}
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return storage.User{}, false
	}
	s, ok, err := h.sessions.verify(r.Context(), c.Value)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "webui authenticate session verify failed", "error", err)
		return storage.User{}, false
	}
	if !ok {
		return storage.User{}, false
	}
	user, err := h.meta.GetUserByID(r.Context(), s.UserID)
	if err != nil {
		if !errors.Is(err, storage.ErrNotFound) {
			h.logger.ErrorContext(r.Context(), "webui authenticate session lookup failed", "error", err)
		}
		return storage.User{}, false
	}
	if user.Deactivated {
		return storage.User{}, false
	}
	return user, true
}

// secureCookies reports whether cookies on r get the Secure attribute: when
// the server terminates TLS (configured or observed on the request).
func (h *Handler) secureCookies(r *http.Request) bool {
	return h.opts.SecureCookies || r.TLS != nil
}

// setCookie sets an HttpOnly, SameSite=Lax cookie on path "/". maxAge < 0 deletes it.
func (h *Handler) setCookie(w http.ResponseWriter, r *http.Request, name, value string, maxAge time.Duration) {
	c := &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   h.secureCookies(r),
		SameSite: http.SameSiteLaxMode,
	}
	if maxAge < 0 {
		c.Value = ""
		c.MaxAge = -1
		c.Expires = time.Unix(0, 0)
	} else {
		c.MaxAge = int(maxAge / time.Second)
		c.Expires = h.sessions.now().Add(maxAge)
	}
	removeSetCookie(w.Header(), name)
	http.SetCookie(w, c)
}

// removeSetCookie drops Set-Cookie headers already queued for name, so a
// response never carries two conflicting values for one cookie.
func removeSetCookie(hdr http.Header, name string) {
	prefix := name + "="
	var kept []string
	for _, v := range hdr.Values("Set-Cookie") {
		if !strings.HasPrefix(v, prefix) {
			kept = append(kept, v)
		}
	}
	hdr.Del("Set-Cookie")
	for _, v := range kept {
		hdr.Add("Set-Cookie", v)
	}
}

func (h *Handler) clearCookie(w http.ResponseWriter, r *http.Request, name string) {
	h.setCookie(w, r, name, "", -1)
}
