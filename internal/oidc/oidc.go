// Package oidc implements the OpenID Connect authorization-code pieces shared
// by the device-flow verify page (internal/deviceflow) and the Web UI sign-in
// (internal/webui): discovery, authorization-URL construction, code exchange,
// userinfo lookup, username validation and first-sign-in user provisioning.
// It is deliberately transport-agnostic: callers own state/cookie handling and
// the session they establish on success.
package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/config"
	"github.com/TabbyML/protobay/internal/storage"
)

const (
	// DiscoveryTTL caches the provider discovery document.
	DiscoveryTTL = 1 * time.Hour
	// HTTPTimeout bounds each provider request.
	HTTPTimeout = 10 * time.Second
	// MaxResponseLen caps provider response bodies at 1 MiB.
	MaxResponseLen = 1 << 20
	// AuthorizeScope is the scope requested for userinfo sign-in.
	AuthorizeScope = "openid profile email"
)

// ErrNoAccount is returned by ResolveUser when the username has no account and
// AutoCreateUsers is false.
var ErrNoAccount = errors.New("oidc: no matching user account")

// ErrDeactivated is returned by ResolveUser for a deactivated account.
var ErrDeactivated = errors.New("oidc: user account is deactivated")

// ownerNamePattern matches the canonical registry owner-name rule
// (same regex as internal/registry/owners.go).
var ownerNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,47}$`)

// DiscoveryDoc is the subset of the provider's discovery document used here.
type DiscoveryDoc struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
}

// Client performs OpenID Connect protocol calls for one configured provider and
// redirect URL. It caches the discovery document in-process.
type Client struct {
	cfg         config.OIDCConfig
	redirectURL string
	now         func() time.Time
	httpClient  *http.Client

	discMu      sync.Mutex
	discDoc     *DiscoveryDoc
	discFetched time.Time
}

// New returns a Client for cfg whose authorization/token calls use redirectURL.
// A nil now uses time.Now.
func New(cfg config.OIDCConfig, redirectURL string, now func() time.Time) *Client {
	if now == nil {
		now = time.Now
	}
	return &Client{
		cfg:         cfg,
		redirectURL: redirectURL,
		now:         now,
		httpClient:  &http.Client{Timeout: HTTPTimeout},
	}
}

// ClientID returns the configured OAuth2 client ID.
func (c *Client) ClientID() string { return c.cfg.ClientID }

// RedirectURL returns the registered callback URL.
func (c *Client) RedirectURL() string { return c.redirectURL }

// GroupSyncEnabled reports whether IdP group synchronization is enabled.
func (c *Client) GroupSyncEnabled() bool { return c.cfg.GroupsClaim != "" }

// GroupSyncConfig returns the group-sync reconciliation settings for this client.
func (c *Client) GroupSyncConfig() auth.GroupSyncConfig {
	return auth.GroupSyncConfig{
		AdminGroups:        c.cfg.AdminGroups,
		OrgGroupMap:        c.cfg.OrgGroupMap,
		SyncRemoveUnlisted: c.cfg.SyncRemoveUnlisted,
	}
}

// Discover fetches and validates the provider discovery document, reusing the
// cached copy until DiscoveryTTL elapses.
func (c *Client) Discover(ctx context.Context) (DiscoveryDoc, error) {
	now := c.now().UTC()
	c.discMu.Lock()
	if c.discDoc != nil && now.Sub(c.discFetched) < DiscoveryTTL {
		doc := *c.discDoc
		c.discMu.Unlock()
		return doc, nil
	}
	c.discMu.Unlock()

	wellKnown := strings.TrimRight(c.cfg.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnown, nil)
	if err != nil {
		return DiscoveryDoc{}, fmt.Errorf("build oidc discovery request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return DiscoveryDoc{}, fmt.Errorf("fetch oidc discovery: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return DiscoveryDoc{}, fmt.Errorf("oidc discovery returned HTTP %d", resp.StatusCode)
	}
	var doc DiscoveryDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxResponseLen)).Decode(&doc); err != nil {
		return DiscoveryDoc{}, fmt.Errorf("decode oidc discovery: %w", err)
	}
	if err := validateEndpointURL(doc.AuthorizationEndpoint); err != nil {
		return DiscoveryDoc{}, fmt.Errorf("invalid authorization_endpoint: %w", err)
	}
	if err := validateEndpointURL(doc.TokenEndpoint); err != nil {
		return DiscoveryDoc{}, fmt.Errorf("invalid token_endpoint: %w", err)
	}
	if err := validateEndpointURL(doc.UserinfoEndpoint); err != nil {
		return DiscoveryDoc{}, fmt.Errorf("invalid userinfo_endpoint: %w", err)
	}

	c.discMu.Lock()
	c.discDoc = &doc
	c.discFetched = now
	c.discMu.Unlock()
	return doc, nil
}

func validateEndpointURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("must be a valid http(s) URL")
	}
	return nil
}

// AuthorizationURL builds the provider authorization-code redirect URL. A
// non-empty nonce and codeChallenge add the OIDC nonce and PKCE parameters.
func (c *Client) AuthorizationURL(doc DiscoveryDoc, state, nonce, codeChallenge string) (string, error) {
	authURL, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		return "", fmt.Errorf("parse authorization_endpoint: %w", err)
	}
	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", c.cfg.ClientID)
	q.Set("redirect_uri", c.redirectURL)
	q.Set("scope", AuthorizeScope)
	q.Set("state", state)
	if nonce != "" {
		q.Set("nonce", nonce)
	}
	if codeChallenge != "" {
		q.Set("code_challenge", codeChallenge)
		q.Set("code_challenge_method", "S256")
	}
	authURL.RawQuery = q.Encode()
	return authURL.String(), nil
}

// TokenResponse holds tokens returned by the OIDC token endpoint.
type TokenResponse struct {
	AccessToken string
	IDToken     string
}

// UserInfo holds the username and optional group memberships extracted from
// OIDC userinfo and ID token claims.
type UserInfo struct {
	Username string
	Groups   []string
}

// ExchangeCode trades an authorization code for an access token at
// tokenEndpoint, sending codeVerifier when non-empty (PKCE).
func (c *Client) ExchangeCode(ctx context.Context, tokenEndpoint, code, codeVerifier string) (string, error) {
	tok, err := c.ExchangeCodeForTokens(ctx, tokenEndpoint, code, codeVerifier)
	if err != nil {
		return "", err
	}
	return tok.AccessToken, nil
}

// ExchangeCodeForTokens trades an authorization code for the access token and
// optional ID token returned by tokenEndpoint, sending codeVerifier when
// non-empty (PKCE).
func (c *Client) ExchangeCodeForTokens(ctx context.Context, tokenEndpoint, code, codeVerifier string) (TokenResponse, error) {
	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {c.redirectURL},
	}
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return TokenResponse{}, fmt.Errorf("build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(c.cfg.ClientID, c.cfg.ClientSecret)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return TokenResponse{}, fmt.Errorf("exchange authorization code: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return TokenResponse{}, fmt.Errorf("token endpoint returned HTTP %d", resp.StatusCode)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxResponseLen)).Decode(&tok); err != nil {
		return TokenResponse{}, fmt.Errorf("decode token response: %w", err)
	}
	if tok.AccessToken == "" {
		return TokenResponse{}, errors.New("token response missing access_token")
	}
	return TokenResponse{AccessToken: tok.AccessToken, IDToken: tok.IDToken}, nil
}

// ParseIDTokenClaims decodes the JSON payload of a JWT ID token received
// directly from the provider's token endpoint. Returns nil if idToken is empty
// or not a valid 3-part JWS with a JSON object payload.
func ParseIDTokenClaims(idToken string) map[string]any {
	if idToken == "" {
		return nil
	}
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 || parts[1] == "" {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil
	}
	return claims
}

// FetchUsername reads the configured username claim from the userinfo endpoint.
func (c *Client) FetchUsername(ctx context.Context, userinfoEndpoint, accessToken string) (string, error) {
	info, err := c.FetchUserInfo(ctx, userinfoEndpoint, accessToken, "")
	if err != nil {
		return "", err
	}
	return info.Username, nil
}

// FetchUserInfo reads the configured username claim and, when GroupsClaim is
// configured, extracts group names from the userinfo response and optional ID
// token claims.
func (c *Client) FetchUserInfo(ctx context.Context, userinfoEndpoint, accessToken, idToken string) (UserInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, userinfoEndpoint, nil)
	if err != nil {
		return UserInfo{}, fmt.Errorf("build userinfo request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return UserInfo{}, fmt.Errorf("fetch userinfo: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return UserInfo{}, fmt.Errorf("userinfo endpoint returned HTTP %d", resp.StatusCode)
	}
	var claims map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxResponseLen)).Decode(&claims); err != nil {
		return UserInfo{}, fmt.Errorf("decode userinfo response: %w", err)
	}
	claimKey := c.cfg.UsernameClaim
	if claimKey == "" {
		claimKey = "preferred_username"
	}
	raw, ok := claims[claimKey]
	if !ok {
		return UserInfo{}, fmt.Errorf("userinfo missing claim %q", claimKey)
	}
	username, ok := raw.(string)
	if !ok || username == "" {
		return UserInfo{}, fmt.Errorf("userinfo claim %q is not a non-empty string", claimKey)
	}

	var groups []string
	if c.cfg.GroupsClaim != "" {
		userinfoGroups := auth.ExtractGroups(claims, c.cfg.GroupsClaim)
		var idTokenGroups []string
		if idToken != "" {
			idTokenGroups = auth.ExtractGroups(ParseIDTokenClaims(idToken), c.cfg.GroupsClaim)
		}
		groups = auth.MergeGroups(userinfoGroups, idTokenGroups)
	}

	return UserInfo{Username: username, Groups: groups}, nil
}

// ValidateUsername rejects usernames that do not match the registry owner-name
// rule or that collide with reserved routes.
func ValidateUsername(username string) error {
	if !ownerNamePattern.MatchString(username) {
		return fmt.Errorf("username claim %q does not match allowed owner name format", username)
	}
	if auth.IsReservedOwnerName(username) {
		return fmt.Errorf("username claim %q is reserved", username)
	}
	return nil
}

// ResolveUser maps a validated username to an existing account, creating one
// when AutoCreateUsers is set. It returns ErrNoAccount when no account exists
// and creation is disabled, and ErrDeactivated for a deactivated account.
func (c *Client) ResolveUser(ctx context.Context, meta storage.MetadataStore, username string) (storage.User, error) {
	user, err := meta.GetUserByUsername(ctx, username)
	if err != nil {
		if !errors.Is(err, storage.ErrNotFound) {
			return storage.User{}, err
		}
		if !c.cfg.AutoCreateUsers {
			return storage.User{}, ErrNoAccount
		}
		user, err = auth.CreateUser(ctx, meta, username, false)
		if err != nil {
			if errors.Is(err, storage.ErrAlreadyExists) {
				user, err = meta.GetUserByUsername(ctx, username)
			}
			if err != nil {
				return storage.User{}, err
			}
		}
	}
	if user.Deactivated {
		return storage.User{}, ErrDeactivated
	}
	return user, nil
}

// PublicBaseURL returns the scheme+host base for public URLs derived from
// server.public_host. An explicit http(s) scheme is preserved; otherwise the
// host defaults to localhost:8080 and gets an https:// scheme.
func PublicBaseURL(publicHost string) string {
	host := strings.TrimRight(strings.TrimSpace(publicHost), "/")
	if strings.HasPrefix(host, "https://") || strings.HasPrefix(host, "http://") {
		return host
	}
	if host == "" {
		host = "localhost:8080"
	}
	return "https://" + host
}
