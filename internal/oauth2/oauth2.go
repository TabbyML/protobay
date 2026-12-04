// Package oauth2 implements a generic OAuth2 authorization-code client for
// providers that expose no OIDC discovery (GitHub, GitLab, Gitea, ...): the
// authorization redirect, the code exchange and a JSON userinfo lookup. It
// resolves a provider account to a protobay user and persists the
// (provider, subject) link so a returning account keeps the same user. Callers
// own state/cookie handling and the session they establish on success.
package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/config"
	"github.com/TabbyML/protobay/internal/storage"
)

const (
	// HTTPTimeout bounds each provider request.
	HTTPTimeout = 10 * time.Second
	// MaxResponseLen caps provider response bodies at 1 MiB.
	MaxResponseLen = 1 << 20
	// DefaultUsernameClaim is used when the provider sets no username_claim.
	DefaultUsernameClaim = "username"
	// DefaultSubjectClaim is used when the provider sets no subject_claim.
	DefaultSubjectClaim = "sub"
)

var (
	// ErrNoAccount is returned by ResolveUser when the username has no account
	// and AutoCreateUsers is false.
	ErrNoAccount = errors.New("oauth2: no matching user account")
	// ErrDeactivated is returned by ResolveUser for a deactivated account.
	ErrDeactivated = errors.New("oauth2: user account is deactivated")
	// ErrIdentityConflict is returned by ResolveUser when the username already
	// belongs to a different provider account.
	ErrIdentityConflict = errors.New("oauth2: username already linked to another identity")
)

// Client performs OAuth2 protocol calls for one configured provider and
// redirect URL.
type Client struct {
	cfg         config.OAuth2Provider
	redirectURL string
	httpClient  *http.Client
}

// New returns a Client for cfg whose authorization/token calls use redirectURL.
func New(cfg config.OAuth2Provider, redirectURL string) *Client {
	return &Client{
		cfg:         cfg,
		redirectURL: redirectURL,
		httpClient:  &http.Client{Timeout: HTTPTimeout},
	}
}

// ID returns the provider id (the URL segment in /login/oauth2/<id>/...).
func (c *Client) ID() string { return c.cfg.ID }

// Name returns the provider display name.
func (c *Client) Name() string { return c.cfg.Name }

// PKCE reports whether the provider requires/accepts PKCE.
func (c *Client) PKCE() bool { return c.cfg.PKCE }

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

// AuthorizationURL builds the provider authorization-code redirect URL. A
// non-empty codeChallenge adds the PKCE S256 parameters.
func (c *Client) AuthorizationURL(state, codeChallenge string) (string, error) {
	authURL, err := url.Parse(c.cfg.AuthorizationEndpoint)
	if err != nil || authURL.Host == "" {
		return "", fmt.Errorf("parse authorization_endpoint: %q is not an absolute URL", c.cfg.AuthorizationEndpoint)
	}
	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", c.cfg.ClientID)
	q.Set("redirect_uri", c.redirectURL)
	if len(c.cfg.Scopes) > 0 {
		q.Set("scope", strings.Join(c.cfg.Scopes, " "))
	}
	q.Set("state", state)
	if codeChallenge != "" {
		q.Set("code_challenge", codeChallenge)
		q.Set("code_challenge_method", "S256")
	}
	authURL.RawQuery = q.Encode()
	return authURL.String(), nil
}

// ExchangeCode trades an authorization code for an access token. Client
// credentials are sent in the application/x-www-form-urlencoded request body
// (RFC 6749 §2.3.1, required by GitHub and accepted by GitLab/Gitea);
// codeVerifier is sent when non-empty (PKCE).
func (c *Client) ExchangeCode(ctx context.Context, code, codeVerifier string) (string, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {c.redirectURL},
		"client_id":     {c.cfg.ClientID},
		"client_secret": {c.cfg.ClientSecret},
	}
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("exchange authorization code: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token endpoint returned HTTP %d", resp.StatusCode)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxResponseLen)).Decode(&tok); err != nil {
		return "", fmt.Errorf("decode token response: %w", err)
	}
	if tok.AccessToken == "" {
		return "", errors.New("token response missing access_token")
	}
	return tok.AccessToken, nil
}

// Identity holds the user identity and optional group memberships fetched from
// an OAuth2 provider.
type Identity struct {
	Username string
	Subject  string
	Groups   []string
}

// FetchIdentity reads the configured username and subject claims from the
// userinfo endpoint. Numeric claims (such as GitHub's "id") are stringified.
func (c *Client) FetchIdentity(ctx context.Context, accessToken string) (username, subject string, err error) {
	id, err := c.FetchUserInfo(ctx, accessToken)
	if err != nil {
		return "", "", err
	}
	return id.Username, id.Subject, nil
}

// FetchUserInfo reads the configured username and subject claims from the
// userinfo endpoint, and when GroupsClaim is set also extracts group names
// (from userinfo JSON, or from GitHub's /user/orgs endpoint when configured
// with github_orgs or the github preset's teams claim).
func (c *Client) FetchUserInfo(ctx context.Context, accessToken string) (Identity, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.UserinfoEndpoint, nil)
	if err != nil {
		return Identity{}, fmt.Errorf("build userinfo request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "protobay")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return Identity{}, fmt.Errorf("fetch userinfo: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return Identity{}, fmt.Errorf("userinfo endpoint returned HTTP %d", resp.StatusCode)
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, MaxResponseLen))
	dec.UseNumber()
	var claims map[string]any
	if err := dec.Decode(&claims); err != nil {
		return Identity{}, fmt.Errorf("decode userinfo response: %w", err)
	}
	username, err := claimString(claims, c.claimKey(c.cfg.UsernameClaim, DefaultUsernameClaim))
	if err != nil {
		return Identity{}, err
	}
	subject, err := claimString(claims, c.claimKey(c.cfg.SubjectClaim, DefaultSubjectClaim))
	if err != nil {
		return Identity{}, err
	}

	var groups []string
	if c.cfg.GroupsClaim != "" {
		if c.usesGitHubOrgs() {
			groups, err = c.fetchGitHubOrgs(ctx, accessToken)
			if err != nil {
				return Identity{}, err
			}
		} else {
			groups = auth.ExtractGroups(claims, c.cfg.GroupsClaim)
		}
	}

	return Identity{Username: username, Subject: subject, Groups: groups}, nil
}

func (c *Client) usesGitHubOrgs() bool {
	return c.cfg.GroupsClaim == "github_orgs" ||
		(strings.EqualFold(c.cfg.ID, "github") && c.cfg.GroupsClaim == "teams")
}

func githubOrgsEndpoint(userinfoEndpoint string) (string, error) {
	u, err := url.Parse(userinfoEndpoint)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("parse userinfo_endpoint: %q is not an absolute URL", userinfoEndpoint)
	}
	trimmed := strings.TrimRight(u.Path, "/")
	if strings.HasSuffix(trimmed, "/user") {
		u.Path = trimmed + "/orgs"
	} else {
		u.Path = "/user/orgs"
	}
	u.RawQuery = "per_page=100"
	u.Fragment = ""
	return u.String(), nil
}

func (c *Client) fetchGitHubOrgs(ctx context.Context, accessToken string) ([]string, error) {
	orgsURL, err := githubOrgsEndpoint(c.cfg.UserinfoEndpoint)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, orgsURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build github orgs request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "protobay")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch github orgs: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github orgs endpoint returned HTTP %d", resp.StatusCode)
	}
	var orgs []struct {
		Login string `json:"login"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxResponseLen)).Decode(&orgs); err != nil {
		return nil, fmt.Errorf("decode github orgs response: %w", err)
	}
	names := make([]string, 0, len(orgs))
	for _, o := range orgs {
		if o.Login != "" {
			names = append(names, o.Login)
		}
	}
	return auth.MergeGroups(names), nil
}

func (c *Client) claimKey(configured, fallback string) string {
	if configured != "" {
		return configured
	}
	return fallback
}

// claimString reads key from claims, accepting JSON strings and numbers.
func claimString(claims map[string]any, key string) (string, error) {
	raw, ok := claims[key]
	if !ok {
		return "", fmt.Errorf("userinfo missing claim %q", key)
	}
	switch v := raw.(type) {
	case string:
		if v == "" {
			return "", fmt.Errorf("userinfo claim %q is empty", key)
		}
		return v, nil
	case json.Number:
		if v.String() == "" {
			return "", fmt.Errorf("userinfo claim %q is empty", key)
		}
		return v.String(), nil
	default:
		return "", fmt.Errorf("userinfo claim %q is not a string or number", key)
	}
}

// ResolveUser maps a provider account to an existing protobay account, creating
// one when AutoCreateUsers is set. A returning (provider, subject) resolves to
// the same account regardless of the username the provider now reports. It
// returns ErrNoAccount when no account exists and creation is disabled,
// ErrDeactivated for a deactivated account and ErrIdentityConflict when the
// username already belongs to a different provider account.
func (c *Client) ResolveUser(ctx context.Context, meta storage.MetadataStore, username, subject string) (storage.User, error) {
	if id, err := meta.GetExternalIdentity(ctx, c.cfg.ID, subject); err == nil {
		user, err := meta.GetUserByID(ctx, id.UserID)
		if err == nil {
			if user.Deactivated {
				return storage.User{}, ErrDeactivated
			}
			return user, nil
		}
		if !errors.Is(err, storage.ErrNotFound) {
			return storage.User{}, err
		}
		// The linked user is gone; fall through and re-link below.
	} else if !errors.Is(err, storage.ErrNotFound) {
		return storage.User{}, err
	}

	user, err := meta.GetUserByUsername(ctx, username)
	switch {
	case errors.Is(err, storage.ErrNotFound):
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
	case err != nil:
		return storage.User{}, err
	}

	// A user may only be linked to one external account (multi-IdP linking is
	// out of scope), so a second provider cannot claim the same username.
	if existing, err := meta.GetExternalIdentityByUser(ctx, user.ID); err == nil {
		if existing.Provider != c.cfg.ID || existing.Subject != subject {
			return storage.User{}, ErrIdentityConflict
		}
	} else if !errors.Is(err, storage.ErrNotFound) {
		return storage.User{}, err
	}
	if user.Deactivated {
		return storage.User{}, ErrDeactivated
	}

	identity := storage.ExternalIdentity{
		Provider:   c.cfg.ID,
		Subject:    subject,
		UserID:     user.ID,
		CreateTime: time.Now().UTC(),
	}
	if err := meta.CreateExternalIdentity(ctx, identity); err != nil {
		if !errors.Is(err, storage.ErrAlreadyExists) {
			return storage.User{}, err
		}
		// A concurrent sign-in created the link first: accept it only when it
		// points at the same user.
		got, getErr := meta.GetExternalIdentity(ctx, c.cfg.ID, subject)
		if getErr != nil || got.UserID != user.ID {
			return storage.User{}, ErrIdentityConflict
		}
	}
	return user, nil
}
