package deviceflow

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/icycodes/protobuf-registry/internal/auth"
	"github.com/icycodes/protobuf-registry/internal/config"
	"github.com/icycodes/protobuf-registry/internal/storage"
)

const (
	oidcStateTTL       = 10 * time.Minute
	oidcTicketTTL      = 5 * time.Minute
	oidcDiscoveryTTL   = 1 * time.Hour
	oidcHTTPTimeout    = 10 * time.Second
	oidcMaxResponseLen = 1 << 20 // 1 MiB
	oidcStateNonceLen  = 16
)

// oidcOwnerNamePattern matches the canonical registry owner-name rule
// (same regex as internal/registry/owners.go).
var oidcOwnerNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,47}$`)

type oidcDiscoveryDoc struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
}

type oidcAuthenticator struct {
	meta        storage.MetadataStore
	cfg         config.OIDCConfig
	redirectURL string
	logger      *slog.Logger
	now         func() time.Time
	httpClient  *http.Client
	hmacKey     [32]byte

	discMu      sync.Mutex
	discDoc     *oidcDiscoveryDoc
	discFetched time.Time
}

func newOIDCAuthenticator(
	meta storage.MetadataStore,
	cfg config.OIDCConfig,
	redirectURL string,
	logger *slog.Logger,
	now func() time.Time,
) *oidcAuthenticator {
	if logger == nil {
		logger = slog.Default()
	}
	if now == nil {
		now = time.Now
	}
	return &oidcAuthenticator{
		meta:        meta,
		cfg:         cfg,
		redirectURL: redirectURL,
		logger:      logger,
		now:         now,
		httpClient:  &http.Client{Timeout: oidcHTTPTimeout},
		hmacKey:     sha256.Sum256([]byte("pbsr-oidc" + cfg.ClientSecret)),
	}
}

func (o *oidcAuthenticator) Name() string { return "oidc" }

// Authenticate validates the HMAC-signed approval_ticket carried by the
// POST /oauth2/device/verify confirmation form and returns the authenticated user.
func (o *oidcAuthenticator) Authenticate(ctx context.Context, r *http.Request) (storage.User, error) {
	ticket := strings.TrimSpace(r.PostForm.Get("approval_ticket"))
	formUserCode := NormalizeUserCode(r.PostForm.Get("user_code"))
	if ticket == "" || formUserCode == "" {
		return storage.User{}, errInvalidTicket
	}
	ticketUserCode, userID, err := o.verifyTicket(ticket)
	if err != nil || ticketUserCode != formUserCode {
		return storage.User{}, errInvalidTicket
	}
	user, err := o.meta.GetUserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return storage.User{}, errInvalidTicket
		}
		return storage.User{}, err
	}
	if user.Deactivated {
		return storage.User{}, errUserDeactivated
	}
	return user, nil
}

func (o *oidcAuthenticator) signToken(payload string) string {
	mac := hmac.New(sha256.New, o.hmacKey[:])
	_, _ = mac.Write([]byte(payload))
	sig := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (o *oidcAuthenticator) verifySignedToken(tok string) (string, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", false
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	mac := hmac.New(sha256.New, o.hmacKey[:])
	_, _ = mac.Write(payloadBytes)
	wantSig := mac.Sum(nil)
	if !hmac.Equal(gotSig, wantSig) {
		return "", false
	}
	return string(payloadBytes), true
}

func (o *oidcAuthenticator) signState(normUserCode string) (string, error) {
	nonce := make([]byte, oidcStateNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("deviceflow: generate oidc state nonce: %w", err)
	}
	exp := o.now().UTC().Add(oidcStateTTL).Unix()
	payload := fmt.Sprintf("state|%s|%d|%s", normUserCode, exp, base64.RawURLEncoding.EncodeToString(nonce))
	return o.signToken(payload), nil
}

func (o *oidcAuthenticator) verifyState(state string) (string, error) {
	payload, ok := o.verifySignedToken(state)
	if !ok {
		return "", errors.New("invalid state signature")
	}
	parts := strings.Split(payload, "|")
	if len(parts) != 4 || parts[0] != "state" {
		return "", errors.New("malformed state")
	}
	exp, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || o.now().UTC().Unix() > exp {
		return "", errors.New("expired state")
	}
	normUserCode := parts[1]
	if !IsValidUserCode(normUserCode) {
		return "", errors.New("invalid user code in state")
	}
	return normUserCode, nil
}

func (o *oidcAuthenticator) signTicket(normUserCode, userID string) string {
	exp := o.now().UTC().Add(oidcTicketTTL).Unix()
	payload := fmt.Sprintf("ticket|%s|%s|%d", normUserCode, userID, exp)
	return o.signToken(payload)
}

func (o *oidcAuthenticator) verifyTicket(ticket string) (normUserCode, userID string, err error) {
	payload, ok := o.verifySignedToken(ticket)
	if !ok {
		return "", "", errors.New("invalid ticket signature")
	}
	parts := strings.Split(payload, "|")
	if len(parts) != 4 || parts[0] != "ticket" {
		return "", "", errors.New("malformed ticket")
	}
	exp, err := strconv.ParseInt(parts[3], 10, 64)
	if err != nil || o.now().UTC().Unix() > exp {
		return "", "", errors.New("expired ticket")
	}
	if !IsValidUserCode(parts[1]) || parts[2] == "" {
		return "", "", errors.New("invalid ticket claims")
	}
	return parts[1], parts[2], nil
}

func (o *oidcAuthenticator) discover(ctx context.Context) (oidcDiscoveryDoc, error) {
	now := o.now().UTC()
	o.discMu.Lock()
	if o.discDoc != nil && now.Sub(o.discFetched) < oidcDiscoveryTTL {
		doc := *o.discDoc
		o.discMu.Unlock()
		return doc, nil
	}
	o.discMu.Unlock()

	wellKnown := strings.TrimRight(o.cfg.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnown, nil)
	if err != nil {
		return oidcDiscoveryDoc{}, fmt.Errorf("build oidc discovery request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := o.httpClient.Do(req)
	if err != nil {
		return oidcDiscoveryDoc{}, fmt.Errorf("fetch oidc discovery: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return oidcDiscoveryDoc{}, fmt.Errorf("oidc discovery returned HTTP %d", resp.StatusCode)
	}
	var doc oidcDiscoveryDoc
	if err := json.NewDecoder(io.LimitReader(resp.Body, oidcMaxResponseLen)).Decode(&doc); err != nil {
		return oidcDiscoveryDoc{}, fmt.Errorf("decode oidc discovery: %w", err)
	}
	if err := validateEndpointURL(doc.AuthorizationEndpoint); err != nil {
		return oidcDiscoveryDoc{}, fmt.Errorf("invalid authorization_endpoint: %w", err)
	}
	if err := validateEndpointURL(doc.TokenEndpoint); err != nil {
		return oidcDiscoveryDoc{}, fmt.Errorf("invalid token_endpoint: %w", err)
	}
	if err := validateEndpointURL(doc.UserinfoEndpoint); err != nil {
		return oidcDiscoveryDoc{}, fmt.Errorf("invalid userinfo_endpoint: %w", err)
	}

	o.discMu.Lock()
	o.discDoc = &doc
	o.discFetched = now
	o.discMu.Unlock()
	return doc, nil
}

func validateEndpointURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("must be a valid http(s) URL")
	}
	return nil
}

func (o *oidcAuthenticator) exchangeCode(ctx context.Context, tokenEndpoint, code string) (string, error) {
	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {o.redirectURL},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(o.cfg.ClientID, o.cfg.ClientSecret)

	resp, err := o.httpClient.Do(req)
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
	if err := json.NewDecoder(io.LimitReader(resp.Body, oidcMaxResponseLen)).Decode(&tok); err != nil {
		return "", fmt.Errorf("decode token response: %w", err)
	}
	if tok.AccessToken == "" {
		return "", errors.New("token response missing access_token")
	}
	return tok.AccessToken, nil
}

func (o *oidcAuthenticator) fetchUsername(ctx context.Context, userinfoEndpoint, accessToken string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, userinfoEndpoint, nil)
	if err != nil {
		return "", fmt.Errorf("build userinfo request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := o.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch userinfo: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("userinfo endpoint returned HTTP %d", resp.StatusCode)
	}
	var claims map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, oidcMaxResponseLen)).Decode(&claims); err != nil {
		return "", fmt.Errorf("decode userinfo response: %w", err)
	}
	claimKey := o.cfg.UsernameClaim
	if claimKey == "" {
		claimKey = "preferred_username"
	}
	raw, ok := claims[claimKey]
	if !ok {
		return "", fmt.Errorf("userinfo missing claim %q", claimKey)
	}
	username, ok := raw.(string)
	if !ok || username == "" {
		return "", fmt.Errorf("userinfo claim %q is not a non-empty string", claimKey)
	}
	return username, nil
}

func validateOIDCUsername(username string) error {
	if !oidcOwnerNamePattern.MatchString(username) {
		return fmt.Errorf("username claim %q does not match allowed owner name format", username)
	}
	if auth.IsReservedOwnerName(username) {
		return fmt.Errorf("username claim %q is reserved", username)
	}
	return nil
}

func (h *Handler) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	rawCode := strings.TrimSpace(r.URL.Query().Get("user_code"))
	normCode := NormalizeUserCode(rawCode)
	formattedCode := FormatUserCode(normCode)
	if !IsValidUserCode(normCode) {
		h.renderVerify(w, http.StatusBadRequest, verifyPageData{
			UserCode: formattedCode,
			Error:    "Invalid or expired verification code.",
		})
		return
	}

	ctx := r.Context()
	d, err := h.meta.GetDeviceAuthorizationByUserCode(ctx, normCode)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			h.renderVerify(w, http.StatusBadRequest, verifyPageData{
				UserCode: formattedCode,
				Error:    "Invalid or expired verification code.",
			})
			return
		}
		h.logger.ErrorContext(ctx, "lookup device authorization for oidc start", "error", err)
		h.renderVerify(w, http.StatusInternalServerError, verifyPageData{
			Error: "Unable to start SSO login.",
		})
		return
	}
	if d.Status != storage.DeviceAuthorizationPending || !h.now().UTC().Before(d.ExpireTime) {
		h.renderVerify(w, http.StatusBadRequest, verifyPageData{
			UserCode: formattedCode,
			Error:    "Invalid or expired verification code.",
		})
		return
	}

	doc, err := h.oidcAuth.discover(ctx)
	if err != nil {
		h.logger.ErrorContext(ctx, "oidc discovery failed", "error", err)
		h.renderVerify(w, http.StatusBadGateway, verifyPageData{
			UserCode:   formattedCode,
			ClientName: d.ClientName,
			Error:      "Unable to contact identity provider.",
		})
		return
	}

	state, err := h.oidcAuth.signState(normCode)
	if err != nil {
		h.logger.ErrorContext(ctx, "sign oidc state", "error", err)
		h.renderVerify(w, http.StatusInternalServerError, verifyPageData{
			Error: "Unable to start SSO login.",
		})
		return
	}

	authURL, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		h.logger.ErrorContext(ctx, "parse oidc authorization_endpoint", "error", err)
		h.renderVerify(w, http.StatusBadGateway, verifyPageData{
			Error: "Invalid identity provider configuration.",
		})
		return
	}
	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", h.oidcAuth.cfg.ClientID)
	q.Set("redirect_uri", h.oidcAuth.redirectURL)
	q.Set("scope", "openid profile email")
	q.Set("state", state)
	authURL.RawQuery = q.Encode()

	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, authURL.String(), http.StatusFound)
}

func (h *Handler) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if idpErr := q.Get("error"); idpErr != "" {
		h.renderVerify(w, http.StatusBadRequest, verifyPageData{
			Error: "SSO sign-in failed: " + idpErr,
		})
		return
	}

	code := strings.TrimSpace(q.Get("code"))
	state := strings.TrimSpace(q.Get("state"))
	if code == "" || state == "" {
		h.renderVerify(w, http.StatusBadRequest, verifyPageData{
			Error: "Missing authorization code or state.",
		})
		return
	}

	normCode, err := h.oidcAuth.verifyState(state)
	if err != nil {
		h.renderVerify(w, http.StatusBadRequest, verifyPageData{
			Error: "Invalid or expired SSO state.",
		})
		return
	}
	formattedCode := FormatUserCode(normCode)

	ctx := r.Context()
	d, err := h.meta.GetDeviceAuthorizationByUserCode(ctx, normCode)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			h.renderVerify(w, http.StatusBadRequest, verifyPageData{
				UserCode: formattedCode,
				Error:    "Invalid or expired verification code.",
			})
			return
		}
		h.logger.ErrorContext(ctx, "lookup device authorization for oidc callback", "error", err)
		h.renderVerify(w, http.StatusInternalServerError, verifyPageData{
			Error: "Unable to complete SSO login.",
		})
		return
	}
	if d.Status != storage.DeviceAuthorizationPending || !h.now().UTC().Before(d.ExpireTime) {
		h.renderVerify(w, http.StatusBadRequest, verifyPageData{
			UserCode:   formattedCode,
			ClientName: d.ClientName,
			Error:      "Invalid or expired verification code.",
		})
		return
	}

	doc, err := h.oidcAuth.discover(ctx)
	if err != nil {
		h.logger.ErrorContext(ctx, "oidc discovery failed on callback", "error", err)
		h.renderVerify(w, http.StatusBadGateway, verifyPageData{
			UserCode:   formattedCode,
			ClientName: d.ClientName,
			Error:      "Unable to contact identity provider.",
		})
		return
	}

	accessToken, err := h.oidcAuth.exchangeCode(ctx, doc.TokenEndpoint, code)
	if err != nil {
		h.logger.WarnContext(ctx, "oidc code exchange failed", "error", err)
		h.renderVerify(w, http.StatusBadGateway, verifyPageData{
			UserCode:   formattedCode,
			ClientName: d.ClientName,
			Error:      "Unable to exchange authorization code with identity provider.",
		})
		return
	}

	username, err := h.oidcAuth.fetchUsername(ctx, doc.UserinfoEndpoint, accessToken)
	if err != nil {
		h.logger.WarnContext(ctx, "oidc userinfo fetch failed", "error", err)
		h.renderVerify(w, http.StatusBadGateway, verifyPageData{
			UserCode:   formattedCode,
			ClientName: d.ClientName,
			Error:      "Unable to retrieve user identity from identity provider.",
		})
		return
	}

	if err := validateOIDCUsername(username); err != nil {
		h.logger.WarnContext(ctx, "oidc username claim rejected", "username", username, "error", err)
		h.renderVerify(w, http.StatusBadRequest, verifyPageData{
			UserCode:   formattedCode,
			ClientName: d.ClientName,
			Error:      "Identity provider returned an invalid or reserved username.",
		})
		return
	}

	user, err := h.meta.GetUserByUsername(ctx, username)
	if err != nil {
		if !errors.Is(err, storage.ErrNotFound) {
			h.logger.ErrorContext(ctx, "lookup user for oidc callback", "error", err)
			h.renderVerify(w, http.StatusInternalServerError, verifyPageData{
				UserCode:   formattedCode,
				ClientName: d.ClientName,
				Error:      "Unable to look up user account.",
			})
			return
		}
		if !h.oidcAuth.cfg.AutoCreateUsers {
			h.renderVerify(w, http.StatusForbidden, verifyPageData{
				UserCode:   formattedCode,
				ClientName: d.ClientName,
				Error:      "No registry account exists for this SSO user.",
			})
			return
		}
		user, err = auth.CreateUser(ctx, h.meta, username, false)
		if err != nil {
			if errors.Is(err, storage.ErrAlreadyExists) {
				user, err = h.meta.GetUserByUsername(ctx, username)
			}
			if err != nil {
				h.logger.ErrorContext(ctx, "auto-create oidc user", "username", username, "error", err)
				h.renderVerify(w, http.StatusInternalServerError, verifyPageData{
					UserCode:   formattedCode,
					ClientName: d.ClientName,
					Error:      "Unable to create user account.",
				})
				return
			}
		}
	}
	if user.Deactivated {
		h.renderVerify(w, http.StatusForbidden, verifyPageData{
			UserCode:   formattedCode,
			ClientName: d.ClientName,
			Error:      "This user account is deactivated.",
		})
		return
	}

	ticket := h.oidcAuth.signTicket(normCode, user.ID)
	h.renderVerify(w, http.StatusOK, verifyPageData{
		UserCode:       formattedCode,
		ClientName:     d.ClientName,
		Username:       user.Username,
		ApprovalTicket: ticket,
	})
}
