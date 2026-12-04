package deviceflow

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
	"time"

	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/config"
	"github.com/TabbyML/protobay/internal/oidc"
	"github.com/TabbyML/protobay/internal/storage"
)

const (
	oidcStateTTL      = 10 * time.Minute
	oidcTicketTTL     = 5 * time.Minute
	oidcStateNonceLen = 16
)

type oidcAuthenticator struct {
	meta    storage.MetadataStore
	client  *oidc.Client
	now     func() time.Time
	hmacKey [32]byte
}

func newOIDCAuthenticator(
	meta storage.MetadataStore,
	cfg config.OIDCConfig,
	redirectURL string,
	now func() time.Time,
) *oidcAuthenticator {
	if now == nil {
		now = time.Now
	}
	return &oidcAuthenticator{
		meta:    meta,
		client:  oidc.New(cfg, redirectURL, now),
		now:     now,
		hmacKey: sha256.Sum256([]byte("protobay-oidc" + cfg.ClientSecret)),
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

	doc, err := h.oidcAuth.client.Discover(ctx)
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

	authURL, err := h.oidcAuth.client.AuthorizationURL(doc, state, "", "")
	if err != nil {
		h.logger.ErrorContext(ctx, "build oidc authorization url", "error", err)
		h.renderVerify(w, http.StatusBadGateway, verifyPageData{
			Error: "Invalid identity provider configuration.",
		})
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, authURL, http.StatusFound)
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

	doc, err := h.oidcAuth.client.Discover(ctx)
	if err != nil {
		h.logger.ErrorContext(ctx, "oidc discovery failed on callback", "error", err)
		h.renderVerify(w, http.StatusBadGateway, verifyPageData{
			UserCode:   formattedCode,
			ClientName: d.ClientName,
			Error:      "Unable to contact identity provider.",
		})
		return
	}

	tokens, err := h.oidcAuth.client.ExchangeCodeForTokens(ctx, doc.TokenEndpoint, code, "")
	if err != nil {
		h.logger.WarnContext(ctx, "oidc code exchange failed", "error", err)
		h.renderVerify(w, http.StatusBadGateway, verifyPageData{
			UserCode:   formattedCode,
			ClientName: d.ClientName,
			Error:      "Unable to exchange authorization code with identity provider.",
		})
		return
	}

	info, err := h.oidcAuth.client.FetchUserInfo(ctx, doc.UserinfoEndpoint, tokens.AccessToken, tokens.IDToken)
	if err != nil {
		h.logger.WarnContext(ctx, "oidc userinfo fetch failed", "error", err)
		h.renderVerify(w, http.StatusBadGateway, verifyPageData{
			UserCode:   formattedCode,
			ClientName: d.ClientName,
			Error:      "Unable to retrieve user identity from identity provider.",
		})
		return
	}

	username := info.Username
	if err := oidc.ValidateUsername(username); err != nil {
		h.logger.WarnContext(ctx, "oidc username claim rejected", "username", username, "error", err)
		h.renderVerify(w, http.StatusBadRequest, verifyPageData{
			UserCode:   formattedCode,
			ClientName: d.ClientName,
			Error:      "Identity provider returned an invalid or reserved username.",
		})
		return
	}

	user, err := h.oidcAuth.client.ResolveUser(ctx, h.meta, username)
	switch {
	case errors.Is(err, oidc.ErrNoAccount):
		h.renderVerify(w, http.StatusForbidden, verifyPageData{
			UserCode:   formattedCode,
			ClientName: d.ClientName,
			Error:      "No registry account exists for this SSO user.",
		})
		return
	case errors.Is(err, oidc.ErrDeactivated):
		h.renderVerify(w, http.StatusForbidden, verifyPageData{
			UserCode:   formattedCode,
			ClientName: d.ClientName,
			Error:      "This user account is deactivated.",
		})
		return
	case err != nil:
		h.logger.ErrorContext(ctx, "resolve oidc user", "username", username, "error", err)
		h.renderVerify(w, http.StatusInternalServerError, verifyPageData{
			UserCode:   formattedCode,
			ClientName: d.ClientName,
			Error:      "Unable to resolve user account.",
		})
		return
	}

	if h.oidcAuth.client.GroupSyncEnabled() {
		if err := auth.SyncUserGroups(ctx, h.meta, h.oidcAuth.client.GroupSyncConfig(), user, info.Groups); err != nil {
			h.logger.ErrorContext(ctx, "deviceflow oidc group sync failed", "username", user.Username, "error", err)
			h.renderVerify(w, http.StatusInternalServerError, verifyPageData{
				UserCode:   formattedCode,
				ClientName: d.ClientName,
				Error:      "Unable to synchronize user group memberships.",
			})
			return
		}
	}

	ticket := h.oidcAuth.signTicket(normCode, user.ID)
	h.renderVerify(w, http.StatusOK, verifyPageData{
		UserCode:       formattedCode,
		ClientName:     d.ClientName,
		Username:       user.Username,
		ApprovalTicket: ticket,
	})
}
