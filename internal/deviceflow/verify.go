package deviceflow

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/TabbyML/protobay/internal/loginthrottle"
	"github.com/TabbyML/protobay/internal/storage"
)

const (
	deviceCSRFCookieName = "protobay_device_csrf"
	deviceCSRFTTL        = time.Hour
	deviceCSRFNonceBytes = 32
	maxVerifyFormBytes   = 64 << 10
)

var deviceCSRFValueLen = base64.RawURLEncoding.EncodedLen(deviceCSRFNonceBytes)

var (
	errInvalidCredentials = errors.New("deviceflow: invalid credentials")
	errUserDeactivated    = errors.New("deviceflow: user deactivated")
	errInvalidTicket      = errors.New("deviceflow: invalid or expired approval ticket")
)

// Authenticator verifies an interactive user's identity during device-flow
// verification and returns the authenticated active user.
type Authenticator interface {
	Name() string
	Authenticate(ctx context.Context, r *http.Request) (storage.User, error)
}

type passwordAuthenticator struct {
	meta storage.MetadataStore
}

func (p *passwordAuthenticator) Name() string { return "password" }

func (p *passwordAuthenticator) Authenticate(ctx context.Context, r *http.Request) (storage.User, error) {
	username := strings.TrimSpace(r.PostForm.Get("username"))
	password := r.PostForm.Get("password")
	if username == "" || password == "" {
		return storage.User{}, errInvalidCredentials
	}

	user, err := p.meta.GetUserByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return storage.User{}, errInvalidCredentials
		}
		return storage.User{}, err
	}
	hash, err := p.meta.GetUserPasswordHash(ctx, user.ID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return storage.User{}, errInvalidCredentials
		}
		return storage.User{}, err
	}
	if !VerifyPassword(hash, password) {
		return storage.User{}, errInvalidCredentials
	}
	if user.Deactivated {
		return storage.User{}, errUserDeactivated
	}
	return user, nil
}

type verifyOAuth2Link struct {
	ID       string
	Name     string
	StartURL string
}

type verifyPageData struct {
	UserCode         string
	ClientName       string
	Username         string
	Error            string
	OIDCEnabled      bool
	OAuth2Links      []verifyOAuth2Link
	PasswordDisabled bool
	ApprovalTicket   string
	SessionSignedIn  bool
	SessionCSRFToken string
	CodeEditable     bool
	Done             bool
	Approved         bool
}

func setVerifySecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Add("Vary", "Cookie")
}

func (h *Handler) signVerifyCSRF(cookieValue, userID string) string {
	mac := hmac.New(sha256.New, h.csrfKey[:])
	_, _ = mac.Write([]byte("device-verify-csrf\x00"))
	_, _ = mac.Write([]byte(userID))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(cookieValue))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (h *Handler) verifyVerifyCSRF(cookieValue, userID, got string) bool {
	if cookieValue == "" || userID == "" || got == "" {
		return false
	}
	want := h.signVerifyCSRF(cookieValue, userID)
	return hmac.Equal([]byte(want), []byte(got))
}

func (h *Handler) secureCookies(r *http.Request) bool {
	return h.cfg.Server.TLS.CertFile != "" || r.TLS != nil
}

func (h *Handler) ensureVerifyCSRF(w http.ResponseWriter, r *http.Request, userID string) (string, error) {
	val := ""
	if c, err := r.Cookie(deviceCSRFCookieName); err == nil && len(c.Value) == deviceCSRFValueLen {
		val = c.Value
	} else {
		raw := make([]byte, deviceCSRFNonceBytes)
		if _, err := rand.Read(raw); err != nil {
			return "", fmt.Errorf("deviceflow: generate csrf nonce: %w", err)
		}
		val = base64.RawURLEncoding.EncodeToString(raw)
		http.SetCookie(w, &http.Cookie{
			Name:     deviceCSRFCookieName,
			Value:    val,
			Path:     "/oauth2/device/verify",
			HttpOnly: true,
			Secure:   h.secureCookies(r),
			SameSite: http.SameSiteLaxMode,
			MaxAge:   int(deviceCSRFTTL / time.Second),
			Expires:  h.now().UTC().Add(deviceCSRFTTL),
		})
	}
	return h.signVerifyCSRF(val, userID), nil
}

func (h *Handler) clearVerifyCSRFCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     deviceCSRFCookieName,
		Value:    "",
		Path:     "/oauth2/device/verify",
		HttpOnly: true,
		Secure:   h.secureCookies(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
	})
}

func (h *Handler) prepareSessionVerify(w http.ResponseWriter, r *http.Request, data *verifyPageData, user storage.User, codeEditable bool) bool {
	tok, err := h.ensureVerifyCSRF(w, r, user.ID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "device verify csrf", "error", err)
		h.renderVerify(w, http.StatusInternalServerError, verifyPageData{
			Error: "Unable to load verification request.",
		})
		return false
	}
	data.SessionSignedIn = true
	data.Username = user.Username
	data.SessionCSRFToken = tok
	data.CodeEditable = codeEditable
	return true
}

func (h *Handler) renderVerify(w http.ResponseWriter, status int, data verifyPageData) {
	setVerifySecurityHeaders(w)
	data.OIDCEnabled = h.oidcAuth != nil
	data.PasswordDisabled = h.disablePasswordLogin
	if !data.Done && data.ApprovalTicket == "" && !data.SessionSignedIn && len(h.oauth2Providers) > 0 {
		verifyPath := "/oauth2/device/verify"
		if data.UserCode != "" {
			verifyPath += "?user_code=" + url.QueryEscape(data.UserCode)
		}
		nextParam := "next=" + url.QueryEscape(verifyPath)
		data.OAuth2Links = make([]verifyOAuth2Link, 0, len(h.oauth2Providers))
		for _, p := range h.oauth2Providers {
			name := p.Name
			if name == "" {
				name = p.ID
			}
			sep := "?"
			if strings.Contains(p.StartPath, "?") {
				sep = "&"
			}
			data.OAuth2Links = append(data.OAuth2Links, verifyOAuth2Link{
				ID:       p.ID,
				Name:     name,
				StartURL: p.StartPath + sep + nextParam,
			})
		}
	}
	var buf bytes.Buffer
	if err := h.verifyTmpl.Execute(&buf, data); err != nil {
		h.logger.Error("render verify template", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (h *Handler) handleVerifyCSS(w http.ResponseWriter, _ *http.Request) {
	css, err := embeddedAssets.ReadFile("static/verify.css")
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(css)
}

func (h *Handler) handleVerifyGet(w http.ResponseWriter, r *http.Request) {
	var (
		sessionUser storage.User
		signedIn    bool
	)
	if h.sessionAuth != nil {
		sessionUser, signedIn = h.sessionAuth(r)
	}

	rawCode := strings.TrimSpace(r.URL.Query().Get("user_code"))
	data := verifyPageData{}
	if rawCode == "" {
		if signedIn && !h.prepareSessionVerify(w, r, &data, sessionUser, true) {
			return
		}
		h.renderVerify(w, http.StatusOK, data)
		return
	}

	normCode := NormalizeUserCode(rawCode)
	data.UserCode = FormatUserCode(normCode)
	if !IsValidUserCode(normCode) {
		data.Error = "Invalid or expired verification code."
		if signedIn && !h.prepareSessionVerify(w, r, &data, sessionUser, true) {
			return
		}
		h.renderVerify(w, http.StatusOK, data)
		return
	}

	d, err := h.meta.GetDeviceAuthorizationByUserCode(r.Context(), normCode)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			data.Error = "Invalid or expired verification code."
			if signedIn && !h.prepareSessionVerify(w, r, &data, sessionUser, true) {
				return
			}
			h.renderVerify(w, http.StatusOK, data)
			return
		}
		h.logger.ErrorContext(r.Context(), "lookup device authorization by user code", "error", err)
		data.Error = "Unable to load verification request."
		h.renderVerify(w, http.StatusInternalServerError, data)
		return
	}

	now := h.now().UTC()
	if d.Status != storage.DeviceAuthorizationPending || !now.Before(d.ExpireTime) {
		data.Error = "Invalid or expired verification code."
		if signedIn && !h.prepareSessionVerify(w, r, &data, sessionUser, true) {
			return
		}
		h.renderVerify(w, http.StatusOK, data)
		return
	}
	data.ClientName = d.ClientName
	if signedIn && !h.prepareSessionVerify(w, r, &data, sessionUser, false) {
		return
	}
	h.renderVerify(w, http.StatusOK, data)
}

func (h *Handler) handleVerifyPost(w http.ResponseWriter, r *http.Request) {
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		h.renderVerify(w, http.StatusForbidden, verifyPageData{
			Error: "Cross-site request rejected.",
		})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxVerifyFormBytes)
	if err := r.ParseForm(); err != nil {
		h.renderVerify(w, http.StatusBadRequest, verifyPageData{
			Error: "Invalid form submission.",
		})
		return
	}

	rawCode := strings.TrimSpace(r.PostForm.Get("user_code"))
	normCode := NormalizeUserCode(rawCode)
	formattedCode := FormatUserCode(normCode)
	action := strings.ToLower(strings.TrimSpace(r.PostForm.Get("action")))
	ticket := strings.TrimSpace(r.PostForm.Get("approval_ticket"))
	authMode := strings.ToLower(strings.TrimSpace(r.PostForm.Get("auth_mode")))
	csrfToken := r.PostForm.Get("csrf_token")
	usernameInput := strings.TrimSpace(r.PostForm.Get("username"))

	if ticket == "" && (authMode == "session" || csrfToken != "") {
		h.handleVerifyPostSession(w, r, normCode, formattedCode, action, csrfToken)
		return
	}

	if ticket == "" && h.disablePasswordLogin {
		h.renderVerify(w, http.StatusForbidden, verifyPageData{
			UserCode: formattedCode,
			Error:    "password sign-in is disabled",
		})
		return
	}

	if action != "approve" && action != "deny" {
		h.renderVerify(w, http.StatusBadRequest, verifyPageData{
			UserCode:       formattedCode,
			Username:       usernameInput,
			ApprovalTicket: ticket,
			Error:          "Invalid action.",
		})
		return
	}

	ctx := r.Context()
	var (
		user       storage.User
		authMethod Authenticator
		usedOIDC   bool
	)
	if ticket != "" {
		if h.oidcAuth == nil {
			h.renderVerify(w, http.StatusBadRequest, verifyPageData{
				UserCode: formattedCode,
				Error:    "OIDC authentication is not configured.",
			})
			return
		}
		usedOIDC = true
		authMethod = h.oidcAuth
		var err error
		user, err = authMethod.Authenticate(ctx, r)
		if err != nil {
			switch {
			case errors.Is(err, errInvalidTicket):
				h.renderVerify(w, http.StatusBadRequest, verifyPageData{
					UserCode: formattedCode,
					Error:    "Invalid or expired approval ticket.",
				})
			case errors.Is(err, errUserDeactivated):
				h.renderVerify(w, http.StatusForbidden, verifyPageData{
					UserCode: formattedCode,
					Error:    "This user account is deactivated.",
				})
			default:
				h.logger.ErrorContext(ctx, "oidc ticket authentication failed", "error", err)
				h.renderVerify(w, http.StatusInternalServerError, verifyPageData{
					UserCode: formattedCode,
					Error:    "Authentication failed.",
				})
			}
			return
		}
	}

	if !IsValidUserCode(normCode) {
		h.renderVerify(w, http.StatusBadRequest, verifyPageData{
			UserCode: formattedCode,
			Username: usernameInput,
			Error:    "Invalid or expired verification code.",
		})
		return
	}

	now := h.now().UTC()
	d, err := h.meta.GetDeviceAuthorizationByUserCode(ctx, normCode)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			h.renderVerify(w, http.StatusBadRequest, verifyPageData{
				UserCode: formattedCode,
				Username: usernameInput,
				Error:    "Invalid or expired verification code.",
			})
			return
		}
		h.logger.ErrorContext(ctx, "lookup device authorization by user code", "error", err)
		h.renderVerify(w, http.StatusInternalServerError, verifyPageData{
			UserCode: formattedCode,
			Error:    "Unable to process verification request.",
		})
		return
	}
	if d.Status != storage.DeviceAuthorizationPending || !now.Before(d.ExpireTime) {
		h.renderVerify(w, http.StatusBadRequest, verifyPageData{
			UserCode:   formattedCode,
			ClientName: d.ClientName,
			Username:   usernameInput,
			Error:      "Invalid or expired verification code.",
		})
		return
	}

	if !usedOIDC {
		authMethod = h.passwordAuth
		key := loginthrottle.Key(usernameInput)
		if retryAfter, ok := h.throttle.Allow(key); !ok {
			h.renderThrottledVerify(w, formattedCode, d.ClientName, usernameInput, retryAfter)
			return
		}
		user, err = authMethod.Authenticate(ctx, r)
		if err != nil {
			switch {
			case errors.Is(err, errInvalidCredentials):
				h.throttle.Fail(key)
				sleepContext(ctx, h.failDelay)
				h.renderVerify(w, http.StatusUnauthorized, verifyPageData{
					UserCode:   formattedCode,
					ClientName: d.ClientName,
					Username:   usernameInput,
					Error:      "invalid username or password",
				})
			case errors.Is(err, errUserDeactivated):
				sleepContext(ctx, h.failDelay)
				h.renderVerify(w, http.StatusForbidden, verifyPageData{
					UserCode:   formattedCode,
					ClientName: d.ClientName,
					Username:   usernameInput,
					Error:      "This user account is deactivated.",
				})
			default:
				h.logger.ErrorContext(ctx, "password authentication failed", "error", err)
				h.renderVerify(w, http.StatusInternalServerError, verifyPageData{
					UserCode:   formattedCode,
					ClientName: d.ClientName,
					Username:   usernameInput,
					Error:      "Unable to verify credentials.",
				})
			}
			return
		}
		h.throttle.Reset(key)
	}

	newStatus := storage.DeviceAuthorizationApproved
	if action == "deny" {
		newStatus = storage.DeviceAuthorizationDenied
	}

	var stale bool
	txErr := h.meta.WithTx(ctx, func(tx storage.MetadataStore) error {
		cur, err := tx.GetDeviceAuthorizationByUserCode(ctx, normCode)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				stale = true
				return nil
			}
			return err
		}
		if cur.Status != storage.DeviceAuthorizationPending || !now.Before(cur.ExpireTime) {
			stale = true
			return nil
		}
		cur.Status = newStatus
		cur.UserID = user.ID
		return tx.UpdateDeviceAuthorization(ctx, cur)
	})
	if txErr != nil {
		h.logger.ErrorContext(ctx, "update device authorization", "error", txErr)
		h.renderVerify(w, http.StatusInternalServerError, verifyPageData{
			UserCode:   formattedCode,
			ClientName: d.ClientName,
			Error:      "Unable to save authorization decision.",
		})
		return
	}
	if stale {
		h.renderVerify(w, http.StatusBadRequest, verifyPageData{
			UserCode:   formattedCode,
			ClientName: d.ClientName,
			Error:      "Invalid or expired verification code.",
		})
		return
	}

	h.logger.InfoContext(ctx, "device authorization updated",
		"authenticator", authMethod.Name(),
		"action", action,
		"user", user.Username,
		"client_id", d.ClientID,
	)
	h.renderVerify(w, http.StatusOK, verifyPageData{
		UserCode:   formattedCode,
		ClientName: d.ClientName,
		Username:   user.Username,
		Done:       true,
		Approved:   action == "approve",
	})
}

// handleVerifyPostSession completes a device verification submitted by a user
// authenticated via an active Web UI browser session. It re-verifies the
// session cookie and validates the double-submit HMAC CSRF token before
// updating the device authorization.
func (h *Handler) handleVerifyPostSession(w http.ResponseWriter, r *http.Request, normCode, formattedCode, action, csrfToken string) {
	ctx := r.Context()
	if h.sessionAuth == nil {
		h.renderVerify(w, http.StatusBadRequest, verifyPageData{
			UserCode: formattedCode,
			Error:    "Browser session authentication is not configured.",
		})
		return
	}
	user, ok := h.sessionAuth(r)
	if !ok {
		h.renderVerify(w, http.StatusUnauthorized, verifyPageData{
			UserCode: formattedCode,
			Error:    "Your session has expired. Please sign in again.",
		})
		return
	}

	c, err := r.Cookie(deviceCSRFCookieName)
	if err != nil || !h.verifyVerifyCSRF(c.Value, user.ID, csrfToken) {
		data := verifyPageData{
			UserCode: formattedCode,
			Error:    "Your verification form expired or was not submitted from this site. Please try again.",
		}
		if !h.prepareSessionVerify(w, r, &data, user, formattedCode == "") {
			return
		}
		h.renderVerify(w, http.StatusForbidden, data)
		return
	}

	if action != "approve" && action != "deny" {
		data := verifyPageData{
			UserCode: formattedCode,
			Error:    "Invalid action.",
		}
		if !h.prepareSessionVerify(w, r, &data, user, formattedCode == "") {
			return
		}
		h.renderVerify(w, http.StatusBadRequest, data)
		return
	}

	if !IsValidUserCode(normCode) {
		data := verifyPageData{
			UserCode: formattedCode,
			Error:    "Invalid or expired verification code.",
		}
		if !h.prepareSessionVerify(w, r, &data, user, true) {
			return
		}
		h.renderVerify(w, http.StatusBadRequest, data)
		return
	}

	now := h.now().UTC()
	d, err := h.meta.GetDeviceAuthorizationByUserCode(ctx, normCode)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			data := verifyPageData{
				UserCode: formattedCode,
				Error:    "Invalid or expired verification code.",
			}
			if !h.prepareSessionVerify(w, r, &data, user, true) {
				return
			}
			h.renderVerify(w, http.StatusBadRequest, data)
			return
		}
		h.logger.ErrorContext(ctx, "lookup device authorization by user code", "error", err)
		h.renderVerify(w, http.StatusInternalServerError, verifyPageData{
			UserCode: formattedCode,
			Error:    "Unable to process verification request.",
		})
		return
	}
	if d.Status != storage.DeviceAuthorizationPending || !now.Before(d.ExpireTime) {
		data := verifyPageData{
			UserCode:   formattedCode,
			ClientName: d.ClientName,
			Error:      "Invalid or expired verification code.",
		}
		if !h.prepareSessionVerify(w, r, &data, user, true) {
			return
		}
		h.renderVerify(w, http.StatusBadRequest, data)
		return
	}

	newStatus := storage.DeviceAuthorizationApproved
	if action == "deny" {
		newStatus = storage.DeviceAuthorizationDenied
	}

	var stale bool
	txErr := h.meta.WithTx(ctx, func(tx storage.MetadataStore) error {
		cur, err := tx.GetDeviceAuthorizationByUserCode(ctx, normCode)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				stale = true
				return nil
			}
			return err
		}
		if cur.Status != storage.DeviceAuthorizationPending || !now.Before(cur.ExpireTime) {
			stale = true
			return nil
		}
		cur.Status = newStatus
		cur.UserID = user.ID
		return tx.UpdateDeviceAuthorization(ctx, cur)
	})
	if txErr != nil {
		h.logger.ErrorContext(ctx, "update device authorization", "error", txErr)
		h.renderVerify(w, http.StatusInternalServerError, verifyPageData{
			UserCode:   formattedCode,
			ClientName: d.ClientName,
			Error:      "Unable to save authorization decision.",
		})
		return
	}
	if stale {
		data := verifyPageData{
			UserCode:   formattedCode,
			ClientName: d.ClientName,
			Error:      "Invalid or expired verification code.",
		}
		if !h.prepareSessionVerify(w, r, &data, user, true) {
			return
		}
		h.renderVerify(w, http.StatusBadRequest, data)
		return
	}

	h.clearVerifyCSRFCookie(w, r)
	h.logger.InfoContext(ctx, "device authorization updated",
		"authenticator", "session",
		"action", action,
		"user", user.Username,
		"client_id", d.ClientID,
	)
	h.renderVerify(w, http.StatusOK, verifyPageData{
		UserCode:   formattedCode,
		ClientName: d.ClientName,
		Username:   user.Username,
		Done:       true,
		Approved:   action == "approve",
	})
}

// renderThrottledVerify answers a device verify attempt refused by the
// failed-login throttle with 429 and a Retry-After header. The body is
// identical for known and unknown accounts.
func (h *Handler) renderThrottledVerify(w http.ResponseWriter, userCode, clientName, username string, retryAfter time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(loginthrottle.RetryAfterSeconds(retryAfter)))
	h.renderVerify(w, http.StatusTooManyRequests, verifyPageData{
		UserCode:   userCode,
		ClientName: clientName,
		Username:   username,
		Error:      "Too many failed attempts. Please wait and try again.",
	})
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
