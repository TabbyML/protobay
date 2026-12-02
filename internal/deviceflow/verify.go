package deviceflow

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/icycodes/protobay/internal/loginthrottle"
	"github.com/icycodes/protobay/internal/storage"
)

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

type verifyPageData struct {
	UserCode       string
	ClientName     string
	Username       string
	Error          string
	OIDCEnabled    bool
	ApprovalTicket string
	Done           bool
	Approved       bool
}

func setVerifySecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
}

func (h *Handler) renderVerify(w http.ResponseWriter, status int, data verifyPageData) {
	setVerifySecurityHeaders(w)
	data.OIDCEnabled = h.oidcAuth != nil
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
	rawCode := strings.TrimSpace(r.URL.Query().Get("user_code"))
	data := verifyPageData{}
	if rawCode == "" {
		h.renderVerify(w, http.StatusOK, data)
		return
	}

	normCode := NormalizeUserCode(rawCode)
	data.UserCode = FormatUserCode(normCode)
	if !IsValidUserCode(normCode) {
		data.Error = "Invalid or expired verification code."
		h.renderVerify(w, http.StatusOK, data)
		return
	}

	d, err := h.meta.GetDeviceAuthorizationByUserCode(r.Context(), normCode)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			data.Error = "Invalid or expired verification code."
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
		h.renderVerify(w, http.StatusOK, data)
		return
	}
	data.ClientName = d.ClientName
	h.renderVerify(w, http.StatusOK, data)
}

func (h *Handler) handleVerifyPost(w http.ResponseWriter, r *http.Request) {
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		h.renderVerify(w, http.StatusForbidden, verifyPageData{
			Error: "Cross-site request rejected.",
		})
		return
	}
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
	usernameInput := strings.TrimSpace(r.PostForm.Get("username"))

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
