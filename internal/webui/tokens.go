package webui

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/storage"
)

const (
	maxTokenNoteBytes = 200
	tokensPath        = "/settings/tokens"
)

// tokensData is the template model for /settings/tokens. It never carries
// stored token hashes; Created is populated only on the single POST response
// that minted a new token.
type tokensData struct {
	CSRFToken string
	Note      string
	Expires   string
	Error     string
	Created   *createdToken
	Tokens    []tokenRow
}

type createdToken struct {
	Token   string
	Note    string
	Command string
}

type tokenRow struct {
	ID       string
	Note     string
	Created  string
	Expires  string
	LastUsed string
	Expired  bool
}

func (h *Handler) tokensPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p := auth.FromContext(r.Context())
	if !p.Authenticated() {
		h.redirect(w, r, "/login?next="+url.QueryEscape(tokensPath))
		return
	}
	h.renderTokens(w, r, http.StatusOK, tokensData{})
}

func (h *Handler) renderTokens(w http.ResponseWriter, r *http.Request, status int, data tokensData) {
	w.Header().Set("Cache-Control", "no-store")
	p := auth.FromContext(r.Context())
	v := viewerFrom(r.Context())
	tokens, err := h.meta.ListTokensForUser(r.Context(), p.UserID)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "webui list tokens failed", "user_id", p.UserID, "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return
	}
	now := h.sessions.now().UTC()
	rows := make([]tokenRow, 0, len(tokens))
	for _, tok := range tokens {
		expires := "Never"
		expired := false
		if tok.ExpireTime != nil {
			expires = fmtTime(*tok.ExpireTime)
			expired = !now.Before(*tok.ExpireTime)
		}
		lastUsed := "Never"
		if tok.LastUsedTime != nil {
			lastUsed = fmtTime(*tok.LastUsedTime)
		}
		rows = append(rows, tokenRow{
			ID:       tok.ID,
			Note:     tok.Note,
			Created:  fmtTime(tok.CreateTime),
			Expires:  expires,
			LastUsed: lastUsed,
			Expired:  expired,
		})
	}
	data.CSRFToken = h.sessions.tokensCSRFToken(v.session)
	data.Tokens = rows
	h.render(w, r, status, "tokens", "API tokens", data)
}

func (h *Handler) tokenCreateSubmit(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if crossSite(r) {
		h.renderError(w, r, http.StatusForbidden)
		return
	}
	p := auth.FromContext(r.Context())
	v := viewerFrom(r.Context())
	if !p.Authenticated() || v.Username == "" {
		h.redirect(w, r, "/login?next="+url.QueryEscape(tokensPath))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthFormBytes)
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, http.StatusBadRequest)
		return
	}
	if !h.sessions.validMAC(purposeTokensCSRF, v.session.Nonce, r.PostForm.Get("csrf_token")) {
		h.renderError(w, r, http.StatusForbidden)
		return
	}

	note := strings.TrimSpace(r.PostForm.Get("note"))
	expiresRaw := strings.TrimSpace(r.PostForm.Get("expires"))
	if len(note) > maxTokenNoteBytes {
		h.renderTokens(w, r, http.StatusBadRequest, tokensData{
			Note:    note,
			Expires: expiresRaw,
			Error:   "Note must be 200 characters or fewer.",
		})
		return
	}
	expiresIn, err := parseTokenExpiry(expiresRaw)
	if err != nil {
		h.renderTokens(w, r, http.StatusBadRequest, tokensData{
			Note:    note,
			Expires: expiresRaw,
			Error:   "Invalid expiration duration.",
		})
		return
	}

	plaintext, tok, err := auth.CreateToken(r.Context(), h.meta, p.Username, note, expiresIn)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "webui create token failed", "user_id", p.UserID, "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return
	}
	h.logger.InfoContext(r.Context(), "webui token created", "user_id", p.UserID, "token_id", tok.ID)

	host := h.opts.PublicHost
	if host == "" {
		host = r.Host
	}
	cmd := fmt.Sprintf("echo '%s' | buf registry login %s --token-stdin", plaintext, host)
	h.renderTokens(w, r, http.StatusOK, tokensData{
		Created: &createdToken{
			Token:   plaintext,
			Note:    note,
			Command: cmd,
		},
	})
}

func (h *Handler) tokenRevokeSubmit(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if crossSite(r) {
		h.renderError(w, r, http.StatusForbidden)
		return
	}
	p := auth.FromContext(r.Context())
	v := viewerFrom(r.Context())
	if !p.Authenticated() || v.Username == "" {
		h.redirect(w, r, "/login?next="+url.QueryEscape(tokensPath))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxAuthFormBytes)
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, http.StatusBadRequest)
		return
	}
	if !h.sessions.validMAC(purposeTokensCSRF, v.session.Nonce, r.PostForm.Get("csrf_token")) {
		h.renderError(w, r, http.StatusForbidden)
		return
	}

	tokenID := strings.TrimSpace(r.PostForm.Get("token_id"))
	if tokenID == "" {
		h.renderError(w, r, http.StatusBadRequest)
		return
	}
	tok, err := h.meta.GetTokenByID(r.Context(), tokenID)
	if errors.Is(err, storage.ErrNotFound) {
		h.renderError(w, r, http.StatusNotFound)
		return
	}
	if err != nil {
		h.logger.ErrorContext(r.Context(), "webui lookup token for revoke failed", "user_id", p.UserID, "token_id", tokenID, "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return
	}
	if tok.UserID != p.UserID {
		h.renderError(w, r, http.StatusNotFound)
		return
	}
	if err := h.meta.DeleteToken(r.Context(), tok.ID); err != nil && !errors.Is(err, storage.ErrNotFound) {
		h.logger.ErrorContext(r.Context(), "webui revoke token failed", "user_id", p.UserID, "token_id", tok.ID, "error", err)
		h.renderError(w, r, http.StatusInternalServerError)
		return
	}
	h.logger.InfoContext(r.Context(), "webui token revoked", "user_id", p.UserID, "token_id", tok.ID)
	h.redirect(w, r, tokensPath)
}

// parseTokenExpiry parses a token lifetime from the /settings/tokens form.
// Empty, "never", "0", and "0s" mean no expiry (0). Accepts Go durations
// (e.g. "720h") and day suffixes (e.g. "30d"). Rejects negative values.
func parseTokenExpiry(raw string) (time.Duration, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || s == "never" || s == "0" || s == "0s" {
		return 0, nil
	}
	if d, err := time.ParseDuration(s); err == nil {
		if d < 0 {
			return 0, errors.New("negative duration")
		}
		return d, nil
	}
	if strings.HasSuffix(s, "d") {
		days, err := strconv.ParseInt(strings.TrimSuffix(s, "d"), 10, 64)
		if err != nil || days <= 0 {
			return 0, errors.New("invalid day duration")
		}
		const maxDays = math.MaxInt64 / int64(24*time.Hour)
		if days > maxDays {
			return 0, errors.New("duration overflows")
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	return 0, errors.New("invalid duration")
}
