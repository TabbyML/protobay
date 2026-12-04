// Package deviceflow implements RFC 8628 OAuth2 Device Authorization Grant
// endpoints compatible with `buf registry login`, a server-rendered device
// verification page with local password authentication, PBKDF2 password
// hashing, and optional OpenID Connect (OIDC) sign-in.
package deviceflow

import (
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/icycodes/protobay/internal/audit"
	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/config"
	"github.com/icycodes/protobay/internal/loginthrottle"
	"github.com/icycodes/protobay/internal/oidc"
	"github.com/icycodes/protobay/internal/storage"
)

//go:embed templates/verify.html static/verify.css
var embeddedAssets embed.FS

const (
	// Prefix is the HTTP mount path for all OAuth2 device-flow routes.
	Prefix = "/oauth2/"

	grantTypeDeviceCode = "urn:ietf:params:oauth:grant-type:device_code"

	maxJSONBodyBytes   = 1 << 20 // 1 MiB
	maxClientNameBytes = 128
	maxCachedClients   = 4096
	maxCodeGenAttempts = 5
	defaultFailedDelay = 500 * time.Millisecond
)

// Mux is the minimal HTTP registration interface satisfied by *server.Server
// and *http.ServeMux.
type Mux interface {
	Handle(pattern string, handler http.Handler)
}

// OAuth2Link describes a Web UI OAuth2 sign-in provider offered on the device
// verification page so users can sign in through the single Web UI callback
// and return to /oauth2/device/verify with the user code preserved.
type OAuth2Link struct {
	ID        string
	Name      string
	StartPath string
}

// Options configures optional Web UI integrations on the device-flow Handler.
type Options struct {
	// SessionAuth verifies an existing Web UI browser session cookie on r.
	SessionAuth func(*http.Request) (storage.User, bool)
	// OAuth2Providers lists Web UI OAuth2 sign-in providers rendered when the
	// visitor is not signed in.
	OAuth2Providers []OAuth2Link
	// DisablePasswordLogin hides and rejects username/password verification on
	// /oauth2/device/verify, keeping Web UI session approval and OIDC/OAuth2
	// sign-in links enabled.
	DisablePasswordLogin bool
}

// Handler serves the /oauth2/device/* HTTP endpoints.
type Handler struct {
	meta                 storage.MetadataStore
	cfg                  config.Config
	logger               *slog.Logger
	now                  func() time.Time
	failDelay            time.Duration
	passwordAuth         *passwordAuthenticator
	oidcAuth             *oidcAuthenticator
	sessionAuth          func(*http.Request) (storage.User, bool)
	oauth2Providers      []OAuth2Link
	disablePasswordLogin bool
	csrfKey              [32]byte
	verifyTmpl           *template.Template
	throttle             *loginthrottle.Throttle

	clientNamesMu sync.Mutex
	clientNames   map[string]string
	clientOrder   []string
}

// New constructs a device-flow Handler backed by meta and cfg. throttle is the
// failed-login throttle shared with the Web UI sign-in form; nil creates a
// default one. Optional Options wire Web UI session approval and OAuth2 links.
func New(meta storage.MetadataStore, cfg config.Config, logger *slog.Logger, throttle *loginthrottle.Throttle, opts ...Options) *Handler {
	if logger == nil {
		logger = slog.Default()
	}
	if throttle == nil {
		throttle = loginthrottle.New(loginthrottle.Config{})
	}
	tmpl := template.Must(template.ParseFS(embeddedAssets, "templates/verify.html"))
	h := &Handler{
		meta:        meta,
		cfg:         cfg,
		logger:      logger,
		now:         time.Now,
		failDelay:   defaultFailedDelay,
		verifyTmpl:  tmpl,
		throttle:    throttle,
		clientNames: make(map[string]string),
	}
	if cfg.WebUI.SessionSecret != "" {
		h.csrfKey = sha256.Sum256([]byte("protobay-device-csrf:" + cfg.WebUI.SessionSecret))
	} else if _, err := rand.Read(h.csrfKey[:]); err != nil {
		panic(fmt.Sprintf("deviceflow: generate csrf key: %v", err))
	}
	h.disablePasswordLogin = cfg.Auth.DisablePasswordLogin
	for _, opt := range opts {
		if opt.SessionAuth != nil {
			h.sessionAuth = opt.SessionAuth
		}
		if len(opt.OAuth2Providers) > 0 {
			h.oauth2Providers = append([]OAuth2Link(nil), opt.OAuth2Providers...)
		}
		if opt.DisablePasswordLogin {
			h.disablePasswordLogin = true
		}
	}
	h.passwordAuth = &passwordAuthenticator{meta: meta}
	if cfg.Auth.OIDC.Issuer != "" {
		h.oidcAuth = newOIDCAuthenticator(meta, cfg.Auth.OIDC, h.oidcRedirectURL(), func() time.Time {
			return h.now()
		})
	}
	return h
}

// Register mounts all /oauth2/device/* routes under /oauth2/ on mux.
func (h *Handler) Register(mux Mux) {
	sub := http.NewServeMux()
	sub.HandleFunc("POST /oauth2/device/registration", h.handleRegistration)
	sub.HandleFunc("POST /oauth2/device/authorization", h.handleAuthorization)
	sub.HandleFunc("POST /oauth2/device/token", h.handleToken)
	sub.HandleFunc("GET /oauth2/device/verify", h.handleVerifyGet)
	sub.HandleFunc("POST /oauth2/device/verify", h.handleVerifyPost)
	sub.HandleFunc("GET /oauth2/device/static/verify.css", h.handleVerifyCSS)
	if h.oidcAuth != nil {
		sub.HandleFunc("GET /oauth2/device/oidc/start", h.handleOIDCStart)
		sub.HandleFunc("GET /oauth2/device/oidc/callback", h.handleOIDCCallback)
	}
	mux.Handle(Prefix, sub)
}

func (h *Handler) baseURL() string {
	return oidc.PublicBaseURL(h.cfg.Server.PublicHost)
}

func (h *Handler) oidcRedirectURL() string {
	if u := strings.TrimSpace(h.cfg.Auth.OIDC.RedirectURL); u != "" {
		return u
	}
	return h.baseURL() + "/oauth2/device/oidc/callback"
}

func (h *Handler) rememberClientName(clientID, clientName string) {
	clientName = strings.TrimSpace(clientName)
	if len(clientName) > maxClientNameBytes {
		clientName = clientName[:maxClientNameBytes]
	}
	if clientName == "" {
		return
	}
	h.clientNamesMu.Lock()
	defer h.clientNamesMu.Unlock()
	if _, exists := h.clientNames[clientID]; !exists {
		if len(h.clientOrder) >= maxCachedClients {
			evict := h.clientOrder[0]
			h.clientOrder = h.clientOrder[1:]
			delete(h.clientNames, evict)
		}
		h.clientOrder = append(h.clientOrder, clientID)
	}
	h.clientNames[clientID] = clientName
}

func (h *Handler) lookupClientName(clientID, fallback string) string {
	h.clientNamesMu.Lock()
	name := h.clientNames[clientID]
	h.clientNamesMu.Unlock()
	if name != "" {
		return name
	}
	fallback = strings.TrimSpace(fallback)
	if len(fallback) > maxClientNameBytes {
		fallback = fallback[:maxClientNameBytes]
	}
	return fallback
}

// Wire-format note verified against buf v1.75.0 (github.com/bufbuild/buf/private/pkg/oauth2/device.go):
//   - RegisterDevice (POST /oauth2/device/registration) sends application/json
//     {"client_name": "..."} and decodes JSON {"client_id", "client_id_issued_at"}.
//   - AuthorizeDevice (POST /oauth2/device/authorization) sends application/x-www-form-urlencoded
//     via (*DeviceAuthorizationRequest).ToValues() (client_id, optional client_secret) and
//     decodes JSON {"device_code", "user_code", "verification_uri", "verification_uri_complete",
//     "expires_in", "interval"}.
//   - AccessDeviceToken (POST /oauth2/device/token) sends application/x-www-form-urlencoded
//     via (*DeviceAccessTokenRequest).ToValues() (client_id, device_code, grant_type) and
//     decodes JSON {"access_token", "token_type", "expires_in"} or {"error", "error_description"}.
//
// Per spec §7, /authorization and /token accept both application/x-www-form-urlencoded
// and application/json request bodies; /registration accepts JSON (and form-urlencoded).

type registrationRequest struct {
	ClientName string `json:"client_name"`
}

type registrationResponse struct {
	ClientID         string `json:"client_id"`
	ClientIDIssuedAt int64  `json:"client_id_issued_at"`
}

func (h *Handler) handleRegistration(w http.ResponseWriter, r *http.Request) {
	var req registrationRequest
	mediaType := parseMediaType(r.Header.Get("Content-Type"))
	switch mediaType {
	case "application/x-www-form-urlencoded":
		if err := r.ParseForm(); err != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
			return
		}
		req.ClientName = r.PostForm.Get("client_name")
	default:
		if err := decodeOptionalJSON(r.Body, &req); err != nil {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid JSON request body")
			return
		}
	}

	now := h.now().UTC()
	clientID := "protobay-" + storage.NewID()
	h.rememberClientName(clientID, req.ClientName)

	writeOAuthJSON(w, http.StatusOK, registrationResponse{
		ClientID:         clientID,
		ClientIDIssuedAt: now.Unix(),
	})
}

type authorizationRequest struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	ClientName   string `json:"client_name"`
}

type authorizationResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int64  `json:"expires_in"`
	Interval                int64  `json:"interval"`
}

func (h *Handler) handleAuthorization(w http.ResponseWriter, r *http.Request) {
	var req authorizationRequest
	if err := decodeFormOrJSON(r, &req, func(vals map[string][]string) {
		req.ClientID = firstValue(vals, "client_id")
		req.ClientSecret = firstValue(vals, "client_secret")
		req.ClientName = firstValue(vals, "client_name")
	}); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	req.ClientID = strings.TrimSpace(req.ClientID)
	if req.ClientID == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "client_id is required")
		return
	}

	ctx := r.Context()
	now := h.now().UTC()
	if _, err := h.meta.DeleteExpiredDeviceAuthorizations(ctx, now); err != nil {
		h.logger.WarnContext(ctx, "failed to purge expired device authorizations", "error", err)
	}

	codeTTL := time.Duration(h.cfg.Auth.DeviceFlow.CodeTTL)
	pollInterval := time.Duration(h.cfg.Auth.DeviceFlow.PollInterval)
	clientName := h.lookupClientName(req.ClientID, req.ClientName)

	var (
		deviceCode    string
		userCode      string
		created       bool
		lastCreateErr error
	)
	for range maxCodeGenAttempts {
		var (
			hash []byte
			err  error
		)
		deviceCode, hash, err = GenerateDeviceCode()
		if err != nil {
			h.logger.ErrorContext(ctx, "generate device code", "error", err)
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to generate device code")
			return
		}
		userCode, err = GenerateUserCode()
		if err != nil {
			h.logger.ErrorContext(ctx, "generate user code", "error", err)
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to generate user code")
			return
		}
		rec := storage.DeviceAuthorization{
			ID:             storage.NewID(),
			DeviceCodeHash: hash,
			UserCode:       userCode,
			ClientID:       req.ClientID,
			ClientName:     clientName,
			Status:         storage.DeviceAuthorizationPending,
			CreateTime:     now,
			ExpireTime:     now.Add(codeTTL),
		}
		if err := h.meta.CreateDeviceAuthorization(ctx, rec); err != nil {
			if errors.Is(err, storage.ErrAlreadyExists) {
				lastCreateErr = err
				continue
			}
			h.logger.ErrorContext(ctx, "create device authorization", "error", err)
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to store device authorization")
			return
		}
		created = true
		break
	}
	if !created {
		h.logger.ErrorContext(ctx, "create device authorization exhausted retries", "error", lastCreateErr)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to allocate unique verification code")
		return
	}

	formattedUserCode := FormatUserCode(userCode)
	verifyURI := h.baseURL() + "/oauth2/device/verify"
	expiresIn := max(int64(codeTTL/time.Second), 1)
	interval := max(int64(pollInterval/time.Second), 1)

	writeOAuthJSON(w, http.StatusOK, authorizationResponse{
		DeviceCode:              deviceCode,
		UserCode:                formattedUserCode,
		VerificationURI:         verifyURI,
		VerificationURIComplete: verifyURI + "?user_code=" + formattedUserCode,
		ExpiresIn:               expiresIn,
		Interval:                interval,
	})
}

type tokenRequest struct {
	ClientID   string `json:"client_id"`
	DeviceCode string `json:"device_code"`
	GrantType  string `json:"grant_type"`
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in,omitempty"`
}

type oauthError struct {
	status      int
	code        string
	description string
}

func (e *oauthError) Error() string { return e.code }

func (h *Handler) handleToken(w http.ResponseWriter, r *http.Request) {
	var req tokenRequest
	if err := decodeFormOrJSON(r, &req, func(vals map[string][]string) {
		req.ClientID = firstValue(vals, "client_id")
		req.DeviceCode = firstValue(vals, "device_code")
		req.GrantType = firstValue(vals, "grant_type")
	}); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	req.ClientID = strings.TrimSpace(req.ClientID)
	req.DeviceCode = strings.TrimSpace(req.DeviceCode)
	req.GrantType = strings.TrimSpace(req.GrantType)

	if req.GrantType == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "grant_type is required")
		return
	}
	if req.GrantType != grantTypeDeviceCode {
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "unsupported grant_type")
		return
	}
	if req.ClientID == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "client_id is required")
		return
	}
	if req.DeviceCode == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "device_code is required")
		return
	}

	ctx := r.Context()
	now := h.now().UTC()
	pollInterval := time.Duration(h.cfg.Auth.DeviceFlow.PollInterval)
	tokenTTL := time.Duration(h.cfg.Auth.DeviceFlow.TokenTTL)
	codeHash := HashDeviceCode(req.DeviceCode)

	var (
		resp          tokenResponse
		pollErr       *oauthError
		mintAttempted bool
		mintedTokenID string
		mintedUser    string
		mintedUserID  string
		mintedClient  string
	)
	txErr := h.meta.WithTx(ctx, func(tx storage.MetadataStore) error {
		resp = tokenResponse{}
		pollErr = nil
		mintAttempted = false
		mintedTokenID = ""
		mintedUser = ""
		mintedUserID = ""
		mintedClient = ""

		d, err := tx.GetDeviceAuthorizationByDeviceCodeHash(ctx, codeHash)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				pollErr = &oauthError{http.StatusBadRequest, "invalid_grant", "unknown device code"}
				return nil
			}
			return err
		}
		if d.ClientID != req.ClientID {
			pollErr = &oauthError{http.StatusBadRequest, "invalid_grant", "client_id does not match device code"}
			return nil
		}
		if d.Status == storage.DeviceAuthorizationConsumed {
			pollErr = &oauthError{http.StatusBadRequest, "invalid_grant", "device code has already been exchanged"}
			return nil
		}
		if d.Status == storage.DeviceAuthorizationDenied {
			pollErr = &oauthError{http.StatusBadRequest, "access_denied", "authorization request was denied"}
			return nil
		}
		if !now.Before(d.ExpireTime) {
			pollErr = &oauthError{http.StatusBadRequest, "expired_token", "device code has expired"}
			return nil
		}

		switch d.Status {
		case storage.DeviceAuthorizationPending:
			tooSoon := d.LastPollTime != nil && now.Sub(*d.LastPollTime) < pollInterval
			d.LastPollTime = &now
			if err := tx.UpdateDeviceAuthorization(ctx, d); err != nil {
				return err
			}
			if tooSoon {
				pollErr = &oauthError{http.StatusBadRequest, "slow_down", "polling too frequently"}
				return nil
			}
			pollErr = &oauthError{http.StatusBadRequest, "authorization_pending", "authorization request is still pending"}
			return nil

		case storage.DeviceAuthorizationApproved:
			user, err := tx.GetUserByID(ctx, d.UserID)
			if err != nil {
				if errors.Is(err, storage.ErrNotFound) {
					pollErr = &oauthError{http.StatusBadRequest, "access_denied", "user account not found"}
					return nil
				}
				return err
			}
			if user.Deactivated {
				pollErr = &oauthError{http.StatusBadRequest, "access_denied", "user account is deactivated"}
				return nil
			}

			mintAttempted = true
			mintedUser = user.Username
			mintedUserID = user.ID
			mintedClient = d.ClientName
			if mintedClient == "" {
				mintedClient = d.ClientID
			}

			plaintext, tokHash, err := auth.MintToken()
			if err != nil {
				return err
			}
			note := "device login: " + d.ClientName
			if d.ClientName == "" {
				note = "device login: " + d.ClientID
			}
			var expireTime *time.Time
			var expiresIn int64
			if tokenTTL > 0 {
				exp := now.Add(tokenTTL)
				expireTime = &exp
				expiresIn = int64(tokenTTL / time.Second)
			}
			tok := storage.Token{
				ID:         storage.NewID(),
				UserID:     user.ID,
				Hash:       tokHash,
				Note:       note,
				CreateTime: now,
				ExpireTime: expireTime,
			}
			if err := tx.CreateToken(ctx, tok); err != nil {
				return err
			}
			d.Status = storage.DeviceAuthorizationConsumed
			d.LastPollTime = &now
			if err := tx.UpdateDeviceAuthorization(ctx, d); err != nil {
				return err
			}
			mintedTokenID = tok.ID
			resp = tokenResponse{
				AccessToken: plaintext,
				TokenType:   "Bearer",
				ExpiresIn:   expiresIn,
			}
			return nil

		default:
			pollErr = &oauthError{http.StatusBadRequest, "invalid_grant", "invalid authorization state"}
			return nil
		}
	})
	if txErr != nil {
		if mintAttempted {
			audit.Log(ctx, h.logger, audit.Event{
				Actor:   audit.Actor(mintedUser, mintedUserID),
				Action:  "token.create",
				Target:  "user:" + mintedUser,
				Outcome: audit.OutcomeFailure,
				Attrs: []slog.Attr{
					slog.String("source", "deviceflow"),
					slog.String("error", txErr.Error()),
				},
			})
		}
		h.logger.ErrorContext(ctx, "device token exchange failed", "error", txErr)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "internal server error")
		return
	}
	if pollErr != nil {
		writeOAuthError(w, pollErr.status, pollErr.code, pollErr.description)
		return
	}
	if mintedTokenID != "" {
		audit.Log(ctx, h.logger, audit.Event{
			Actor:   audit.Actor(mintedUser, mintedUserID),
			Action:  "token.create",
			Target:  "token:" + mintedTokenID,
			Outcome: audit.OutcomeSuccess,
			Attrs: []slog.Attr{
				slog.String("user", mintedUser),
				slog.String("source", "deviceflow"),
				slog.String("client", mintedClient),
			},
		})
	}
	writeOAuthJSON(w, http.StatusOK, resp)
}

type oauthErrorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
}

func writeOAuthJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	writeOAuthJSON(w, status, oauthErrorResponse{
		Error:            code,
		ErrorDescription: desc,
	})
}

func parseMediaType(header string) string {
	if header == "" {
		return ""
	}
	mt, _, err := mime.ParseMediaType(header)
	if err != nil {
		return ""
	}
	return strings.ToLower(mt)
}

func decodeOptionalJSON(body io.Reader, dst any) error {
	dec := json.NewDecoder(io.LimitReader(body, maxJSONBodyBytes))
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	return nil
}

func decodeFormOrJSON(r *http.Request, dst any, fromForm func(vals map[string][]string)) error {
	if parseMediaType(r.Header.Get("Content-Type")) == "application/json" {
		dec := json.NewDecoder(io.LimitReader(r.Body, maxJSONBodyBytes))
		if err := dec.Decode(dst); err != nil {
			return fmt.Errorf("invalid JSON request body")
		}
		return nil
	}
	if err := r.ParseForm(); err != nil {
		return fmt.Errorf("invalid form request body")
	}
	fromForm(r.PostForm)
	return nil
}

func firstValue(vals map[string][]string, key string) string {
	vs := vals[key]
	if len(vs) == 0 {
		return ""
	}
	return vs[0]
}
