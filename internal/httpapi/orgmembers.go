// Package httpapi serves the protobay JSON API mounted at /api/v1/ (organization
// membership management). Requests authenticate with the same bearer tokens as
// the Connect API.
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/registry"
	"github.com/icycodes/protobay/internal/storage"
	"github.com/icycodes/protobay/internal/writethrottle"
)

// Prefix is the server mux pattern the handler is mounted under.
const Prefix = "/api/v1/"

const maxBodyBytes = 64 << 10

// Handler serves the JSON API.
type Handler struct {
	reg    *registry.Service
	authn  *auth.Authenticator
	logger *slog.Logger
	mux    *http.ServeMux
}

// New returns the JSON API handler; mount it at Prefix.
func New(reg *registry.Service, authn *auth.Authenticator, logger *slog.Logger) *Handler {
	if logger == nil {
		logger = slog.Default()
	}
	h := &Handler{reg: reg, authn: authn, logger: logger, mux: http.NewServeMux()}
	h.mux.HandleFunc("GET /api/v1/orgs/{org}/members", h.listMembers)
	h.mux.HandleFunc("PUT /api/v1/orgs/{org}/members/{username}", h.putMember)
	h.mux.HandleFunc("DELETE /api/v1/orgs/{org}/members/{username}", h.removeMember)
	return h
}

// ServeHTTP authenticates the request and dispatches it.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p, err := h.authenticate(r.Context(), r.Header)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	h.mux.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), p)))
}

// authenticate mirrors the Connect interceptor: no Authorization header is the
// anonymous principal; a malformed, unknown or expired token is Unauthenticated.
func (h *Handler) authenticate(ctx context.Context, header http.Header) (auth.Principal, error) {
	vals := header.Values("Authorization")
	if len(vals) == 0 {
		return auth.Principal{}, nil
	}
	if len(vals) > 1 {
		return auth.Principal{}, auth.ErrUnauthenticated
	}
	token, ok := auth.ParseBearerHeader(vals[0])
	if !ok {
		return auth.Principal{}, auth.ErrUnauthenticated
	}
	return h.authn.Authenticate(ctx, token)
}

type memberJSON struct {
	Username   string    `json:"username"`
	UserID     string    `json:"user_id"`
	Role       string    `json:"role"`
	CreateTime time.Time `json:"create_time"`
}

type listMembersJSON struct {
	Members []memberJSON `json:"members"`
}

type putMemberJSON struct {
	Role string `json:"role"`
}

func toMemberJSON(m registry.OrgMemberInfo) memberJSON {
	return memberJSON{Username: m.Username, UserID: m.UserID, Role: RoleName(m.Role), CreateTime: m.CreateTime}
}

// RoleName renders an organization role as "owner", "member", or "viewer".
func RoleName(r storage.OrgRole) string {
	switch r {
	case storage.OrgRoleOwner:
		return "owner"
	case storage.OrgRoleViewer:
		return "viewer"
	default:
		return "member"
	}
}

// ParseRole parses "owner", "member", or "viewer" (case-insensitive).
func ParseRole(s string) (storage.OrgRole, bool) {
	switch strings.ToLower(s) {
	case "viewer":
		return storage.OrgRoleViewer, true
	case "member":
		return storage.OrgRoleMember, true
	case "owner":
		return storage.OrgRoleOwner, true
	}
	return 0, false
}

func (h *Handler) listMembers(w http.ResponseWriter, r *http.Request) {
	members, err := h.reg.ListOrgMembers(r.Context(), registry.OwnerRefInput{Name: r.PathValue("org")})
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	out := listMembersJSON{Members: make([]memberJSON, len(members))}
	for i, m := range members {
		out.Members[i] = toMemberJSON(m)
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) putMember(w http.ResponseWriter, r *http.Request) {
	var body putMemberJSON
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_argument", "invalid JSON body: "+err.Error())
		return
	}
	role, ok := ParseRole(body.Role)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_argument", `role must be "owner", "member", or "viewer"`)
		return
	}
	m, err := h.reg.PutOrgMember(r.Context(), registry.OwnerRefInput{Name: r.PathValue("org")}, r.PathValue("username"), role)
	if err != nil {
		h.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toMemberJSON(m))
}

func (h *Handler) removeMember(w http.ResponseWriter, r *http.Request) {
	if err := h.reg.RemoveOrgMember(r.Context(), registry.OwnerRefInput{Name: r.PathValue("org")}, r.PathValue("username")); err != nil {
		h.writeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// writeErr maps domain errors to HTTP statuses like connectapi.toConnectError;
// unknown errors are logged and masked.
func (h *Handler) writeErr(w http.ResponseWriter, r *http.Request, err error) {
	var rateErr *registry.RateLimitError
	if errors.As(err, &rateErr) {
		w.Header().Set("Retry-After", strconv.Itoa(writethrottle.RetryAfterSeconds(rateErr.RetryAfter)))
		writeError(w, http.StatusTooManyRequests, "resource_exhausted", rateErr.Error())
		return
	}
	switch {
	case errors.Is(err, registry.ErrRateLimited):
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusTooManyRequests, "resource_exhausted", err.Error())
	case errors.Is(err, storage.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, storage.ErrAlreadyExists):
		writeError(w, http.StatusConflict, "already_exists", err.Error())
	case errors.Is(err, storage.ErrInUse), errors.Is(err, registry.ErrFailedPrecondition):
		writeError(w, http.StatusPreconditionFailed, "failed_precondition", err.Error())
	case errors.Is(err, registry.ErrInvalidArgument):
		writeError(w, http.StatusBadRequest, "invalid_argument", err.Error())
	case errors.Is(err, auth.ErrPermissionDenied):
		writeError(w, http.StatusForbidden, "permission_denied", err.Error())
	case errors.Is(err, auth.ErrUnauthenticated):
		writeError(w, http.StatusUnauthorized, "unauthenticated", "missing, invalid or expired bearer token")
	default:
		h.logger.ErrorContext(r.Context(), "internal httpapi error", "error", err)
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
	}
}

type errorJSON struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, errorJSON{Code: code, Message: message})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
