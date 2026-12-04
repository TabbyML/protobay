package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/icycodes/protobay/internal/storage"
)

// Config configures token authentication and the Connect auth interceptor.
type Config struct {
	AdminToken    string
	AdminUsername string
	Logger        *slog.Logger
	// Now overrides the clock used for expiry and last_used_time checks.
	// Defaults to time.Now when nil.
	Now func() time.Time
}

// Authenticator resolves raw bearer tokens into Principals using an optional
// bootstrap admin token and a MetadataStore.
type Authenticator struct {
	meta          storage.MetadataStore
	adminToken    string
	adminUsername string
	logger        *slog.Logger
	now           func() time.Time
}

// NewAuthenticator builds an Authenticator backed by meta and cfg.
func NewAuthenticator(meta storage.MetadataStore, cfg Config) *Authenticator {
	adminUsername := strings.TrimSpace(cfg.AdminUsername)
	if adminUsername == "" {
		adminUsername = defaultAdminUsername
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Authenticator{
		meta:          meta,
		adminToken:    cfg.AdminToken,
		adminUsername: adminUsername,
		logger:        logger,
		now:           nowFn,
	}
}

// Authenticate validates rawToken and returns the corresponding Principal.
//
// Resolution order:
//  1. Constant-time comparison against the configured bootstrap admin token.
//  2. Lookup by SHA-256 hash in MetadataStore.
//  3. Reject expired tokens and deactivated users with ErrUnauthenticated.
//  4. Best-effort TouchToken (errors are logged, never returned).
func (a *Authenticator) Authenticate(ctx context.Context, rawToken string) (Principal, error) {
	if rawToken == "" {
		return Principal{}, ErrUnauthenticated
	}

	if a.adminToken != "" && subtle.ConstantTimeCompare([]byte(rawToken), []byte(a.adminToken)) == 1 {
		return a.authenticateAdmin(ctx)
	}

	if a.meta == nil {
		return Principal{}, ErrUnauthenticated
	}

	hash := HashToken(rawToken)
	tok, err := a.meta.GetTokenByHash(ctx, hash)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return Principal{}, ErrUnauthenticated
		}
		return Principal{}, fmt.Errorf("auth: lookup token: %w", err)
	}

	now := a.now().UTC()
	if tok.ExpireTime != nil && !now.Before(*tok.ExpireTime) {
		return Principal{}, ErrUnauthenticated
	}

	user, err := a.meta.GetUserByID(ctx, tok.UserID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return Principal{}, ErrUnauthenticated
		}
		return Principal{}, fmt.Errorf("auth: lookup user: %w", err)
	}
	if user.Deactivated {
		return Principal{}, ErrUnauthenticated
	}

	if err := a.meta.TouchToken(ctx, tok.ID, now); err != nil {
		a.logger.WarnContext(ctx, "failed to update token last_used_time", "token_id", tok.ID, "error", err)
	}

	return Principal{
		UserID:       user.ID,
		Username:     user.Username,
		Admin:        user.Admin,
		TokenScope:   tok.Scope,
		TokenOwnerID: tok.OwnerID,
	}, nil
}

func (a *Authenticator) authenticateAdmin(ctx context.Context) (Principal, error) {
	if a.meta == nil {
		return Principal{}, errors.New("auth: metadata store is nil")
	}
	u, err := a.meta.GetUserByUsername(ctx, a.adminUsername)
	if err != nil {
		if !errors.Is(err, storage.ErrNotFound) {
			return Principal{}, fmt.Errorf("auth: lookup bootstrap admin %q: %w", a.adminUsername, err)
		}
		u, err = EnsureAdmin(ctx, a.meta, a.adminUsername)
		if err != nil {
			return Principal{}, err
		}
	}
	if u.Deactivated {
		return Principal{}, ErrUnauthenticated
	}
	return Principal{
		UserID:   u.ID,
		Username: u.Username,
		Admin:    true,
	}, nil
}

// NewInterceptor returns a Connect server interceptor (unary and streaming
// handler sides) that parses Authorization: Bearer tokens and attaches a
// Principal to the request context.
//
// When no Authorization header is present, the zero-value anonymous Principal
// is attached and the RPC proceeds so each handler/service can apply its own
// read/write authorization rules. When an Authorization header is present but
// malformed, non-Bearer, unknown, expired, or belongs to a deactivated user,
// the request is rejected with connect.CodeUnauthenticated.
func NewInterceptor(meta storage.MetadataStore, cfg Config) connect.Interceptor {
	return NewAuthenticator(meta, cfg).Interceptor()
}

// Interceptor returns a Connect server interceptor backed by a.
func (a *Authenticator) Interceptor() connect.Interceptor {
	return &interceptor{auth: a}
}

type interceptor struct {
	auth *Authenticator
}

func (i *interceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		p, err := i.authenticateHeader(ctx, req.Header())
		if err != nil {
			return nil, err
		}
		return next(WithPrincipal(ctx, p), req)
	}
}

func (i *interceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (i *interceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		p, err := i.authenticateHeader(ctx, conn.RequestHeader())
		if err != nil {
			return err
		}
		return next(WithPrincipal(ctx, p), conn)
	}
}

func (i *interceptor) authenticateHeader(ctx context.Context, header http.Header) (Principal, error) {
	vals := header.Values("Authorization")
	if len(vals) == 0 {
		return Principal{}, nil
	}
	if len(vals) > 1 {
		return Principal{}, connect.NewError(connect.CodeUnauthenticated, errors.New("multiple authorization headers"))
	}

	rawToken, ok := ParseBearerHeader(vals[0])
	if !ok {
		return Principal{}, connect.NewError(connect.CodeUnauthenticated, errors.New("invalid authorization header"))
	}

	p, err := i.auth.Authenticate(ctx, rawToken)
	if err != nil {
		if errors.Is(err, ErrUnauthenticated) {
			return Principal{}, connect.NewError(connect.CodeUnauthenticated, errors.New("invalid or expired bearer token"))
		}
		i.auth.logger.ErrorContext(ctx, "authentication backend error", "error", err)
		return Principal{}, connect.NewError(connect.CodeInternal, errors.New("internal error"))
	}
	return p, nil
}

// ParseBearerHeader extracts the token from an "Authorization: Bearer <token>"
// value. It rejects non-Bearer schemes, empty tokens, and embedded whitespace.
func ParseBearerHeader(v string) (string, bool) {
	scheme, token, ok := strings.Cut(v, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}
