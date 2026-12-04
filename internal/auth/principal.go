// Package auth provides bearer-token authentication, Connect interceptors,
// admin bootstrapping, and module authorization helpers.
package auth

import "context"

// Principal represents the authenticated identity attached to a request context.
// The zero value represents an anonymous (unauthenticated) caller.
type Principal struct {
	UserID   string
	Username string
	Admin    bool
	// TokenScope is the authenticated API token's scope ("read" or "write").
	// Empty means unrestricted user scope (session cookies, bootstrap admin token,
	// or legacy/default write tokens).
	TokenScope string
	// TokenOwnerID optionally restricts an API token to a single owner ID
	// (empty = all owners the user can access).
	TokenOwnerID string
}

// Authenticated reports whether p represents an authenticated user.
func (p Principal) Authenticated() bool {
	return p.UserID != ""
}

type principalContextKey struct{}

// WithPrincipal returns a child context carrying p.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, p)
}

// FromContext returns the Principal attached to ctx, or the zero-value
// anonymous Principal when none is set.
func FromContext(ctx context.Context) Principal {
	if ctx == nil {
		return Principal{}
	}
	p, _ := ctx.Value(principalContextKey{}).(Principal)
	return p
}
