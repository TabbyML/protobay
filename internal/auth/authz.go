package auth

import (
	"errors"

	"github.com/icycodes/protobuf-registry/internal/storage"
)

var (
	// ErrUnauthenticated indicates that credentials are missing, malformed, or invalid.
	ErrUnauthenticated = errors.New("auth: unauthenticated")
	// ErrPermissionDenied indicates an authenticated caller lacks permission for the operation.
	ErrPermissionDenied = errors.New("auth: permission denied")
)

// CanReadModule checks whether p is allowed to read module m.
//
// Public modules are readable by anyone when allowAnonymousRead is true, or by
// any authenticated principal when false. Private modules are readable only by
// the owning user or an admin (anonymous callers get ErrUnauthenticated; other
// authenticated callers get ErrPermissionDenied).
func CanReadModule(p Principal, m storage.Module, allowAnonymousRead bool) error {
	if m.Visibility == storage.VisibilityPublic {
		if allowAnonymousRead {
			return nil
		}
		if !p.Authenticated() {
			return ErrUnauthenticated
		}
		return nil
	}

	if !p.Authenticated() {
		return ErrUnauthenticated
	}
	if p.Admin || m.OwnerID == p.UserID {
		return nil
	}
	return ErrPermissionDenied
}

// CanWriteModule checks whether p is allowed to mutate module m (update,
// delete, upload commits, or mutate labels). Only the owning user or an admin
// may write; organization-owned modules have an OwnerID distinct from all user
// IDs, so only admins may write to them.
func CanWriteModule(p Principal, m storage.Module) error {
	if !p.Authenticated() {
		return ErrUnauthenticated
	}
	if p.Admin || m.OwnerID == p.UserID {
		return nil
	}
	return ErrPermissionDenied
}
