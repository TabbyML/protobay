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

// CanReadModule checks whether p is allowed to read module m. orgRole is p's
// role in m.OwnerID (0 when m is user-owned or p is not a member).
//
// Public modules are readable by anyone when allowAnonymousRead is true, or by
// any authenticated principal when false. Private modules are readable only by
// an admin, the owning user, or any member of the owning organization
// (anonymous callers get ErrUnauthenticated; other authenticated callers get
// ErrPermissionDenied).
func CanReadModule(p Principal, m storage.Module, orgRole storage.OrgRole, allowAnonymousRead bool) error {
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
	if p.Admin || m.OwnerID == p.UserID || orgRole >= storage.OrgRoleMember {
		return nil
	}
	return ErrPermissionDenied
}

// CanWriteModule checks whether p is allowed to mutate module m (update,
// delete, upload commits, or mutate labels): an admin, the owning user, or any
// member of the owning organization. orgRole is as for CanReadModule.
func CanWriteModule(p Principal, m storage.Module, orgRole storage.OrgRole) error {
	if !p.Authenticated() {
		return ErrUnauthenticated
	}
	if p.Admin || m.OwnerID == p.UserID || orgRole >= storage.OrgRoleMember {
		return nil
	}
	return ErrPermissionDenied
}

// CanManageOrg checks whether p may manage an organization (update its
// profile, delete it, change membership): an admin or an org owner.
func CanManageOrg(p Principal, orgRole storage.OrgRole) error {
	if !p.Authenticated() {
		return ErrUnauthenticated
	}
	if p.Admin || orgRole == storage.OrgRoleOwner {
		return nil
	}
	return ErrPermissionDenied
}

// CanCreateModuleUnder checks whether p may create a module under owner: an
// admin, the user owner itself, or any member of the organization owner.
// orgRole is p's role in owner (0 for user owners or non-members).
func CanCreateModuleUnder(p Principal, owner storage.Owner, orgRole storage.OrgRole) error {
	if !p.Authenticated() {
		return ErrUnauthenticated
	}
	if p.Admin {
		return nil
	}
	switch owner.Kind {
	case storage.OwnerKindUser:
		if owner.ID == p.UserID {
			return nil
		}
	case storage.OwnerKindOrganization:
		if orgRole >= storage.OrgRoleMember {
			return nil
		}
	}
	return ErrPermissionDenied
}
