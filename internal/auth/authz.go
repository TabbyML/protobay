package auth

import (
	"errors"

	"github.com/icycodes/protobay/internal/storage"
)

var (
	// ErrUnauthenticated indicates that credentials are missing, malformed, or invalid.
	ErrUnauthenticated = errors.New("auth: unauthenticated")
	// ErrPermissionDenied indicates an authenticated caller lacks permission for the operation.
	ErrPermissionDenied = errors.New("auth: permission denied")
)

func orgRoleCanRead(r storage.OrgRole) bool {
	return r == storage.OrgRoleViewer || r == storage.OrgRoleMember || r == storage.OrgRoleOwner
}

func orgRoleCanWrite(r storage.OrgRole) bool {
	return r == storage.OrgRoleMember || r == storage.OrgRoleOwner
}

// CanReadModule checks whether p is allowed to read module m. orgRole is p's
// role in m.OwnerID (0 when m is user-owned or p is not a member).
//
// Public modules are readable by anyone when allowAnonymousRead is true, or by
// any authenticated principal when false (including read-only and owner-scoped
// tokens). Private modules are readable only by an admin, the owning user, or
// any viewer, member, or owner of the owning organization (anonymous callers
// get ErrUnauthenticated; other authenticated callers get ErrPermissionDenied).
// When p.TokenOwnerID is non-empty, private reads are further restricted to
// modules where m.OwnerID == p.TokenOwnerID (even for admins).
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
	if p.TokenOwnerID != "" && m.OwnerID != p.TokenOwnerID {
		return ErrPermissionDenied
	}
	if p.Admin || m.OwnerID == p.UserID || orgRoleCanRead(orgRole) {
		return nil
	}
	return ErrPermissionDenied
}

// CanWriteModule checks whether p is allowed to mutate module m (update,
// delete, upload commits, or mutate labels): an admin, the owning user, or a
// member or owner of the owning organization (viewers are rejected). Read-only
// tokens are always rejected, and owner-scoped tokens may only mutate modules
// owned by p.TokenOwnerID (even for admins). orgRole is as for CanReadModule.
func CanWriteModule(p Principal, m storage.Module, orgRole storage.OrgRole) error {
	if !p.Authenticated() {
		return ErrUnauthenticated
	}
	if p.TokenScope == storage.TokenScopeRead {
		return ErrPermissionDenied
	}
	if p.TokenOwnerID != "" && m.OwnerID != p.TokenOwnerID {
		return ErrPermissionDenied
	}
	if p.Admin || m.OwnerID == p.UserID || orgRoleCanWrite(orgRole) {
		return nil
	}
	return ErrPermissionDenied
}

// CanManageOrg checks whether p may manage the organization identified by orgID
// (update its profile, delete it, change membership): an admin or an org owner.
// Read-only tokens are always rejected, and owner-scoped tokens may only manage
// the organization matching p.TokenOwnerID (even for admins).
func CanManageOrg(p Principal, orgID string, orgRole storage.OrgRole) error {
	if !p.Authenticated() {
		return ErrUnauthenticated
	}
	if p.TokenScope == storage.TokenScopeRead {
		return ErrPermissionDenied
	}
	if p.TokenOwnerID != "" && orgID != p.TokenOwnerID {
		return ErrPermissionDenied
	}
	if p.Admin || orgRole == storage.OrgRoleOwner {
		return nil
	}
	return ErrPermissionDenied
}

// CanCreateOrg checks whether p may create a new organization. Read-only and
// owner-scoped tokens are rejected (even for admins).
func CanCreateOrg(p Principal) error {
	if !p.Authenticated() {
		return ErrUnauthenticated
	}
	if p.TokenScope == storage.TokenScopeRead || p.TokenOwnerID != "" {
		return ErrPermissionDenied
	}
	return nil
}

// CanCreateModuleUnder checks whether p may create a module under owner: an
// admin, the user owner itself, or a member or owner of the organization owner
// (viewers are rejected). Read-only tokens are always rejected, and
// owner-scoped tokens may only create modules under p.TokenOwnerID (even for
// admins). orgRole is p's role in owner (0 for user owners or non-members).
func CanCreateModuleUnder(p Principal, owner storage.Owner, orgRole storage.OrgRole) error {
	if !p.Authenticated() {
		return ErrUnauthenticated
	}
	if p.TokenScope == storage.TokenScopeRead {
		return ErrPermissionDenied
	}
	if p.TokenOwnerID != "" && owner.ID != p.TokenOwnerID {
		return ErrPermissionDenied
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
		if orgRoleCanWrite(orgRole) {
			return nil
		}
	}
	return ErrPermissionDenied
}

// CanAdminWrite checks whether p may perform an admin-only write action (such
// as auto-creating an organization or overriding admin-only write restrictions).
// A read-only token of an admin user is rejected. When p.TokenOwnerID is set,
// targetOwnerID must be non-empty and match p.TokenOwnerID.
func CanAdminWrite(p Principal, targetOwnerID string) error {
	if !p.Authenticated() {
		return ErrUnauthenticated
	}
	if !p.Admin || p.TokenScope == storage.TokenScopeRead {
		return ErrPermissionDenied
	}
	if p.TokenOwnerID != "" && (targetOwnerID == "" || targetOwnerID != p.TokenOwnerID) {
		return ErrPermissionDenied
	}
	return nil
}
