package auth_test

import (
	"errors"
	"testing"

	"github.com/icycodes/protobuf-registry/internal/auth"
	"github.com/icycodes/protobuf-registry/internal/storage"
)

func TestCanReadModule(t *testing.T) {
	owner := auth.Principal{UserID: "user-alice", Username: "alice", Admin: false}
	other := auth.Principal{UserID: "user-bob", Username: "bob", Admin: false}
	admin := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true}
	anon := auth.Principal{}

	publicMod := storage.Module{ID: "m1", OwnerID: owner.UserID, Visibility: storage.VisibilityPublic}
	privateUserMod := storage.Module{ID: "m2", OwnerID: owner.UserID, Visibility: storage.VisibilityPrivate}
	privateOrgMod := storage.Module{ID: "m3", OwnerID: "org-acme", Visibility: storage.VisibilityPrivate}

	tests := []struct {
		name               string
		principal          auth.Principal
		module             storage.Module
		orgRole            storage.OrgRole
		allowAnonymousRead bool
		wantErr            error
	}{
		// Public module with allowAnonymousRead = true
		{"public/anon-allowed/anonymous", anon, publicMod, 0, true, nil},
		{"public/anon-allowed/owner", owner, publicMod, 0, true, nil},
		{"public/anon-allowed/other", other, publicMod, 0, true, nil},
		{"public/anon-allowed/admin", admin, publicMod, 0, true, nil},

		// Public module with allowAnonymousRead = false
		{"public/anon-denied/anonymous", anon, publicMod, 0, false, auth.ErrUnauthenticated},
		{"public/anon-denied/owner", owner, publicMod, 0, false, nil},
		{"public/anon-denied/other", other, publicMod, 0, false, nil},
		{"public/anon-denied/admin", admin, publicMod, 0, false, nil},

		// Private user-owned module
		{"private-user/anonymous", anon, privateUserMod, 0, true, auth.ErrUnauthenticated},
		{"private-user/owner", owner, privateUserMod, 0, false, nil},
		{"private-user/admin", admin, privateUserMod, 0, false, nil},
		{"private-user/other", other, privateUserMod, 0, true, auth.ErrPermissionDenied},

		// Private org-owned module
		{"private-org/anonymous", anon, privateOrgMod, 0, true, auth.ErrUnauthenticated},
		{"private-org/admin", admin, privateOrgMod, 0, true, nil},
		{"private-org/non-admin", owner, privateOrgMod, 0, true, auth.ErrPermissionDenied},
		{"private-org/member", other, privateOrgMod, storage.OrgRoleMember, false, nil},
		{"private-org/org-owner", other, privateOrgMod, storage.OrgRoleOwner, false, nil},
		{"private-org/anonymous-with-role", anon, privateOrgMod, storage.OrgRoleMember, true, auth.ErrUnauthenticated},
		{"public-org/anon-denied/member", other, storage.Module{OwnerID: "org-acme", Visibility: storage.VisibilityPublic}, storage.OrgRoleMember, false, nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := auth.CanReadModule(tc.principal, tc.module, tc.orgRole, tc.allowAnonymousRead)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("CanReadModule = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestCanWriteModule(t *testing.T) {
	owner := auth.Principal{UserID: "user-alice", Username: "alice", Admin: false}
	other := auth.Principal{UserID: "user-bob", Username: "bob", Admin: false}
	admin := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true}
	anon := auth.Principal{}

	userMod := storage.Module{ID: "m1", OwnerID: owner.UserID, Visibility: storage.VisibilityPublic}
	orgMod := storage.Module{ID: "m2", OwnerID: "org-acme", Visibility: storage.VisibilityPublic}

	tests := []struct {
		name      string
		principal auth.Principal
		module    storage.Module
		orgRole   storage.OrgRole
		wantErr   error
	}{
		{"user-mod/anonymous", anon, userMod, 0, auth.ErrUnauthenticated},
		{"user-mod/owner", owner, userMod, 0, nil},
		{"user-mod/admin", admin, userMod, 0, nil},
		{"user-mod/other", other, userMod, 0, auth.ErrPermissionDenied},

		{"org-mod/anonymous", anon, orgMod, 0, auth.ErrUnauthenticated},
		{"org-mod/admin", admin, orgMod, 0, nil},
		{"org-mod/non-member", owner, orgMod, 0, auth.ErrPermissionDenied},
		{"org-mod/member", other, orgMod, storage.OrgRoleMember, nil},
		{"org-mod/org-owner", other, orgMod, storage.OrgRoleOwner, nil},
		{"org-mod/anonymous-with-role", anon, orgMod, storage.OrgRoleMember, auth.ErrUnauthenticated},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := auth.CanWriteModule(tc.principal, tc.module, tc.orgRole)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("CanWriteModule = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestCanManageOrg(t *testing.T) {
	user := auth.Principal{UserID: "user-alice", Username: "alice"}
	admin := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true}
	anon := auth.Principal{}
	tests := []struct {
		name      string
		principal auth.Principal
		orgRole   storage.OrgRole
		wantErr   error
	}{
		{"anonymous", anon, 0, auth.ErrUnauthenticated},
		{"anonymous-with-role", anon, storage.OrgRoleOwner, auth.ErrUnauthenticated},
		{"non-member", user, 0, auth.ErrPermissionDenied},
		{"member", user, storage.OrgRoleMember, auth.ErrPermissionDenied},
		{"owner", user, storage.OrgRoleOwner, nil},
		{"admin", admin, 0, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := auth.CanManageOrg(tc.principal, tc.orgRole); !errors.Is(err, tc.wantErr) {
				t.Fatalf("CanManageOrg = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestCanCreateModuleUnder(t *testing.T) {
	alice := auth.Principal{UserID: "user-alice", Username: "alice"}
	bob := auth.Principal{UserID: "user-bob", Username: "bob"}
	admin := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true}
	anon := auth.Principal{}
	aliceOwner := storage.Owner{ID: alice.UserID, Name: "alice", Kind: storage.OwnerKindUser}
	org := storage.Owner{ID: "org-acme", Name: "acme", Kind: storage.OwnerKindOrganization}
	tests := []struct {
		name      string
		principal auth.Principal
		owner     storage.Owner
		orgRole   storage.OrgRole
		wantErr   error
	}{
		{"anonymous", anon, org, 0, auth.ErrUnauthenticated},
		{"own-user", alice, aliceOwner, 0, nil},
		{"other-user", bob, aliceOwner, 0, auth.ErrPermissionDenied},
		{"org-non-member", bob, org, 0, auth.ErrPermissionDenied},
		{"org-member", bob, org, storage.OrgRoleMember, nil},
		{"org-owner", bob, org, storage.OrgRoleOwner, nil},
		{"admin-org", admin, org, 0, nil},
		{"admin-user", admin, aliceOwner, 0, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := auth.CanCreateModuleUnder(tc.principal, tc.owner, tc.orgRole); !errors.Is(err, tc.wantErr) {
				t.Fatalf("CanCreateModuleUnder = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestIsReservedOwnerName(t *testing.T) {
	for _, name := range []string{"api", "API", "oauth2", "static", "healthz", "readyz", "buf", "admin-api",
		"login", "logout", "settings"} {
		if !auth.IsReservedOwnerName(name) {
			t.Errorf("IsReservedOwnerName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"alice", "acme", "apis", "admin"} {
		if auth.IsReservedOwnerName(name) {
			t.Errorf("IsReservedOwnerName(%q) = true, want false", name)
		}
	}
}
