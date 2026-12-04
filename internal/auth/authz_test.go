package auth_test

import (
	"errors"
	"testing"

	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/storage"
)

func TestCanReadModule(t *testing.T) {
	owner := auth.Principal{UserID: "user-alice", Username: "alice", Admin: false}
	other := auth.Principal{UserID: "user-bob", Username: "bob", Admin: false}
	admin := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true}
	anon := auth.Principal{}

	ownerWrite := auth.Principal{UserID: "user-alice", Username: "alice", TokenScope: storage.TokenScopeWrite}
	ownerRead := auth.Principal{UserID: "user-alice", Username: "alice", TokenScope: storage.TokenScopeRead}
	adminRead := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true, TokenScope: storage.TokenScopeRead}
	ownerScopedSelf := auth.Principal{UserID: "user-alice", Username: "alice", TokenScope: storage.TokenScopeRead, TokenOwnerID: "user-alice"}
	ownerScopedOrg := auth.Principal{UserID: "user-alice", Username: "alice", TokenScope: storage.TokenScopeWrite, TokenOwnerID: "org-acme"}
	adminScopedOrg := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true, TokenScope: storage.TokenScopeWrite, TokenOwnerID: "org-acme"}

	publicMod := storage.Module{ID: "m1", OwnerID: owner.UserID, Visibility: storage.VisibilityPublic}
	publicOtherMod := storage.Module{ID: "m4", OwnerID: "org-other", Visibility: storage.VisibilityPublic}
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
		{"public/anon-allowed/owner-scoped-other-owner", ownerScopedOrg, publicOtherMod, 0, true, nil},

		// Public module with allowAnonymousRead = false
		{"public/anon-denied/anonymous", anon, publicMod, 0, false, auth.ErrUnauthenticated},
		{"public/anon-denied/owner", owner, publicMod, 0, false, nil},
		{"public/anon-denied/other", other, publicMod, 0, false, nil},
		{"public/anon-denied/admin", admin, publicMod, 0, false, nil},
		{"public/anon-denied/read-token", ownerRead, publicOtherMod, 0, false, nil},
		{"public/anon-denied/owner-scoped-other-owner", ownerScopedOrg, publicOtherMod, 0, false, nil},

		// Private user-owned module
		{"private-user/anonymous", anon, privateUserMod, 0, true, auth.ErrUnauthenticated},
		{"private-user/owner", owner, privateUserMod, 0, false, nil},
		{"private-user/owner-write-token", ownerWrite, privateUserMod, 0, false, nil},
		{"private-user/owner-read-token", ownerRead, privateUserMod, 0, false, nil},
		{"private-user/admin", admin, privateUserMod, 0, false, nil},
		{"private-user/admin-read-token", adminRead, privateUserMod, 0, false, nil},
		{"private-user/other", other, privateUserMod, 0, true, auth.ErrPermissionDenied},
		{"private-user/owner-scoped-matching", ownerScopedSelf, privateUserMod, 0, false, nil},
		{"private-user/owner-scoped-mismatch", ownerScopedOrg, privateUserMod, 0, false, auth.ErrPermissionDenied},
		{"private-user/admin-scoped-mismatch", adminScopedOrg, privateUserMod, 0, false, auth.ErrPermissionDenied},

		// Private org-owned module
		{"private-org/anonymous", anon, privateOrgMod, 0, true, auth.ErrUnauthenticated},
		{"private-org/admin", admin, privateOrgMod, 0, true, nil},
		{"private-org/admin-read-token", adminRead, privateOrgMod, 0, true, nil},
		{"private-org/admin-scoped-matching", adminScopedOrg, privateOrgMod, 0, true, nil},
		{"private-org/non-admin", owner, privateOrgMod, 0, true, auth.ErrPermissionDenied},
		{"private-org/viewer", other, privateOrgMod, storage.OrgRoleViewer, false, nil},
		{"private-org/viewer-read-token", ownerRead, privateOrgMod, storage.OrgRoleViewer, false, nil},
		{"private-org/viewer-scoped-matching", ownerScopedOrg, privateOrgMod, storage.OrgRoleViewer, false, nil},
		{"private-org/viewer-scoped-mismatch", ownerScopedSelf, privateOrgMod, storage.OrgRoleViewer, false, auth.ErrPermissionDenied},
		{"private-org/anonymous-with-viewer-role", anon, privateOrgMod, storage.OrgRoleViewer, true, auth.ErrUnauthenticated},
		{"private-org/unknown-role", other, privateOrgMod, storage.OrgRole(99), false, auth.ErrPermissionDenied},
		{"private-org/member", other, privateOrgMod, storage.OrgRoleMember, false, nil},
		{"private-org/member-read-token", ownerRead, privateOrgMod, storage.OrgRoleMember, false, nil},
		{"private-org/member-scoped-matching", ownerScopedOrg, privateOrgMod, storage.OrgRoleMember, false, nil},
		{"private-org/member-scoped-mismatch", ownerScopedSelf, privateOrgMod, storage.OrgRoleMember, false, auth.ErrPermissionDenied},
		{"private-org/non-member-scoped-matching", ownerScopedOrg, privateOrgMod, 0, false, auth.ErrPermissionDenied},
		{"private-org/org-owner", other, privateOrgMod, storage.OrgRoleOwner, false, nil},
		{"private-org/anonymous-with-role", anon, privateOrgMod, storage.OrgRoleMember, true, auth.ErrUnauthenticated},
		{"public-org/anon-denied/viewer", other, storage.Module{OwnerID: "org-acme", Visibility: storage.VisibilityPublic}, storage.OrgRoleViewer, false, nil},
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

	ownerWrite := auth.Principal{UserID: "user-alice", Username: "alice", TokenScope: storage.TokenScopeWrite}
	ownerRead := auth.Principal{UserID: "user-alice", Username: "alice", TokenScope: storage.TokenScopeRead}
	adminWrite := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true, TokenScope: storage.TokenScopeWrite}
	adminRead := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true, TokenScope: storage.TokenScopeRead}
	ownerScopedSelf := auth.Principal{UserID: "user-alice", Username: "alice", TokenScope: storage.TokenScopeWrite, TokenOwnerID: "user-alice"}
	ownerScopedOrg := auth.Principal{UserID: "user-alice", Username: "alice", TokenScope: storage.TokenScopeWrite, TokenOwnerID: "org-acme"}
	ownerScopedOrgRead := auth.Principal{UserID: "user-alice", Username: "alice", TokenScope: storage.TokenScopeRead, TokenOwnerID: "org-acme"}
	adminScopedOrg := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true, TokenScope: storage.TokenScopeWrite, TokenOwnerID: "org-acme"}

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
		{"user-mod/owner-write-token", ownerWrite, userMod, 0, nil},
		{"user-mod/owner-read-token", ownerRead, userMod, 0, auth.ErrPermissionDenied},
		{"user-mod/admin", admin, userMod, 0, nil},
		{"user-mod/admin-write-token", adminWrite, userMod, 0, nil},
		{"user-mod/admin-read-token", adminRead, userMod, 0, auth.ErrPermissionDenied},
		{"user-mod/other", other, userMod, 0, auth.ErrPermissionDenied},
		{"user-mod/owner-scoped-matching", ownerScopedSelf, userMod, 0, nil},
		{"user-mod/owner-scoped-mismatch", ownerScopedOrg, userMod, 0, auth.ErrPermissionDenied},
		{"user-mod/admin-scoped-mismatch", adminScopedOrg, userMod, 0, auth.ErrPermissionDenied},

		{"org-mod/anonymous", anon, orgMod, 0, auth.ErrUnauthenticated},
		{"org-mod/admin", admin, orgMod, 0, nil},
		{"org-mod/admin-read-token", adminRead, orgMod, 0, auth.ErrPermissionDenied},
		{"org-mod/admin-scoped-matching", adminScopedOrg, orgMod, 0, nil},
		{"org-mod/non-member", owner, orgMod, 0, auth.ErrPermissionDenied},
		{"org-mod/non-member-scoped-matching", ownerScopedOrg, orgMod, 0, auth.ErrPermissionDenied},
		{"org-mod/viewer", other, orgMod, storage.OrgRoleViewer, auth.ErrPermissionDenied},
		{"org-mod/viewer-write-token", ownerWrite, orgMod, storage.OrgRoleViewer, auth.ErrPermissionDenied},
		{"org-mod/viewer-scoped-matching", ownerScopedOrg, orgMod, storage.OrgRoleViewer, auth.ErrPermissionDenied},
		{"org-mod/anonymous-with-viewer-role", anon, orgMod, storage.OrgRoleViewer, auth.ErrUnauthenticated},
		{"org-mod/unknown-role", other, orgMod, storage.OrgRole(99), auth.ErrPermissionDenied},
		{"org-mod/member", other, orgMod, storage.OrgRoleMember, nil},
		{"org-mod/member-read-token", ownerRead, orgMod, storage.OrgRoleMember, auth.ErrPermissionDenied},
		{"org-mod/member-scoped-matching", ownerScopedOrg, orgMod, storage.OrgRoleMember, nil},
		{"org-mod/member-scoped-matching-readonly", ownerScopedOrgRead, orgMod, storage.OrgRoleMember, auth.ErrPermissionDenied},
		{"org-mod/member-scoped-mismatch", ownerScopedSelf, orgMod, storage.OrgRoleMember, auth.ErrPermissionDenied},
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
	userWrite := auth.Principal{UserID: "user-alice", Username: "alice", TokenScope: storage.TokenScopeWrite}
	userRead := auth.Principal{UserID: "user-alice", Username: "alice", TokenScope: storage.TokenScopeRead}
	userScopedAcme := auth.Principal{UserID: "user-alice", Username: "alice", TokenScope: storage.TokenScopeWrite, TokenOwnerID: "org-acme"}
	userScopedOther := auth.Principal{UserID: "user-alice", Username: "alice", TokenScope: storage.TokenScopeWrite, TokenOwnerID: "org-other"}
	admin := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true}
	adminRead := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true, TokenScope: storage.TokenScopeRead}
	adminScopedAcme := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true, TokenScope: storage.TokenScopeWrite, TokenOwnerID: "org-acme"}
	adminScopedOther := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true, TokenScope: storage.TokenScopeWrite, TokenOwnerID: "org-other"}
	anon := auth.Principal{}
	tests := []struct {
		name      string
		principal auth.Principal
		orgID     string
		orgRole   storage.OrgRole
		wantErr   error
	}{
		{"anonymous", anon, "org-acme", 0, auth.ErrUnauthenticated},
		{"anonymous-with-role", anon, "org-acme", storage.OrgRoleOwner, auth.ErrUnauthenticated},
		{"non-member", user, "org-acme", 0, auth.ErrPermissionDenied},
		{"viewer", user, "org-acme", storage.OrgRoleViewer, auth.ErrPermissionDenied},
		{"viewer-scoped-matching", userScopedAcme, "org-acme", storage.OrgRoleViewer, auth.ErrPermissionDenied},
		{"member", user, "org-acme", storage.OrgRoleMember, auth.ErrPermissionDenied},
		{"owner", user, "org-acme", storage.OrgRoleOwner, nil},
		{"owner-write-token", userWrite, "org-acme", storage.OrgRoleOwner, nil},
		{"owner-read-token", userRead, "org-acme", storage.OrgRoleOwner, auth.ErrPermissionDenied},
		{"owner-scoped-matching", userScopedAcme, "org-acme", storage.OrgRoleOwner, nil},
		{"owner-scoped-mismatch", userScopedOther, "org-acme", storage.OrgRoleOwner, auth.ErrPermissionDenied},
		{"admin", admin, "org-acme", 0, nil},
		{"admin-read-token", adminRead, "org-acme", 0, auth.ErrPermissionDenied},
		{"admin-scoped-matching", adminScopedAcme, "org-acme", 0, nil},
		{"admin-scoped-mismatch", adminScopedOther, "org-acme", 0, auth.ErrPermissionDenied},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := auth.CanManageOrg(tc.principal, tc.orgID, tc.orgRole); !errors.Is(err, tc.wantErr) {
				t.Fatalf("CanManageOrg = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestCanCreateOrg(t *testing.T) {
	user := auth.Principal{UserID: "user-alice", Username: "alice"}
	userWrite := auth.Principal{UserID: "user-alice", Username: "alice", TokenScope: storage.TokenScopeWrite}
	userRead := auth.Principal{UserID: "user-alice", Username: "alice", TokenScope: storage.TokenScopeRead}
	userScoped := auth.Principal{UserID: "user-alice", Username: "alice", TokenScope: storage.TokenScopeWrite, TokenOwnerID: "user-alice"}
	admin := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true}
	adminRead := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true, TokenScope: storage.TokenScopeRead}
	adminScoped := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true, TokenScope: storage.TokenScopeWrite, TokenOwnerID: "org-acme"}
	anon := auth.Principal{}
	tests := []struct {
		name      string
		principal auth.Principal
		wantErr   error
	}{
		{"anonymous", anon, auth.ErrUnauthenticated},
		{"user-session", user, nil},
		{"user-write-token", userWrite, nil},
		{"user-read-token", userRead, auth.ErrPermissionDenied},
		{"user-owner-scoped", userScoped, auth.ErrPermissionDenied},
		{"admin-session", admin, nil},
		{"admin-read-token", adminRead, auth.ErrPermissionDenied},
		{"admin-owner-scoped", adminScoped, auth.ErrPermissionDenied},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := auth.CanCreateOrg(tc.principal); !errors.Is(err, tc.wantErr) {
				t.Fatalf("CanCreateOrg = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestCanAdminWrite(t *testing.T) {
	user := auth.Principal{UserID: "user-alice", Username: "alice"}
	admin := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true}
	adminWrite := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true, TokenScope: storage.TokenScopeWrite}
	adminRead := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true, TokenScope: storage.TokenScopeRead}
	adminScoped := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true, TokenScope: storage.TokenScopeWrite, TokenOwnerID: "org-acme"}
	anon := auth.Principal{}
	tests := []struct {
		name          string
		principal     auth.Principal
		targetOwnerID string
		wantErr       error
	}{
		{"anonymous", anon, "", auth.ErrUnauthenticated},
		{"non-admin", user, "", auth.ErrPermissionDenied},
		{"admin-session", admin, "", nil},
		{"admin-write-token", adminWrite, "org-acme", nil},
		{"admin-read-token", adminRead, "", auth.ErrPermissionDenied},
		{"admin-read-token-with-target", adminRead, "org-acme", auth.ErrPermissionDenied},
		{"admin-scoped-matching", adminScoped, "org-acme", nil},
		{"admin-scoped-mismatch", adminScoped, "org-other", auth.ErrPermissionDenied},
		{"admin-scoped-empty-target", adminScoped, "", auth.ErrPermissionDenied},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := auth.CanAdminWrite(tc.principal, tc.targetOwnerID); !errors.Is(err, tc.wantErr) {
				t.Fatalf("CanAdminWrite = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestCanCreateModuleUnder(t *testing.T) {
	alice := auth.Principal{UserID: "user-alice", Username: "alice"}
	aliceWrite := auth.Principal{UserID: "user-alice", Username: "alice", TokenScope: storage.TokenScopeWrite}
	aliceRead := auth.Principal{UserID: "user-alice", Username: "alice", TokenScope: storage.TokenScopeRead}
	aliceScopedSelf := auth.Principal{UserID: "user-alice", Username: "alice", TokenScope: storage.TokenScopeWrite, TokenOwnerID: "user-alice"}
	aliceScopedOrg := auth.Principal{UserID: "user-alice", Username: "alice", TokenScope: storage.TokenScopeWrite, TokenOwnerID: "org-acme"}
	bob := auth.Principal{UserID: "user-bob", Username: "bob"}
	admin := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true}
	adminRead := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true, TokenScope: storage.TokenScopeRead}
	adminScopedOrg := auth.Principal{UserID: "user-admin", Username: "admin", Admin: true, TokenScope: storage.TokenScopeWrite, TokenOwnerID: "org-acme"}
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
		{"own-user-write-token", aliceWrite, aliceOwner, 0, nil},
		{"own-user-read-token", aliceRead, aliceOwner, 0, auth.ErrPermissionDenied},
		{"own-user-scoped-matching", aliceScopedSelf, aliceOwner, 0, nil},
		{"own-user-scoped-mismatch", aliceScopedOrg, aliceOwner, 0, auth.ErrPermissionDenied},
		{"other-user", bob, aliceOwner, 0, auth.ErrPermissionDenied},
		{"org-non-member", bob, org, 0, auth.ErrPermissionDenied},
		{"org-viewer", bob, org, storage.OrgRoleViewer, auth.ErrPermissionDenied},
		{"org-viewer-write-token", aliceWrite, org, storage.OrgRoleViewer, auth.ErrPermissionDenied},
		{"org-viewer-scoped-matching", aliceScopedOrg, org, storage.OrgRoleViewer, auth.ErrPermissionDenied},
		{"org-unknown-role", bob, org, storage.OrgRole(99), auth.ErrPermissionDenied},
		{"org-member", bob, org, storage.OrgRoleMember, nil},
		{"org-member-read-token", aliceRead, org, storage.OrgRoleMember, auth.ErrPermissionDenied},
		{"org-member-scoped-matching", aliceScopedOrg, org, storage.OrgRoleMember, nil},
		{"org-member-scoped-mismatch", aliceScopedSelf, org, storage.OrgRoleMember, auth.ErrPermissionDenied},
		{"org-owner", bob, org, storage.OrgRoleOwner, nil},
		{"admin-org", admin, org, 0, nil},
		{"admin-org-read-token", adminRead, org, 0, auth.ErrPermissionDenied},
		{"admin-org-scoped-matching", adminScopedOrg, org, 0, nil},
		{"admin-user", admin, aliceOwner, 0, nil},
		{"admin-user-read-token", adminRead, aliceOwner, 0, auth.ErrPermissionDenied},
		{"admin-user-scoped-mismatch", adminScopedOrg, aliceOwner, 0, auth.ErrPermissionDenied},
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
	for _, name := range []string{"api", "API", "oauth2", "static", "healthz", "readyz", "metrics", "METRICS", "buf", "admin-api",
		"login", "logout", "settings", "new", "NEW", "search", "SEARCH"} {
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
