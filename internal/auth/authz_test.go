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
		allowAnonymousRead bool
		wantErr            error
	}{
		// Public module with allowAnonymousRead = true
		{"public/anon-allowed/anonymous", anon, publicMod, true, nil},
		{"public/anon-allowed/owner", owner, publicMod, true, nil},
		{"public/anon-allowed/other", other, publicMod, true, nil},
		{"public/anon-allowed/admin", admin, publicMod, true, nil},

		// Public module with allowAnonymousRead = false
		{"public/anon-denied/anonymous", anon, publicMod, false, auth.ErrUnauthenticated},
		{"public/anon-denied/owner", owner, publicMod, false, nil},
		{"public/anon-denied/other", other, publicMod, false, nil},
		{"public/anon-denied/admin", admin, publicMod, false, nil},

		// Private user-owned module
		{"private-user/anonymous", anon, privateUserMod, true, auth.ErrUnauthenticated},
		{"private-user/owner", owner, privateUserMod, false, nil},
		{"private-user/admin", admin, privateUserMod, false, nil},
		{"private-user/other", other, privateUserMod, true, auth.ErrPermissionDenied},

		// Private org-owned module
		{"private-org/anonymous", anon, privateOrgMod, true, auth.ErrUnauthenticated},
		{"private-org/admin", admin, privateOrgMod, true, nil},
		{"private-org/non-admin", owner, privateOrgMod, true, auth.ErrPermissionDenied},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := auth.CanReadModule(tc.principal, tc.module, tc.allowAnonymousRead)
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
		wantErr   error
	}{
		{"user-mod/anonymous", anon, userMod, auth.ErrUnauthenticated},
		{"user-mod/owner", owner, userMod, nil},
		{"user-mod/admin", admin, userMod, nil},
		{"user-mod/other", other, userMod, auth.ErrPermissionDenied},

		{"org-mod/anonymous", anon, orgMod, auth.ErrUnauthenticated},
		{"org-mod/admin", admin, orgMod, nil},
		{"org-mod/non-admin", owner, orgMod, auth.ErrPermissionDenied},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := auth.CanWriteModule(tc.principal, tc.module)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("CanWriteModule = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
