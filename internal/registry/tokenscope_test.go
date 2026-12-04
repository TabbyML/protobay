package registry

import (
	"context"
	"errors"
	"testing"

	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/digest"
	"github.com/TabbyML/protobay/internal/storage"
)

func scopedCtx(u storage.User, scope, ownerID string) context.Context {
	return auth.WithPrincipal(context.Background(), auth.Principal{
		UserID:       u.ID,
		Username:     u.Username,
		Admin:        u.Admin,
		TokenScope:   scope,
		TokenOwnerID: ownerID,
	})
}

func TestScopedAndReadOnlyTokensInRegistry(t *testing.T) {
	f := newFixtureWithOptions(t, Options{
		PublicHost:             testPublicHost,
		AllowAnonymousRead:     false,
		RestrictPublicToAdmins: true,
	})

	// Create org "acme" owned by alice, and modules under alice, acme, and bob.
	orgs, err := f.svc.CreateOrganizations(ctxFor(f.alice), []CreateOrganizationInput{{Name: "acme"}})
	if err != nil {
		t.Fatalf("CreateOrganizations: %v", err)
	}
	acme := orgs[0]

	alicePriv := f.createModule(t, f.alice, "alice", "secret", storage.VisibilityPrivate)
	acmePriv := f.createModule(t, f.alice, "acme", "internal", storage.VisibilityPrivate)
	bobPub := f.createModule(t, f.admin, "bob", "publiclib", storage.VisibilityPublic)

	cAlice := f.upload(t, f.alice, UploadInput{
		Contents: []UploadContent{{
			Module: ModuleRefInput{ID: alicePriv.ID},
			Files:  []digest.File{{Path: "a.proto", Content: []byte("syntax = \"proto3\";\npackage a;\n")}},
		}},
	})[0]

	// 1. Read-only token (regular user & admin) allows reads, rejects ALL mutations.
	for _, tc := range []struct {
		name string
		u    storage.User
	}{
		{"alice-read", f.alice},
		{"admin-read", f.admin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := scopedCtx(tc.u, storage.TokenScopeRead, "")

			// Reads succeed.
			if _, err := f.svc.GetModules(ctx, []ModuleRefInput{{ID: alicePriv.ID}, {ID: bobPub.ID}}); err != nil {
				t.Fatalf("GetModules with read token: %v", err)
			}

			// All mutations fail with ErrPermissionDenied.
			if _, err := f.svc.CreateModules(ctx, []CreateModuleInput{{Owner: OwnerRefInput{Name: "alice"}, Name: "nope"}}); !errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("CreateModules err = %v, want ErrPermissionDenied", err)
			}
			// Admin read-only token must NOT auto-create missing orgs or create public modules.
			if _, err := f.svc.CreateModules(ctx, []CreateModuleInput{{Owner: OwnerRefInput{Name: "brandneworg"}, Name: "nope", Visibility: storage.VisibilityPublic}}); !errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("CreateModules(auto-org) err = %v, want ErrPermissionDenied", err)
			}
			desc := "changed"
			if _, err := f.svc.UpdateModules(ctx, []UpdateModuleInput{{Module: ModuleRefInput{ID: alicePriv.ID}, Description: &desc}}); !errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("UpdateModules err = %v, want ErrPermissionDenied", err)
			}
			if err := f.svc.DeleteModules(ctx, []ModuleRefInput{{ID: alicePriv.ID}}); !errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("DeleteModules err = %v, want ErrPermissionDenied", err)
			}
			if _, err := f.svc.Upload(ctx, UploadInput{Contents: []UploadContent{{Module: ModuleRefInput{ID: alicePriv.ID}, Files: []digest.File{{Path: "b.proto", Content: []byte("syntax = \"proto3\";\n")}}}}}); !errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("Upload err = %v, want ErrPermissionDenied", err)
			}
			if _, err := f.svc.CreateOrUpdateLabels(ctx, []CreateOrUpdateLabelInput{{Label: ModuleLabelRefInput{Owner: "alice", Module: "secret", Label: "v1"}, CommitID: cAlice.ID}}); !errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("CreateOrUpdateLabels err = %v, want ErrPermissionDenied", err)
			}
			if err := f.svc.ArchiveLabels(ctx, []ModuleLabelRefInput{{Owner: "alice", Module: "secret", Label: "main"}}); !errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("ArchiveLabels err = %v, want ErrPermissionDenied", err)
			}
			if _, err := f.svc.CreateOrganizations(ctx, []CreateOrganizationInput{{Name: "neworg"}}); !errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("CreateOrganizations err = %v, want ErrPermissionDenied", err)
			}
			if _, err := f.svc.UpdateOrganizations(ctx, []UpdateOrganizationInput{{Ref: OwnerRefInput{ID: acme.ID}, Description: &desc}}); !errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("UpdateOrganizations err = %v, want ErrPermissionDenied", err)
			}
			if err := f.svc.DeleteOrganizations(ctx, []OwnerRefInput{{ID: acme.ID}}); !errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("DeleteOrganizations err = %v, want ErrPermissionDenied", err)
			}
			if _, err := f.svc.PutOrgMember(ctx, OwnerRefInput{ID: acme.ID}, "bob", storage.OrgRoleMember); !errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("PutOrgMember err = %v, want ErrPermissionDenied", err)
			}
			if err := f.svc.RemoveOrgMember(ctx, OwnerRefInput{ID: acme.ID}, "alice"); !errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("RemoveOrgMember err = %v, want ErrPermissionDenied", err)
			}
		})
	}

	// 2. Owner-scoped write token for acme: can read public modules under any owner,
	// can read/write acme, CANNOT read private modules or mutate under other owners,
	// and CANNOT create new orgs (even as admin).
	for _, tc := range []struct {
		name string
		u    storage.User
	}{
		{"alice-acme-scoped", f.alice},
		{"admin-acme-scoped", f.admin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := scopedCtx(tc.u, storage.TokenScopeWrite, acme.ID)

			// Public module under another owner is readable.
			if _, err := f.svc.GetModules(ctx, []ModuleRefInput{{ID: bobPub.ID}}); err != nil {
				t.Fatalf("GetModules(bobPub): %v", err)
			}
			// Private module under acme is readable.
			if _, err := f.svc.GetModules(ctx, []ModuleRefInput{{ID: acmePriv.ID}}); err != nil {
				t.Fatalf("GetModules(acmePriv): %v", err)
			}
			// Private module under alice is NOT readable (masked as NotFound, filtered out of ListModules).
			if _, err := f.svc.GetModules(ctx, []ModuleRefInput{{ID: alicePriv.ID}}); !errors.Is(err, storage.ErrNotFound) {
				t.Fatalf("GetModules(alicePriv) err = %v, want storage.ErrNotFound", err)
			}
			listed, _, err := f.svc.ListModules(ctx, ListModulesInput{})
			if err != nil {
				t.Fatalf("ListModules: %v", err)
			}
			for _, m := range listed {
				if m.ID == alicePriv.ID {
					t.Fatalf("ListModules leaked alice's private module to acme-scoped token")
				}
			}

			// Cannot mutate alice's module or create module under alice or create new org.
			desc := "ok"
			if _, err := f.svc.UpdateModules(ctx, []UpdateModuleInput{{Module: ModuleRefInput{ID: alicePriv.ID}, Description: &desc}}); !errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("UpdateModules(alicePriv) err = %v, want ErrPermissionDenied", err)
			}
			if _, err := f.svc.CreateModules(ctx, []CreateModuleInput{{Owner: OwnerRefInput{Name: "alice"}, Name: "denied"}}); !errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("CreateModules(alice) err = %v, want ErrPermissionDenied", err)
			}
			if _, err := f.svc.CreateModules(ctx, []CreateModuleInput{{Owner: OwnerRefInput{Name: "brandneworg2"}, Name: "denied"}}); !errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("CreateModules(auto-org) err = %v, want ErrPermissionDenied", err)
			}
			if _, err := f.svc.CreateOrganizations(ctx, []CreateOrganizationInput{{Name: "deniedorg"}}); !errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("CreateOrganizations err = %v, want ErrPermissionDenied", err)
			}

			// CAN mutate acme's module and manage acme.
			if _, err := f.svc.UpdateModules(ctx, []UpdateModuleInput{{Module: ModuleRefInput{ID: acmePriv.ID}, Description: &desc}}); err != nil {
				t.Fatalf("UpdateModules(acmePriv): %v", err)
			}
			if _, err := f.svc.UpdateOrganizations(ctx, []UpdateOrganizationInput{{Ref: OwnerRefInput{ID: acme.ID}, Description: &desc}}); err != nil {
				t.Fatalf("UpdateOrganizations(acme): %v", err)
			}
		})
	}
}
