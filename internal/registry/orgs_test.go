package registry

import (
	"context"
	"testing"

	"github.com/TabbyML/protobay/internal/storage"
)

func (f *fixture) createOrg(t *testing.T, u storage.User, name string) storage.Owner {
	t.Helper()
	orgs, err := f.svc.CreateOrganizations(ctxFor(u), []CreateOrganizationInput{{Name: name}})
	if err != nil {
		t.Fatalf("CreateOrganizations(%s): %v", name, err)
	}
	return orgs[0]
}

func (f *fixture) addMember(t *testing.T, by storage.User, org, username string, role storage.OrgRole) {
	t.Helper()
	if _, err := f.svc.PutOrgMember(ctxFor(by), OwnerRefInput{Name: org}, username, role); err != nil {
		t.Fatalf("PutOrgMember(%s, %s): %v", org, username, err)
	}
}

func TestOrganizationLifecycle(t *testing.T) {
	f := newFixture(t)
	ctx := ctxFor(f.alice)

	_, err := f.svc.CreateOrganizations(anonCtx(), []CreateOrganizationInput{{Name: "acme"}})
	assertErrIs(t, err, ErrUnauthenticated)

	orgs, err := f.svc.CreateOrganizations(ctx, []CreateOrganizationInput{{Name: "acme", Description: "ACME"}})
	if err != nil {
		t.Fatalf("CreateOrganizations: %v", err)
	}
	acme := orgs[0]
	if acme.Kind != storage.OwnerKindOrganization || acme.Description != "ACME" {
		t.Fatalf("org = %+v", acme)
	}
	mem, err := f.meta.GetOrgMember(context.Background(), acme.ID, f.alice.ID)
	if err != nil || mem.Role != storage.OrgRoleOwner {
		t.Fatalf("creator membership = %+v, %v; want owner", mem, err)
	}

	// Reserved, invalid and duplicate names.
	for _, name := range []string{"api", "OAuth2", "x", "Has.Dot"} {
		_, err = f.svc.CreateOrganizations(ctx, []CreateOrganizationInput{{Name: name}})
		assertErrIs(t, err, ErrInvalidArgument)
	}
	_, err = f.svc.CreateOrganizations(ctx, []CreateOrganizationInput{{Name: "alice"}})
	assertErrIs(t, err, storage.ErrAlreadyExists)
	// Atomic: a failing second org rolls back the first.
	_, err = f.svc.CreateOrganizations(ctx, []CreateOrganizationInput{{Name: "first"}, {Name: "acme"}})
	assertErrIs(t, err, storage.ErrAlreadyExists)
	_, err = f.meta.GetOwnerByName(context.Background(), "first")
	assertErrIs(t, err, storage.ErrNotFound)

	// Get by name and id; users are NotFound.
	got, err := f.svc.GetOrganizations(anonCtx(), []OwnerRefInput{{Name: "ACME"}, {ID: acme.ID}})
	if err != nil || len(got) != 2 || got[0].ID != acme.ID || got[1].ID != acme.ID {
		t.Fatalf("GetOrganizations = %+v, %v", got, err)
	}
	_, err = f.svc.GetOrganizations(anonCtx(), []OwnerRefInput{{Name: "alice"}})
	assertErrIs(t, err, storage.ErrNotFound)
	_, err = f.svc.GetOrganizations(anonCtx(), nil)
	assertErrIs(t, err, ErrInvalidArgument)

	// Update: owner ok, member and non-member denied.
	f.addMember(t, f.alice, "acme", "bob", storage.OrgRoleMember)
	desc := "updated"
	_, err = f.svc.UpdateOrganizations(ctxFor(f.bob), []UpdateOrganizationInput{{Ref: OwnerRefInput{Name: "acme"}, Description: &desc}})
	assertErrIs(t, err, ErrPermissionDenied)
	updated, err := f.svc.UpdateOrganizations(ctx, []UpdateOrganizationInput{{Ref: OwnerRefInput{Name: "acme"}, Description: &desc}})
	if err != nil || updated[0].Description != "updated" {
		t.Fatalf("UpdateOrganizations = %+v, %v", updated, err)
	}
	stored, _ := f.meta.GetOwnerByID(context.Background(), acme.ID)
	if stored.Description != "updated" {
		t.Fatalf("stored description = %q", stored.Description)
	}
	_, err = f.svc.UpdateOrganizations(ctxFor(f.admin), []UpdateOrganizationInput{{Ref: OwnerRefInput{Name: "alice"}, Description: &desc}})
	assertErrIs(t, err, storage.ErrNotFound)

	// Delete: blocked by modules, member denied, owner allowed.
	m := f.createModule(t, f.bob, "acme", "petapis", storage.VisibilityPublic)
	err = f.svc.DeleteOrganizations(ctx, []OwnerRefInput{{Name: "acme"}})
	assertErrIs(t, err, storage.ErrInUse)
	if err := f.svc.DeleteModules(ctxFor(f.bob), []ModuleRefInput{{ID: m.ID}}); err != nil {
		t.Fatalf("member DeleteModules: %v", err)
	}
	err = f.svc.DeleteOrganizations(ctxFor(f.bob), []OwnerRefInput{{Name: "acme"}})
	assertErrIs(t, err, ErrPermissionDenied)
	if err := f.svc.DeleteOrganizations(ctx, []OwnerRefInput{{Name: "acme"}}); err != nil {
		t.Fatalf("DeleteOrganizations: %v", err)
	}
	_, err = f.svc.GetOrganizations(anonCtx(), []OwnerRefInput{{Name: "acme"}})
	assertErrIs(t, err, storage.ErrNotFound)
}

func TestListOrganizations(t *testing.T) {
	f := newFixture(t)
	acme := f.createOrg(t, f.alice, "acme")
	acmeLabs := f.createOrg(t, f.bob, "acme-labs")
	other := f.createOrg(t, f.bob, "other")
	f.addMember(t, f.bob, "acme-labs", "alice", storage.OrgRoleMember)

	ids := func(os []storage.Owner) []string {
		var out []string
		for _, o := range os {
			out = append(out, o.ID)
		}
		return out
	}
	eq := func(got, want []string) bool {
		if len(got) != len(want) {
			return false
		}
		for i := range got {
			if got[i] != want[i] {
				return false
			}
		}
		return true
	}

	all, next, err := f.svc.ListOrganizations(anonCtx(), ListOrganizationsInput{})
	if err != nil || next != "" || !eq(ids(all), []string{acme.ID, acmeLabs.ID, other.ID}) {
		t.Fatalf("ListOrganizations all = %v, %q, %v", ids(all), next, err)
	}
	byName, _, err := f.svc.ListOrganizations(anonCtx(), ListOrganizationsInput{NameQuery: "ACME", Desc: true})
	if err != nil || !eq(ids(byName), []string{acmeLabs.ID, acme.ID}) {
		t.Fatalf("ListOrganizations name_query = %v, %v", ids(byName), err)
	}
	ofAlice, _, err := f.svc.ListOrganizations(anonCtx(), ListOrganizationsInput{UserRefs: []OwnerRefInput{{Name: "alice"}}})
	if err != nil || !eq(ids(ofAlice), []string{acme.ID, acmeLabs.ID}) {
		t.Fatalf("ListOrganizations alice = %v, %v", ids(ofAlice), err)
	}
	both, _, err := f.svc.ListOrganizations(anonCtx(), ListOrganizationsInput{
		UserRefs: []OwnerRefInput{{Name: "alice"}, {ID: f.bob.ID}}, NameQuery: "labs"})
	if err != nil || !eq(ids(both), []string{acmeLabs.ID}) {
		t.Fatalf("ListOrganizations alice+bob labs = %v, %v", ids(both), err)
	}
	page1, tok, err := f.svc.ListOrganizations(anonCtx(), ListOrganizationsInput{
		UserRefs: []OwnerRefInput{{Name: "bob"}}, Page: storage.Page{Size: 1}})
	if err != nil || tok == "" || !eq(ids(page1), []string{acmeLabs.ID}) {
		t.Fatalf("page1 = %v, %q, %v", ids(page1), tok, err)
	}
	page2, tok, err := f.svc.ListOrganizations(anonCtx(), ListOrganizationsInput{
		UserRefs: []OwnerRefInput{{Name: "bob"}}, Page: storage.Page{Size: 1, Token: tok}})
	if err != nil || tok != "" || !eq(ids(page2), []string{other.ID}) {
		t.Fatalf("page2 = %v, %q, %v", ids(page2), tok, err)
	}
	_, _, err = f.svc.ListOrganizations(anonCtx(), ListOrganizationsInput{UserRefs: []OwnerRefInput{{Name: "acme"}}})
	assertErrIs(t, err, storage.ErrNotFound)
	_, _, err = f.svc.ListOrganizations(anonCtx(), ListOrganizationsInput{Page: storage.Page{Token: "!"}})
	assertErrIs(t, err, ErrInvalidArgument)

	closed := newFixtureWithOptions(t, Options{PublicHost: testPublicHost})
	_, _, err = closed.svc.ListOrganizations(anonCtx(), ListOrganizationsInput{})
	assertErrIs(t, err, ErrUnauthenticated)
}

func TestOrgMembership(t *testing.T) {
	f := newFixture(t)
	f.createOrg(t, f.alice, "acme")
	f.createUser(t, "carol", false)

	// Members cannot manage membership; non-members neither.
	_, err := f.svc.PutOrgMember(ctxFor(f.bob), OwnerRefInput{Name: "acme"}, "bob", storage.OrgRoleMember)
	assertErrIs(t, err, ErrPermissionDenied)
	_, err = f.svc.PutOrgMember(anonCtx(), OwnerRefInput{Name: "acme"}, "bob", storage.OrgRoleMember)
	assertErrIs(t, err, ErrUnauthenticated)
	f.addMember(t, f.alice, "acme", "bob", storage.OrgRoleMember)
	_, err = f.svc.PutOrgMember(ctxFor(f.bob), OwnerRefInput{Name: "acme"}, "carol", storage.OrgRoleMember)
	assertErrIs(t, err, ErrPermissionDenied)
	err = f.svc.RemoveOrgMember(ctxFor(f.bob), OwnerRefInput{Name: "acme"}, "alice")
	assertErrIs(t, err, ErrPermissionDenied)

	// Validation and not-found cases.
	_, err = f.svc.PutOrgMember(ctxFor(f.alice), OwnerRefInput{Name: "acme"}, "carol", 7)
	assertErrIs(t, err, ErrInvalidArgument)
	_, err = f.svc.PutOrgMember(ctxFor(f.alice), OwnerRefInput{Name: "acme"}, "nobody", storage.OrgRoleMember)
	assertErrIs(t, err, storage.ErrNotFound)
	_, err = f.svc.PutOrgMember(ctxFor(f.admin), OwnerRefInput{Name: "nope"}, "carol", storage.OrgRoleMember)
	assertErrIs(t, err, storage.ErrNotFound)
	err = f.svc.RemoveOrgMember(ctxFor(f.alice), OwnerRefInput{Name: "acme"}, "carol")
	assertErrIs(t, err, storage.ErrNotFound)

	// Last-owner guard for non-admin callers.
	err = f.svc.RemoveOrgMember(ctxFor(f.alice), OwnerRefInput{Name: "acme"}, "alice")
	assertErrIs(t, err, ErrFailedPrecondition)
	_, err = f.svc.PutOrgMember(ctxFor(f.alice), OwnerRefInput{Name: "acme"}, "alice", storage.OrgRoleMember)
	assertErrIs(t, err, ErrFailedPrecondition)

	// Promote bob, then alice may step down.
	info, err := f.svc.PutOrgMember(ctxFor(f.alice), OwnerRefInput{Name: "acme"}, "bob", storage.OrgRoleOwner)
	if err != nil || info.Role != storage.OrgRoleOwner || info.Username != "bob" {
		t.Fatalf("promote bob = %+v, %v", info, err)
	}
	if _, err := f.svc.PutOrgMember(ctxFor(f.alice), OwnerRefInput{Name: "acme"}, "alice", storage.OrgRoleMember); err != nil {
		t.Fatalf("demote alice: %v", err)
	}
	f.addMember(t, f.bob, "acme", "carol", storage.OrgRoleMember)

	members, err := f.svc.ListOrgMembers(anonCtx(), OwnerRefInput{Name: "acme"})
	if err != nil || len(members) != 3 {
		t.Fatalf("ListOrgMembers = %+v, %v", members, err)
	}
	want := map[string]storage.OrgRole{"alice": storage.OrgRoleMember, "bob": storage.OrgRoleOwner, "carol": storage.OrgRoleMember}
	for _, m := range members {
		if want[m.Username] != m.Role {
			t.Fatalf("member %s role = %d, want %d", m.Username, m.Role, want[m.Username])
		}
	}
	if members[0].Username != "alice" {
		t.Fatalf("members not ordered by join time: %+v", members)
	}
	_, err = f.svc.ListOrgMembers(anonCtx(), OwnerRefInput{Name: "alice"})
	assertErrIs(t, err, storage.ErrNotFound)

	// Admin may remove the last owner.
	if err := f.svc.RemoveOrgMember(ctxFor(f.admin), OwnerRefInput{Name: "acme"}, "bob"); err != nil {
		t.Fatalf("admin remove last owner: %v", err)
	}
	if err := f.svc.RemoveOrgMember(ctxFor(f.admin), OwnerRefInput{Name: "acme"}, "carol"); err != nil {
		t.Fatalf("admin remove carol: %v", err)
	}
}

func TestOrgModuleAccess(t *testing.T) {
	f := newFixture(t)
	f.createOrg(t, f.alice, "acme")
	carol := f.createUser(t, "carol", false)

	// Non-members cannot create modules under the org; members can.
	_, err := f.svc.CreateModules(ctxFor(f.bob), []CreateModuleInput{{Owner: OwnerRefInput{Name: "acme"}, Name: "petapis"}})
	assertErrIs(t, err, ErrPermissionDenied)
	f.addMember(t, f.alice, "acme", "bob", storage.OrgRoleMember)
	priv := f.createModule(t, f.bob, "acme", "petapis", storage.VisibilityPrivate)

	// Members read and write private org modules; non-members cannot.
	if _, err := f.svc.GetModules(ctxFor(f.bob), []ModuleRefInput{{ID: priv.ID}}); err != nil {
		t.Fatalf("member GetModules: %v", err)
	}
	_, err = f.svc.GetModules(ctxFor(carol), []ModuleRefInput{{ID: priv.ID}})
	assertErrIs(t, err, storage.ErrNotFound)
	_, err = f.svc.GetModules(anonCtx(), []ModuleRefInput{{ID: priv.ID}})
	assertErrIs(t, err, storage.ErrNotFound)

	listed, _, err := f.svc.ListModules(ctxFor(f.bob), ListModulesInput{})
	if err != nil || len(listed) != 1 || listed[0].ID != priv.ID {
		t.Fatalf("member ListModules = %+v, %v", listed, err)
	}
	listed, _, err = f.svc.ListModules(ctxFor(carol), ListModulesInput{})
	if err != nil || len(listed) != 0 {
		t.Fatalf("non-member ListModules = %+v, %v", listed, err)
	}

	desc := "pets"
	if _, err := f.svc.UpdateModules(ctxFor(f.bob), []UpdateModuleInput{{Module: ModuleRefInput{ID: priv.ID}, Description: &desc}}); err != nil {
		t.Fatalf("member UpdateModules: %v", err)
	}
	_, err = f.svc.UpdateModules(ctxFor(carol), []UpdateModuleInput{{Module: ModuleRefInput{ID: priv.ID}, Description: &desc}})
	assertErrIs(t, err, ErrPermissionDenied)

	in := UploadInput{Contents: []UploadContent{content("acme", "petapis", file("pet/v1/pet.proto", "syntax = \"proto3\";\npackage pet.v1;\n"))}}
	commits := f.upload(t, f.bob, in)
	if commits[0].CreatedByUserID != f.bob.ID {
		t.Fatalf("commit author = %q", commits[0].CreatedByUserID)
	}
	_, err = f.svc.Upload(ctxFor(carol), in)
	assertErrIs(t, err, ErrPermissionDenied)

	if _, err := f.svc.CreateOrUpdateLabels(ctxFor(f.bob), []CreateOrUpdateLabelInput{{
		Label: ModuleLabelRefInput{Owner: "acme", Module: "petapis", Label: "v1"}, CommitID: commits[0].ID,
	}}); err != nil {
		t.Fatalf("member CreateOrUpdateLabels: %v", err)
	}

	// After removal bob loses access.
	if err := f.svc.RemoveOrgMember(ctxFor(f.alice), OwnerRefInput{Name: "acme"}, "bob"); err != nil {
		t.Fatal(err)
	}
	_, err = f.svc.Upload(ctxFor(f.bob), in)
	assertErrIs(t, err, ErrPermissionDenied)
	_, err = f.svc.GetModules(ctxFor(f.bob), []ModuleRefInput{{ID: priv.ID}})
	assertErrIs(t, err, storage.ErrNotFound)
}

func TestOrgViewerAccess(t *testing.T) {
	f := newFixture(t)
	f.createOrg(t, f.alice, "acme")
	carol := f.createUser(t, "carol", false)

	// Last-owner guard also blocks demoting the last owner to viewer.
	_, err := f.svc.PutOrgMember(ctxFor(f.alice), OwnerRefInput{Name: "acme"}, "alice", storage.OrgRoleViewer)
	assertErrIs(t, err, ErrFailedPrecondition)

	// Owner creates a private org module and uploads a commit.
	priv := f.createModule(t, f.alice, "acme", "petapis", storage.VisibilityPrivate)
	in := UploadInput{Contents: []UploadContent{content("acme", "petapis", file("pet/v1/pet.proto", "syntax = \"proto3\";\npackage pet.v1;\n"))}}
	commits := f.upload(t, f.alice, in)

	// Add carol as viewer.
	info, err := f.svc.PutOrgMember(ctxFor(f.alice), OwnerRefInput{Name: "acme"}, "carol", storage.OrgRoleViewer)
	if err != nil || info.Role != storage.OrgRoleViewer || info.Username != "carol" {
		t.Fatalf("PutOrgMember(viewer) = %+v, %v", info, err)
	}

	// Viewer CAN read private org modules (GetModules, ListModules, ResolveCommit, Download, ListCommits, ListLabels, GetGraph).
	if _, err := f.svc.GetModules(ctxFor(carol), []ModuleRefInput{{ID: priv.ID}}); err != nil {
		t.Fatalf("viewer GetModules: %v", err)
	}
	listed, _, err := f.svc.ListModules(ctxFor(carol), ListModulesInput{})
	if err != nil || len(listed) != 1 || listed[0].ID != priv.ID {
		t.Fatalf("viewer ListModules = %+v, %v", listed, err)
	}
	if _, err := f.svc.ResolveCommit(ctxFor(carol), ResourceRefInput{ID: commits[0].ID}); err != nil {
		t.Fatalf("viewer ResolveCommit: %v", err)
	}
	if _, err := f.svc.Download(ctxFor(carol), []DownloadInput{{Resource: ResourceRefInput{ID: commits[0].ID}}}); err != nil {
		t.Fatalf("viewer Download: %v", err)
	}
	if gotCommits, _, err := f.svc.ListCommits(ctxFor(carol), ListCommitsInput{Resource: ResourceRefInput{ID: priv.ID}}); err != nil || len(gotCommits) != 1 {
		t.Fatalf("viewer ListCommits = %+v, %v", gotCommits, err)
	}
	if _, _, err := f.svc.ListLabels(ctxFor(carol), ListLabelsInput{Resource: ResourceRefInput{ID: priv.ID}}); err != nil {
		t.Fatalf("viewer ListLabels: %v", err)
	}
	if _, err := f.svc.GetGraph(ctxFor(carol), []ResourceRefInput{{ID: commits[0].ID}}); err != nil {
		t.Fatalf("viewer GetGraph: %v", err)
	}

	// Viewer CANNOT create, push, update, label, or delete org modules.
	_, err = f.svc.CreateModules(ctxFor(carol), []CreateModuleInput{{Owner: OwnerRefInput{Name: "acme"}, Name: "newmod"}})
	assertErrIs(t, err, ErrPermissionDenied)
	_, err = f.svc.Upload(ctxFor(carol), UploadInput{Contents: []UploadContent{
		content("acme", "petapis", file("pet/v1/pet.proto", "syntax = \"proto3\";\npackage pet.v1;\nmessage Dog {}\n")),
	}})
	assertErrIs(t, err, ErrPermissionDenied)
	desc := "viewer edit"
	_, err = f.svc.UpdateModules(ctxFor(carol), []UpdateModuleInput{{Module: ModuleRefInput{ID: priv.ID}, Description: &desc}})
	assertErrIs(t, err, ErrPermissionDenied)
	_, err = f.svc.CreateOrUpdateLabels(ctxFor(carol), []CreateOrUpdateLabelInput{{
		Label: ModuleLabelRefInput{Owner: "acme", Module: "petapis", Label: "v1"}, CommitID: commits[0].ID,
	}})
	assertErrIs(t, err, ErrPermissionDenied)
	err = f.svc.DeleteModules(ctxFor(carol), []ModuleRefInput{{ID: priv.ID}})
	assertErrIs(t, err, ErrPermissionDenied)

	// Viewer CANNOT manage the organization or its membership.
	_, err = f.svc.UpdateOrganizations(ctxFor(carol), []UpdateOrganizationInput{{Ref: OwnerRefInput{Name: "acme"}, Description: &desc}})
	assertErrIs(t, err, ErrPermissionDenied)
	err = f.svc.DeleteOrganizations(ctxFor(carol), []OwnerRefInput{{Name: "acme"}})
	assertErrIs(t, err, ErrPermissionDenied)
	_, err = f.svc.PutOrgMember(ctxFor(carol), OwnerRefInput{Name: "acme"}, "bob", storage.OrgRoleViewer)
	assertErrIs(t, err, ErrPermissionDenied)
	err = f.svc.RemoveOrgMember(ctxFor(carol), OwnerRefInput{Name: "acme"}, "alice")
	assertErrIs(t, err, ErrPermissionDenied)

	// AdminPutOrgMember also supports viewer.
	if _, err := AdminPutOrgMember(context.Background(), f.meta, "acme", "bob", storage.OrgRoleViewer); err != nil {
		t.Fatalf("AdminPutOrgMember(viewer): %v", err)
	}
	if _, err := f.svc.GetModules(ctxFor(f.bob), []ModuleRefInput{{ID: priv.ID}}); err != nil {
		t.Fatalf("admin-added viewer GetModules: %v", err)
	}

	// Removing viewer revokes read access.
	if err := f.svc.RemoveOrgMember(ctxFor(f.alice), OwnerRefInput{Name: "acme"}, "carol"); err != nil {
		t.Fatalf("RemoveOrgMember(viewer): %v", err)
	}
	_, err = f.svc.GetModules(ctxFor(carol), []ModuleRefInput{{ID: priv.ID}})
	assertErrIs(t, err, storage.ErrNotFound)
}

func TestAdminOrgHelpers(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	org, err := AdminCreateOrganization(ctx, f.meta, "acme", "desc", "alice")
	if err != nil || org.Name != "acme" || org.Description != "desc" {
		t.Fatalf("AdminCreateOrganization = %+v, %v", org, err)
	}
	if _, err := AdminCreateOrganization(ctx, f.meta, "solo", "", ""); err != nil {
		t.Fatalf("AdminCreateOrganization without owner: %v", err)
	}
	if members, _ := AdminListOrgMembers(ctx, f.meta, "solo"); len(members) != 0 {
		t.Fatalf("solo members = %+v", members)
	}
	_, err = AdminCreateOrganization(ctx, f.meta, "api", "", "")
	assertErrIs(t, err, ErrInvalidArgument)
	_, err = AdminCreateOrganization(ctx, f.meta, "other", "", "nobody")
	assertErrIs(t, err, storage.ErrNotFound)
	_, err = f.meta.GetOwnerByName(ctx, "other")
	assertErrIs(t, err, storage.ErrNotFound)

	info, err := AdminPutOrgMember(ctx, f.meta, "acme", "bob", storage.OrgRoleOwner)
	if err != nil || info.Role != storage.OrgRoleOwner || info.Username != "bob" {
		t.Fatalf("AdminPutOrgMember = %+v, %v", info, err)
	}
	_, err = AdminPutOrgMember(ctx, f.meta, "alice", "bob", storage.OrgRoleMember)
	assertErrIs(t, err, storage.ErrNotFound)
	members, err := AdminListOrgMembers(ctx, f.meta, "acme")
	if err != nil || len(members) != 2 || members[0].Username != "alice" || members[1].Username != "bob" {
		t.Fatalf("AdminListOrgMembers = %+v, %v", members, err)
	}
	// The CLI bypasses the last-owner guard.
	if err := AdminRemoveOrgMember(ctx, f.meta, "acme", "alice"); err != nil {
		t.Fatal(err)
	}
	if err := AdminRemoveOrgMember(ctx, f.meta, "acme", "bob"); err != nil {
		t.Fatalf("AdminRemoveOrgMember last owner: %v", err)
	}
	err = AdminRemoveOrgMember(ctx, f.meta, "acme", "bob")
	assertErrIs(t, err, storage.ErrNotFound)
	_, err = AdminListOrgMembers(ctx, f.meta, "missing")
	assertErrIs(t, err, storage.ErrNotFound)
}

func TestModuleOwnerAutoCreateRejectsReservedName(t *testing.T) {
	f := newFixture(t)
	_, err := f.svc.CreateModules(ctxFor(f.admin), []CreateModuleInput{{Owner: OwnerRefInput{Name: "oauth2"}, Name: "weather"}})
	assertErrIs(t, err, ErrInvalidArgument)
}
