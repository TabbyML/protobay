package registry

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/storage"
)

func TestCreateModulesDefaultsAndDuplicate(t *testing.T) {
	f := newFixture(t)
	ctx := ctxFor(f.alice)

	mods, err := f.svc.CreateModules(ctx, []CreateModuleInput{{
		Owner: OwnerRefInput{Name: "alice"}, Name: "weather",
		Description: "forecasts", URL: "https://example.com/weather",
	}})
	if err != nil {
		t.Fatalf("CreateModules: %v", err)
	}
	m := mods[0]
	if m.OwnerID != f.alice.ID || m.Name != "weather" || m.Visibility != storage.VisibilityPrivate ||
		m.State != storage.ModuleStateActive || m.DefaultLabelName != "main" ||
		m.Description != "forecasts" || m.URL != "https://example.com/weather" {
		t.Fatalf("unexpected module: %+v", m)
	}
	stored, err := f.meta.GetModuleByID(context.Background(), m.ID)
	if err != nil || stored.Name != "weather" || !stored.CreateTime.Equal(m.CreateTime) {
		t.Fatalf("stored module = %+v, %v", stored, err)
	}

	_, err = f.svc.CreateModules(ctx, []CreateModuleInput{{Owner: OwnerRefInput{Name: "alice"}, Name: "weather"}})
	assertErrIs(t, err, storage.ErrAlreadyExists)

	// By owner ID with explicit default label.
	mods, err = f.svc.CreateModules(ctx, []CreateModuleInput{{
		Owner: OwnerRefInput{ID: f.alice.ID}, Name: "geo", Visibility: storage.VisibilityPublic, DefaultLabelName: "trunk",
	}})
	if err != nil || mods[0].DefaultLabelName != "trunk" || mods[0].Visibility != storage.VisibilityPublic {
		t.Fatalf("create by owner id: %+v, %v", mods, err)
	}
}

func TestCreateModulesAtomic(t *testing.T) {
	f := newFixture(t)
	_, err := f.svc.CreateModules(ctxFor(f.alice), []CreateModuleInput{
		{Owner: OwnerRefInput{Name: "alice"}, Name: "first"},
		{Owner: OwnerRefInput{Name: "bob"}, Name: "second"},
	})
	assertErrIs(t, err, ErrPermissionDenied)
	_, err = f.meta.GetModuleByName(context.Background(), f.alice.ID, "first")
	assertErrIs(t, err, storage.ErrNotFound)
}

func TestCreateModulesOwnerRules(t *testing.T) {
	f := newFixture(t)

	_, err := f.svc.CreateModules(anonCtx(), []CreateModuleInput{{Owner: OwnerRefInput{Name: "alice"}, Name: "weather"}})
	assertErrIs(t, err, ErrUnauthenticated)

	_, err = f.svc.CreateModules(ctxFor(f.bob), []CreateModuleInput{{Owner: OwnerRefInput{Name: "alice"}, Name: "weather"}})
	assertErrIs(t, err, ErrPermissionDenied)

	// Non-admin cannot auto-create an organization.
	_, err = f.svc.CreateModules(ctxFor(f.bob), []CreateModuleInput{{Owner: OwnerRefInput{Name: "acme"}, Name: "weather"}})
	assertErrIs(t, err, ErrPermissionDenied)
	_, err = f.meta.GetOwnerByName(context.Background(), "acme")
	assertErrIs(t, err, storage.ErrNotFound)

	// Owner ID that does not exist.
	_, err = f.svc.CreateModules(ctxFor(f.admin), []CreateModuleInput{{Owner: OwnerRefInput{ID: storage.NewID()}, Name: "weather"}})
	assertErrIs(t, err, storage.ErrNotFound)

	// Admin auto-creates an organization owner.
	mods, err := f.svc.CreateModules(ctxFor(f.admin), []CreateModuleInput{{Owner: OwnerRefInput{Name: "acme"}, Name: "weather"}})
	if err != nil {
		t.Fatalf("admin create under new org: %v", err)
	}
	org, err := f.meta.GetOwnerByName(context.Background(), "acme")
	if err != nil || org.Kind != storage.OwnerKindOrganization || mods[0].OwnerID != org.ID {
		t.Fatalf("org = %+v, %v; module owner %s", org, err, mods[0].OwnerID)
	}

	// Admin may create under another user's name.
	if _, err := f.svc.CreateModules(ctxFor(f.admin), []CreateModuleInput{{Owner: OwnerRefInput{Name: "alice"}, Name: "byadmin"}}); err != nil {
		t.Fatalf("admin create under alice: %v", err)
	}
	// Org modules: only admins may write.
	_, err = f.svc.CreateModules(ctxFor(f.alice), []CreateModuleInput{{Owner: OwnerRefInput{Name: "acme"}, Name: "other"}})
	assertErrIs(t, err, ErrPermissionDenied)

	// Invalid auto-created owner name.
	_, err = f.svc.CreateModules(ctxFor(f.admin), []CreateModuleInput{{Owner: OwnerRefInput{Name: "Bad_Org"}, Name: "weather"}})
	assertErrIs(t, err, ErrInvalidArgument)
}

func TestCreateModulesValidation(t *testing.T) {
	f := newFixture(t)
	ctx := ctxFor(f.alice)
	cases := []CreateModuleInput{
		{Owner: OwnerRefInput{Name: "alice"}, Name: "x"},          // too short
		{Owner: OwnerRefInput{Name: "alice"}, Name: "Weather"},    // uppercase
		{Owner: OwnerRefInput{Name: "alice"}, Name: "-weather"},   // leading dash
		{Owner: OwnerRefInput{Name: "alice"}, Name: "weather/v1"}, // slash
		{Owner: OwnerRefInput{Name: "alice"}, Name: "weather", Visibility: 7},
		{Owner: OwnerRefInput{Name: "alice"}, Name: "weather", URL: "ftp://example.com"},
		{Owner: OwnerRefInput{}, Name: "weather"},
	}
	for _, in := range cases {
		_, err := f.svc.CreateModules(ctx, []CreateModuleInput{in})
		assertErrIs(t, err, ErrInvalidArgument)
	}
	_, err := f.svc.CreateModules(ctx, nil)
	assertErrIs(t, err, ErrInvalidArgument)
	if _, err := f.svc.CreateModules(ctx, []CreateModuleInput{{Owner: OwnerRefInput{Name: "alice"}, Name: "we_ather-2"}}); err != nil {
		t.Fatalf("valid name rejected: %v", err)
	}
}

func TestGetModulesByIDAndName(t *testing.T) {
	f := newFixture(t)
	a := f.createModule(t, f.alice, "alice", "weather", storage.VisibilityPublic)
	b := f.createModule(t, f.alice, "alice", "geo", storage.VisibilityPublic)

	mods, err := f.svc.GetModules(anonCtx(), []ModuleRefInput{{Owner: "alice", Module: "geo"}, {ID: a.ID}})
	if err != nil {
		t.Fatalf("GetModules: %v", err)
	}
	if len(mods) != 2 || mods[0].ID != b.ID || mods[1].ID != a.ID {
		t.Fatalf("GetModules order/content wrong: %+v", mods)
	}
	_, err = f.svc.GetModules(anonCtx(), []ModuleRefInput{{Owner: "alice", Module: "missing"}})
	assertErrIs(t, err, storage.ErrNotFound)
	_, err = f.svc.GetModules(anonCtx(), nil)
	assertErrIs(t, err, ErrInvalidArgument)
}

func TestPrivateModuleVisibility(t *testing.T) {
	f := newFixture(t)
	priv := f.createModule(t, f.alice, "alice", "secret", storage.VisibilityPrivate)
	pub := f.createModule(t, f.alice, "alice", "open", storage.VisibilityPublic)
	ref := []ModuleRefInput{{ID: priv.ID}}

	if _, err := f.svc.GetModules(ctxFor(f.alice), ref); err != nil {
		t.Fatalf("owner read: %v", err)
	}
	if _, err := f.svc.GetModules(ctxFor(f.admin), ref); err != nil {
		t.Fatalf("admin read: %v", err)
	}
	_, err := f.svc.GetModules(ctxFor(f.bob), ref)
	assertErrIs(t, err, ErrPermissionDenied)
	_, err = f.svc.GetModules(anonCtx(), ref)
	assertErrIs(t, err, ErrUnauthenticated)

	ids := func(mods []storage.Module) map[string]bool {
		out := map[string]bool{}
		for _, m := range mods {
			out[m.ID] = true
		}
		return out
	}
	for _, tc := range []struct {
		name     string
		ctx      context.Context
		wantPriv bool
	}{
		{"owner", ctxFor(f.alice), true},
		{"admin", ctxFor(f.admin), true},
		{"other user", ctxFor(f.bob), false},
		{"anonymous", anonCtx(), false},
	} {
		mods, _, err := f.svc.ListModules(tc.ctx, ListModulesInput{})
		if err != nil {
			t.Fatalf("%s: ListModules: %v", tc.name, err)
		}
		got := ids(mods)
		if !got[pub.ID] || got[priv.ID] != tc.wantPriv {
			t.Fatalf("%s: listed %v, want public=true private=%v", tc.name, got, tc.wantPriv)
		}
	}
}

func TestAnonymousReadDisabled(t *testing.T) {
	f := newFixtureWithOptions(t, Options{PublicHost: testPublicHost, AllowAnonymousRead: false})
	pub := f.createModule(t, f.alice, "alice", "open", storage.VisibilityPublic)
	_, err := f.svc.GetModules(anonCtx(), []ModuleRefInput{{ID: pub.ID}})
	assertErrIs(t, err, ErrUnauthenticated)
	_, _, err = f.svc.ListModules(anonCtx(), ListModulesInput{})
	assertErrIs(t, err, ErrUnauthenticated)
	_, err = f.svc.GetOwners(anonCtx(), []OwnerRefInput{{Name: "alice"}})
	assertErrIs(t, err, ErrUnauthenticated)
	if _, err := f.svc.GetModules(ctxFor(f.bob), []ModuleRefInput{{ID: pub.ID}}); err != nil {
		t.Fatalf("authenticated read of public module: %v", err)
	}
}

func TestListModulesPagination(t *testing.T) {
	f := newFixture(t)
	var created []storage.Module
	for _, name := range []string{"aa", "bb", "cc"} {
		created = append(created, f.createModule(t, f.alice, "alice", name, storage.VisibilityPublic))
		f.svc.now = func(prev func() time.Time) func() time.Time {
			return func() time.Time { return prev().Add(time.Millisecond) }
		}(f.svc.now)
	}
	f.createModule(t, f.bob, "bob", "dd", storage.VisibilityPublic)

	in := ListModulesInput{Owners: []OwnerRefInput{{Name: "alice"}}, Page: storage.Page{Size: 2}}
	page1, next, err := f.svc.ListModules(anonCtx(), in)
	if err != nil || len(page1) != 2 || next == "" {
		t.Fatalf("page1 = %d modules, next %q, err %v", len(page1), next, err)
	}
	if page1[0].ID != created[0].ID || page1[1].ID != created[1].ID {
		t.Fatalf("ascending order wrong: %s %s", page1[0].Name, page1[1].Name)
	}
	in.Page.Token = next
	page2, next, err := f.svc.ListModules(anonCtx(), in)
	if err != nil || len(page2) != 1 || next != "" || page2[0].ID != created[2].ID {
		t.Fatalf("page2 = %+v, next %q, err %v", page2, next, err)
	}

	desc, _, err := f.svc.ListModules(anonCtx(), ListModulesInput{Owners: []OwnerRefInput{{ID: f.alice.ID}}, Desc: true})
	if err != nil || len(desc) != 3 || desc[0].ID != created[2].ID {
		t.Fatalf("desc = %+v, %v", desc, err)
	}
	all, _, err := f.svc.ListModules(anonCtx(), ListModulesInput{})
	if err != nil || len(all) != 4 {
		t.Fatalf("all owners = %d, %v", len(all), err)
	}

	_, _, err = f.svc.ListModules(anonCtx(), ListModulesInput{Page: storage.Page{Token: "!!"}})
	assertErrIs(t, err, ErrInvalidArgument)
	_, _, err = f.svc.ListModules(anonCtx(), ListModulesInput{Owners: []OwnerRefInput{{Name: "alice"}, {Name: "bob"}}})
	assertErrIs(t, err, ErrInvalidArgument)
	_, _, err = f.svc.ListModules(anonCtx(), ListModulesInput{Owners: []OwnerRefInput{{Name: "nobody"}}})
	assertErrIs(t, err, storage.ErrNotFound)
}

func TestUpdateModules(t *testing.T) {
	f := newFixture(t)
	m := f.createModule(t, f.alice, "alice", "weather", storage.VisibilityPrivate)
	f.svc.now = func() time.Time { return m.UpdateTime.Add(time.Hour) }

	vis := storage.VisibilityPublic
	state := storage.ModuleStateDeprecated
	desc := "new description"
	u := "https://example.com/w"
	label := "release"
	mods, err := f.svc.UpdateModules(ctxFor(f.alice), []UpdateModuleInput{{
		Module:     ModuleRefInput{Owner: "alice", Module: "weather"},
		Visibility: &vis, State: &state, Description: &desc, URL: &u, DefaultLabelName: &label,
	}})
	if err != nil {
		t.Fatalf("UpdateModules: %v", err)
	}
	got, err := f.meta.GetModuleByID(context.Background(), m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Visibility != vis || got.State != state || got.Description != desc || got.URL != u ||
		got.DefaultLabelName != label || !got.UpdateTime.Equal(m.UpdateTime.Add(time.Hour)) {
		t.Fatalf("stored after update = %+v", got)
	}
	if mods[0].Description != desc {
		t.Fatalf("returned module not updated: %+v", mods[0])
	}

	// Partial update leaves other fields.
	desc2 := ""
	if _, err := f.svc.UpdateModules(ctxFor(f.alice), []UpdateModuleInput{{Module: ModuleRefInput{ID: m.ID}, Description: &desc2}}); err != nil {
		t.Fatal(err)
	}
	got, _ = f.meta.GetModuleByID(context.Background(), m.ID)
	if got.Description != "" || got.URL != u || got.DefaultLabelName != label {
		t.Fatalf("partial update = %+v", got)
	}

	_, err = f.svc.UpdateModules(ctxFor(f.bob), []UpdateModuleInput{{Module: ModuleRefInput{ID: m.ID}, Description: &desc}})
	assertErrIs(t, err, ErrPermissionDenied)
	_, err = f.svc.UpdateModules(anonCtx(), []UpdateModuleInput{{Module: ModuleRefInput{ID: m.ID}, Description: &desc}})
	assertErrIs(t, err, ErrUnauthenticated)
	badVis := storage.Visibility(9)
	_, err = f.svc.UpdateModules(ctxFor(f.alice), []UpdateModuleInput{{Module: ModuleRefInput{ID: m.ID}, Visibility: &badVis}})
	assertErrIs(t, err, ErrInvalidArgument)
	empty := ""
	_, err = f.svc.UpdateModules(ctxFor(f.alice), []UpdateModuleInput{{Module: ModuleRefInput{ID: m.ID}, DefaultLabelName: &empty}})
	assertErrIs(t, err, ErrInvalidArgument)
	_, err = f.svc.UpdateModules(ctxFor(f.admin), []UpdateModuleInput{{Module: ModuleRefInput{ID: m.ID}, Description: &desc}})
	if err != nil {
		t.Fatalf("admin update: %v", err)
	}
}

func TestDeleteModules(t *testing.T) {
	f := newFixture(t)
	base := f.createModule(t, f.alice, "alice", "base", storage.VisibilityPublic)
	f.createModule(t, f.alice, "alice", "app", storage.VisibilityPublic)

	baseCommit := f.upload(t, f.alice, UploadInput{Contents: []UploadContent{
		content("alice", "base", file("base/v1/base.proto", "syntax = \"proto3\";\npackage base.v1;\n")),
	}})[0]
	f.upload(t, f.alice, UploadInput{
		Contents: []UploadContent{content("alice", "app",
			file("app/v1/app.proto", "syntax = \"proto3\";\npackage app.v1;\nimport \"base/v1/base.proto\";\n"))},
		DepCommitIDs: []string{baseCommit.ID},
	})

	err := f.svc.DeleteModules(ctxFor(f.bob), []ModuleRefInput{{ID: base.ID}})
	assertErrIs(t, err, ErrPermissionDenied)
	err = f.svc.DeleteModules(anonCtx(), []ModuleRefInput{{ID: base.ID}})
	assertErrIs(t, err, ErrUnauthenticated)

	err = f.svc.DeleteModules(ctxFor(f.alice), []ModuleRefInput{{Owner: "alice", Module: "base"}})
	assertErrIs(t, err, storage.ErrInUse)
	if _, err := f.meta.GetModuleByID(context.Background(), base.ID); err != nil {
		t.Fatalf("base deleted despite dependents: %v", err)
	}

	// Deleting dependent first, then base, succeeds.
	if err := f.svc.DeleteModules(ctxFor(f.alice), []ModuleRefInput{{Owner: "alice", Module: "app"}, {ID: base.ID}}); err != nil {
		t.Fatalf("DeleteModules: %v", err)
	}
	_, err = f.meta.GetModuleByID(context.Background(), base.ID)
	assertErrIs(t, err, storage.ErrNotFound)
	err = f.svc.DeleteModules(ctxFor(f.alice), []ModuleRefInput{{ID: base.ID}})
	assertErrIs(t, err, storage.ErrNotFound)
}

func TestRestrictPublicToAdminsEnabled(t *testing.T) {
	f := newFixtureWithOptions(t, Options{
		PublicHost:             testPublicHost,
		AllowAnonymousRead:     true,
		RestrictPublicToAdmins: true,
	})

	// Non-admin cannot create a public module.
	_, err := f.svc.CreateModules(ctxFor(f.alice), []CreateModuleInput{{
		Owner:      OwnerRefInput{Name: "alice"},
		Name:       "publicmod",
		Visibility: storage.VisibilityPublic,
	}})
	assertErrIs(t, err, auth.ErrPermissionDenied)
	if !strings.Contains(err.Error(), "creating public modules requires admin privileges") {
		t.Fatalf("unexpected error message: %v", err)
	}
	_, err = f.meta.GetModuleByName(context.Background(), f.alice.ID, "publicmod")
	assertErrIs(t, err, storage.ErrNotFound)

	// Batch create with one private and one public fails atomically.
	_, err = f.svc.CreateModules(ctxFor(f.alice), []CreateModuleInput{
		{Owner: OwnerRefInput{Name: "alice"}, Name: "batchpriv", Visibility: storage.VisibilityPrivate},
		{Owner: OwnerRefInput{Name: "alice"}, Name: "batchpub", Visibility: storage.VisibilityPublic},
	})
	assertErrIs(t, err, auth.ErrPermissionDenied)
	_, err = f.meta.GetModuleByName(context.Background(), f.alice.ID, "batchpriv")
	assertErrIs(t, err, storage.ErrNotFound)

	// Non-admin CAN create private modules (explicit private and unspecified default).
	privMods, err := f.svc.CreateModules(ctxFor(f.alice), []CreateModuleInput{
		{Owner: OwnerRefInput{Name: "alice"}, Name: "priv-explicit", Visibility: storage.VisibilityPrivate},
		{Owner: OwnerRefInput{Name: "alice"}, Name: "priv-default"},
	})
	if err != nil {
		t.Fatalf("non-admin private CreateModules: %v", err)
	}
	for _, m := range privMods {
		if m.Visibility != storage.VisibilityPrivate {
			t.Fatalf("module %s visibility = %v, want private", m.Name, m.Visibility)
		}
	}

	// Non-admin CAN update a private module's metadata or keep it private.
	desc := "updated private description"
	privVis := storage.VisibilityPrivate
	updated, err := f.svc.UpdateModules(ctxFor(f.alice), []UpdateModuleInput{{
		Module:      ModuleRefInput{ID: privMods[0].ID},
		Visibility:  &privVis,
		Description: &desc,
	}})
	if err != nil {
		t.Fatalf("non-admin private UpdateModules: %v", err)
	}
	if updated[0].Description != desc || updated[0].Visibility != storage.VisibilityPrivate {
		t.Fatalf("unexpected updated module: %+v", updated[0])
	}

	// Non-admin CANNOT flip private -> public.
	pubVis := storage.VisibilityPublic
	_, err = f.svc.UpdateModules(ctxFor(f.alice), []UpdateModuleInput{{
		Module:     ModuleRefInput{ID: privMods[0].ID},
		Visibility: &pubVis,
	}})
	assertErrIs(t, err, auth.ErrPermissionDenied)
	if !strings.Contains(err.Error(), "publishing a module as public requires admin privileges") {
		t.Fatalf("unexpected error message: %v", err)
	}
	stored, err := f.meta.GetModuleByID(context.Background(), privMods[0].ID)
	if err != nil || stored.Visibility != storage.VisibilityPrivate {
		t.Fatalf("module after rejected publish = %+v, %v; want private", stored, err)
	}

	// Admin CAN create a public module (under own account and under another user).
	adminPub, err := f.svc.CreateModules(ctxFor(f.admin), []CreateModuleInput{
		{Owner: OwnerRefInput{Name: "admin"}, Name: "official", Visibility: storage.VisibilityPublic},
		{Owner: OwnerRefInput{Name: "alice"}, Name: "curated", Visibility: storage.VisibilityPublic},
	})
	if err != nil {
		t.Fatalf("admin public CreateModules: %v", err)
	}
	for _, m := range adminPub {
		if m.Visibility != storage.VisibilityPublic {
			t.Fatalf("admin module %s visibility = %v, want public", m.Name, m.Visibility)
		}
	}

	// Admin CAN flip a non-admin's private module to public.
	published, err := f.svc.UpdateModules(ctxFor(f.admin), []UpdateModuleInput{{
		Module:     ModuleRefInput{ID: privMods[0].ID},
		Visibility: &pubVis,
	}})
	if err != nil {
		t.Fatalf("admin UpdateModules to public: %v", err)
	}
	if published[0].Visibility != storage.VisibilityPublic {
		t.Fatalf("admin published visibility = %v, want public", published[0].Visibility)
	}

	// Non-admin CAN still edit non-visibility fields or make their own public module private.
	desc2 := "still editable"
	if _, err := f.svc.UpdateModules(ctxFor(f.alice), []UpdateModuleInput{{
		Module:      ModuleRefInput{ID: privMods[0].ID},
		Description: &desc2,
	}}); err != nil {
		t.Fatalf("non-admin metadata update on public module: %v", err)
	}
	if _, err := f.svc.UpdateModules(ctxFor(f.alice), []UpdateModuleInput{{
		Module:     ModuleRefInput{ID: privMods[0].ID},
		Visibility: &privVis,
	}}); err != nil {
		t.Fatalf("non-admin public->private update: %v", err)
	}
}

func TestRestrictPublicToAdminsDisabledByDefault(t *testing.T) {
	f := newFixture(t)

	// With default Options (RestrictPublicToAdmins == false), non-admin can create public modules.
	mods, err := f.svc.CreateModules(ctxFor(f.alice), []CreateModuleInput{{
		Owner:      OwnerRefInput{Name: "alice"},
		Name:       "open",
		Visibility: storage.VisibilityPublic,
	}})
	if err != nil || mods[0].Visibility != storage.VisibilityPublic {
		t.Fatalf("non-admin public CreateModules with restriction disabled: %+v, %v", mods, err)
	}

	// Non-admin can flip private -> public when disabled.
	priv := f.createModule(t, f.alice, "alice", "draft", storage.VisibilityPrivate)
	pubVis := storage.VisibilityPublic
	updated, err := f.svc.UpdateModules(ctxFor(f.alice), []UpdateModuleInput{{
		Module:     ModuleRefInput{ID: priv.ID},
		Visibility: &pubVis,
	}})
	if err != nil || updated[0].Visibility != storage.VisibilityPublic {
		t.Fatalf("non-admin private->public UpdateModules with restriction disabled: %+v, %v", updated, err)
	}
}
