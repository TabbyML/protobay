package storetest

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/icycodes/protobay/internal/storage"
)

func testModuleCRUD(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	u := mustCreateUser(t, s, "alice")
	m := storage.Module{ID: storage.NewID(), OwnerID: u.ID, Name: "Petapis", Visibility: storage.VisibilityPrivate,
		State: storage.ModuleStateActive, Description: "d", URL: "https://example.com", DefaultLabelName: "main",
		CreateTime: baseTime, UpdateTime: baseTime}
	if err := s.CreateModule(ctx, m); err != nil {
		t.Fatalf("CreateModule: %v", err)
	}
	got, err := s.GetModuleByID(ctx, m.ID)
	if err != nil || got != m {
		t.Fatalf("GetModuleByID = %+v, %v; want %+v", got, err, m)
	}
	got, err = s.GetModuleByName(ctx, u.ID, "petAPIs")
	if err != nil || got.ID != m.ID {
		t.Fatalf("GetModuleByName case-insensitive = %+v, %v", got, err)
	}
	if _, err := s.GetModuleByName(ctx, "other", "petapis"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetModuleByName other owner err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetModuleByID(ctx, "missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetModuleByID missing err = %v, want ErrNotFound", err)
	}

	dup := m
	dup.ID = storage.NewID()
	dup.Name = "PETAPIS"
	if err := s.CreateModule(ctx, dup); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("CreateModule dup err = %v, want ErrAlreadyExists", err)
	}
	// Same name under a different owner is fine.
	other := mustCreateUser(t, s, "bob")
	mustCreateModule(t, s, other.ID, "petapis")

	// Zero State and DefaultLabelName take the defaults.
	bare := storage.Module{ID: storage.NewID(), OwnerID: u.ID, Name: "bare", Visibility: storage.VisibilityPublic,
		CreateTime: baseTime, UpdateTime: baseTime}
	if err := s.CreateModule(ctx, bare); err != nil {
		t.Fatalf("CreateModule bare: %v", err)
	}
	got, err = s.GetModuleByID(ctx, bare.ID)
	if err != nil || got.State != storage.ModuleStateActive || got.DefaultLabelName != "main" {
		t.Fatalf("bare module = %+v, %v", got, err)
	}

	upd := m
	upd.Visibility = storage.VisibilityPublic
	upd.State = storage.ModuleStateDeprecated
	upd.Description = "new"
	upd.URL = ""
	upd.DefaultLabelName = "release"
	upd.UpdateTime = baseTime.Add(time.Hour)
	if err := s.UpdateModule(ctx, upd); err != nil {
		t.Fatalf("UpdateModule: %v", err)
	}
	got, err = s.GetModuleByID(ctx, m.ID)
	if err != nil || got != upd {
		t.Fatalf("after UpdateModule = %+v, %v; want %+v", got, err, upd)
	}
	clash := upd
	clash.Name = "BARE"
	if err := s.UpdateModule(ctx, clash); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("UpdateModule rename clash err = %v, want ErrAlreadyExists", err)
	}
	if err := s.UpdateModule(ctx, storage.Module{ID: "missing", Visibility: 1, State: 1}); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("UpdateModule missing err = %v, want ErrNotFound", err)
	}
}

func testListModules(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	a := mustCreateUser(t, s, "alice")
	b := mustCreateUser(t, s, "bob")
	var aIDs []string
	for i := 0; i < 5; i++ {
		m := storage.Module{ID: storage.NewID(), OwnerID: a.ID, Name: string(rune('a' + i)),
			Visibility: storage.VisibilityPublic, CreateTime: baseTime.Add(time.Duration(i) * time.Second),
			UpdateTime: baseTime}
		if err := s.CreateModule(ctx, m); err != nil {
			t.Fatal(err)
		}
		aIDs = append(aIDs, m.ID)
	}
	mustCreateModule(t, s, b.ID, "z")

	all, next, err := s.ListModules(ctx, storage.ListModulesQuery{})
	if err != nil || len(all) != 6 || next != "" {
		t.Fatalf("ListModules all = %d, %q, %v", len(all), next, err)
	}
	var seen []string
	token := ""
	for {
		page, next, err := s.ListModules(ctx, storage.ListModulesQuery{OwnerID: a.ID, Page: storage.Page{Size: 2, Token: token}})
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range page {
			seen = append(seen, m.ID)
		}
		if next == "" {
			break
		}
		token = next
	}
	if !reflect.DeepEqual(seen, aIDs) {
		t.Fatalf("paged ascending = %v, want %v", seen, aIDs)
	}
	desc, _, err := s.ListModules(ctx, storage.ListModulesQuery{OwnerID: a.ID, Desc: true})
	if err != nil || len(desc) != 5 || desc[0].ID != aIDs[4] || desc[4].ID != aIDs[0] {
		t.Fatalf("desc order wrong: %v", err)
	}
	if none, next, err := s.ListModules(ctx, storage.ListModulesQuery{OwnerID: "nobody"}); err != nil || len(none) != 0 || next != "" {
		t.Fatalf("ListModules(nobody) = %d, %q, %v", len(none), next, err)
	}
	if _, _, err := s.ListModules(ctx, storage.ListModulesQuery{Page: storage.Page{Token: "!!"}}); err == nil {
		t.Fatal("invalid page token accepted")
	}
}

func testSearchModules(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	acme := mustCreateOrg(t, s, "Acme", baseTime)
	beta := mustCreateUser(t, s, "beta")

	mk := func(ownerID, name, desc string, vis storage.Visibility) storage.Module {
		t.Helper()
		m := storage.Module{
			ID: storage.NewID(), OwnerID: ownerID, Name: name, Visibility: vis,
			State: storage.ModuleStateActive, Description: desc, DefaultLabelName: "main",
			CreateTime: baseTime, UpdateTime: baseTime,
		}
		if err := s.CreateModule(ctx, m); err != nil {
			t.Fatalf("CreateModule(%s): %v", name, err)
		}
		return m
	}

	mWeather := mk(acme.ID, "weather", "Forecasts with 100% accuracy", storage.VisibilityPublic)
	mGeo := mk(acme.ID, "geo_core", `WGS84 coordinates a\b`, storage.VisibilityPublic)
	mGeoOther := mk(acme.ID, "geoXcore", "Coordinates without underscore", storage.VisibilityPrivate)
	mBilling := mk(beta.ID, "billing", "Invoice APIs for ACME partners", storage.VisibilityPublic)

	// Empty and whitespace queries return no results.
	for _, q := range []string{"", "   \t\n  "} {
		got, err := s.SearchModules(ctx, q, 10)
		if err != nil || len(got) != 0 {
			t.Fatalf("SearchModules(%q) = %+v, %v; want empty", q, got, err)
		}
	}

	names := func(rs []storage.ModuleSearchResult) []string {
		out := make([]string, len(rs))
		for i, r := range rs {
			out[i] = r.OwnerName + "/" + r.Name
		}
		return out
	}

	// Case-insensitive owner name and description match, deterministic order.
	got, err := s.SearchModules(ctx, "ACME", 0)
	if err != nil {
		t.Fatalf("SearchModules(ACME): %v", err)
	}
	wantAcme := []string{"Acme/geo_core", "Acme/geoXcore", "Acme/weather", "beta/billing"}
	if !reflect.DeepEqual(names(got), wantAcme) {
		t.Fatalf("SearchModules(ACME) = %v, want %v", names(got), wantAcme)
	}

	// Limit is respected.
	limited, err := s.SearchModules(ctx, "acme", 2)
	if err != nil || !reflect.DeepEqual(names(limited), wantAcme[:2]) {
		t.Fatalf("SearchModules(acme, 2) = %v, %v; want %v", names(limited), err, wantAcme[:2])
	}

	// Module name match (case-insensitive) and owner/module match.
	byMod, err := s.SearchModules(ctx, "WEATHER", 10)
	if err != nil || len(byMod) != 1 || byMod[0].ID != mWeather.ID || byMod[0].OwnerName != "Acme" {
		t.Fatalf("SearchModules(WEATHER) = %+v, %v; want %s", byMod, err, mWeather.ID)
	}
	byFull, err := s.SearchModules(ctx, "beta/billing", 10)
	if err != nil || len(byFull) != 1 || byFull[0].ID != mBilling.ID {
		t.Fatalf("SearchModules(beta/billing) = %+v, %v; want %s", byFull, err, mBilling.ID)
	}

	// LIKE wildcard escaping: '%' matches literal '%' only, not everything.
	pct, err := s.SearchModules(ctx, "100%", 10)
	if err != nil || len(pct) != 1 || pct[0].ID != mWeather.ID {
		t.Fatalf("SearchModules(100%%) = %+v, %v; want only weather", pct, err)
	}
	barePct, err := s.SearchModules(ctx, "%", 10)
	if err != nil || len(barePct) != 1 || barePct[0].ID != mWeather.ID {
		t.Fatalf("SearchModules(%%) = %+v, %v; want only weather (containing literal %%)", barePct, err)
	}

	// LIKE wildcard escaping: '_' matches literal '_' only, NOT 'X'.
	under, err := s.SearchModules(ctx, "geo_core", 10)
	if err != nil || len(under) != 1 || under[0].ID != mGeo.ID {
		t.Fatalf("SearchModules(geo_core) = %+v, %v; want only geo_core (not geoXcore %s)", under, err, mGeoOther.ID)
	}

	// LIKE escape character '\' matches literal '\' only.
	bs, err := s.SearchModules(ctx, `a\b`, 10)
	if err != nil || len(bs) != 1 || bs[0].ID != mGeo.ID {
		t.Fatalf("SearchModules(a\\b) = %+v, %v; want only geo_core", bs, err)
	}

	// SQL injection strings are treated as literal text.
	inj, err := s.SearchModules(ctx, `' OR '1'='1`, 10)
	if err != nil || len(inj) != 0 {
		t.Fatalf("SearchModules(SQLi) = %+v, %v; want empty", inj, err)
	}
}

// testDeleteModuleCascades covers ErrInUse for a module whose commit is
// referenced by another module's commit (commit_deps), and the cascade of
// commits, files, deps, labels and label history on delete.
func testDeleteModuleCascades(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	u := mustCreateUser(t, s, "alice")
	dep := mustCreateModule(t, s, u.ID, "dep")
	m := mustCreateModule(t, s, u.ID, "mod")

	depCommit := mustCreateCommit(t, s, newCommit(dep, u.ID, "dep", baseTime))
	c := newCommit(m, u.ID, "mod", baseTime)
	c.Files = []storage.CommitFile{{Path: "a.proto", Type: storage.FileTypeProto, Digest: digest("a")}}
	c.Deps = []storage.CommitDep{{CommitID: depCommit.ID, Direct: true}}
	mustCreateCommit(t, s, c)
	l, err := s.UpsertLabel(ctx, m.ID, "main", c.ID, u.ID, baseTime)
	if err != nil {
		t.Fatal(err)
	}
	depLabel, err := s.UpsertLabel(ctx, dep.ID, "main", depCommit.ID, u.ID, baseTime)
	if err != nil {
		t.Fatal(err)
	}

	if err := s.DeleteModule(ctx, dep.ID); !errors.Is(err, storage.ErrInUse) {
		t.Fatalf("DeleteModule(dep) err = %v, want ErrInUse", err)
	}
	if _, err := s.GetCommit(ctx, depCommit.ID); err != nil {
		t.Fatalf("dep commit removed despite ErrInUse: %v", err)
	}
	if _, err := s.GetLabelByID(ctx, depLabel.ID); err != nil {
		t.Fatalf("dep label removed despite ErrInUse: %v", err)
	}

	if err := s.DeleteModule(ctx, m.ID); err != nil {
		t.Fatalf("DeleteModule(mod): %v", err)
	}
	if _, err := s.GetModuleByID(ctx, m.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("module still present: %v", err)
	}
	if _, err := s.GetCommit(ctx, c.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("commit still present: %v", err)
	}
	if _, err := s.GetCommitByDigest(ctx, m.ID, c.B5Digest); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("commit by digest still present: %v", err)
	}
	if _, err := s.GetLabelByID(ctx, l.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("label still present: %v", err)
	}
	if hist, _, err := s.ListLabelHistory(ctx, l.ID, storage.Page{}, false); err != nil || len(hist) != 0 {
		t.Fatalf("label history after cascade = %+v, %v; want none", hist, err)
	}

	// Nothing depends on dep any more.
	if err := s.DeleteModule(ctx, dep.ID); err != nil {
		t.Fatalf("DeleteModule(dep) after dependent removed: %v", err)
	}
	if err := s.DeleteModule(ctx, dep.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("DeleteModule missing err = %v, want ErrNotFound", err)
	}
}

// testDeleteModuleWithInternalDeps: commits depending on commits of the same
// module do not block deleting that module.
func testDeleteModuleWithInternalDeps(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	u := mustCreateUser(t, s, "alice")
	m := mustCreateModule(t, s, u.ID, "mod")
	c1 := mustCreateCommit(t, s, newCommit(m, u.ID, "1", baseTime))
	c2 := newCommit(m, u.ID, "2", baseTime.Add(time.Second))
	c2.Deps = []storage.CommitDep{{CommitID: c1.ID, Direct: true}}
	mustCreateCommit(t, s, c2)
	if err := s.DeleteModule(ctx, m.ID); err != nil {
		t.Fatalf("DeleteModule with internal deps: %v", err)
	}
	for _, id := range []string{c1.ID, c2.ID} {
		if _, err := s.GetCommit(ctx, id); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("commit %s still present: %v", id, err)
		}
	}
}

// testOwnerQuotas covers CountModulesByOwner and SumStoredBytesByOwner (T026):
// zero when empty, accurate increments as modules/commits are added, digest
// deduplication across files/commits/modules, isolation between owners, and
// decrements after module deletion.
func testOwnerQuotas(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	alice := mustCreateUser(t, s, "alice")
	bob := mustCreateUser(t, s, "bob")

	// Unknown or empty owners report 0 modules and 0 stored bytes.
	for _, ownerID := range []string{"nonexistent", alice.ID, bob.ID} {
		if n, err := s.CountModulesByOwner(ctx, ownerID); err != nil || n != 0 {
			t.Fatalf("CountModulesByOwner(%s) = %d, %v; want 0", ownerID, n, err)
		}
		if b, err := s.SumStoredBytesByOwner(ctx, ownerID); err != nil || b != 0 {
			t.Fatalf("SumStoredBytesByOwner(%s) = %d, %v; want 0", ownerID, b, err)
		}
	}

	// Creating modules increments only that owner's count; stored bytes stay 0 without commits.
	m1 := mustCreateModule(t, s, alice.ID, "mod1")
	m2 := mustCreateModule(t, s, alice.ID, "mod2")
	bobMod := mustCreateModule(t, s, bob.ID, "bobmod")

	if n, err := s.CountModulesByOwner(ctx, alice.ID); err != nil || n != 2 {
		t.Fatalf("alice CountModulesByOwner = %d, %v; want 2", n, err)
	}
	if n, err := s.CountModulesByOwner(ctx, bob.ID); err != nil || n != 1 {
		t.Fatalf("bob CountModulesByOwner = %d, %v; want 1", n, err)
	}
	if b, err := s.SumStoredBytesByOwner(ctx, alice.ID); err != nil || b != 0 {
		t.Fatalf("alice SumStoredBytesByOwner without commits = %d, %v; want 0", b, err)
	}

	// First commit for alice/mod1: 100 + 250 = 350 bytes.
	c1 := newCommit(m1, alice.ID, "c1", baseTime)
	c1.Files = []storage.CommitFile{
		{Path: "a.proto", Type: storage.FileTypeProto, Digest: digest("content-a"), SizeBytes: 100},
		{Path: "b.proto", Type: storage.FileTypeProto, Digest: digest("content-b"), SizeBytes: 250},
	}
	mustCreateCommit(t, s, c1)
	if b, err := s.SumStoredBytesByOwner(ctx, alice.ID); err != nil || b != 350 {
		t.Fatalf("alice SumStoredBytesByOwner after c1 = %d, %v; want 350", b, err)
	}

	// Second commit for alice/mod1 reuses content-a (100 bytes) and adds content-c (50 bytes).
	// Deduplicated by digest, total becomes 100 + 250 + 50 = 400 bytes.
	c2 := newCommit(m1, alice.ID, "c2", baseTime.Add(time.Second))
	c2.Files = []storage.CommitFile{
		{Path: "a.proto", Type: storage.FileTypeProto, Digest: digest("content-a"), SizeBytes: 100},
		{Path: "c.proto", Type: storage.FileTypeProto, Digest: digest("content-c"), SizeBytes: 50},
	}
	mustCreateCommit(t, s, c2)
	if b, err := s.SumStoredBytesByOwner(ctx, alice.ID); err != nil || b != 400 {
		t.Fatalf("alice SumStoredBytesByOwner after c2 = %d, %v; want 400", b, err)
	}

	// Commit in alice/mod2 reuses content-b (250 bytes) and adds content-d (200 bytes).
	// Deduplicated across owner's modules, total becomes 400 + 200 = 600 bytes.
	c3 := newCommit(m2, alice.ID, "c3", baseTime.Add(2*time.Second))
	c3.Files = []storage.CommitFile{
		{Path: "b_copy.proto", Type: storage.FileTypeProto, Digest: digest("content-b"), SizeBytes: 250},
		{Path: "d.proto", Type: storage.FileTypeProto, Digest: digest("content-d"), SizeBytes: 200},
	}
	mustCreateCommit(t, s, c3)
	if b, err := s.SumStoredBytesByOwner(ctx, alice.ID); err != nil || b != 600 {
		t.Fatalf("alice SumStoredBytesByOwner after c3 = %d, %v; want 600", b, err)
	}

	// Bob's commit with same digest (content-a) and unique file (900 bytes) is counted only for Bob.
	bobCommit := newCommit(bobMod, bob.ID, "bob1", baseTime)
	bobCommit.Files = []storage.CommitFile{
		{Path: "a.proto", Type: storage.FileTypeProto, Digest: digest("content-a"), SizeBytes: 100},
		{Path: "big.proto", Type: storage.FileTypeProto, Digest: digest("bob-big"), SizeBytes: 900},
	}
	mustCreateCommit(t, s, bobCommit)
	if b, err := s.SumStoredBytesByOwner(ctx, bob.ID); err != nil || b != 1000 {
		t.Fatalf("bob SumStoredBytesByOwner = %d, %v; want 1000", b, err)
	}
	if b, err := s.SumStoredBytesByOwner(ctx, alice.ID); err != nil || b != 600 {
		t.Fatalf("alice SumStoredBytesByOwner after bob commit = %d, %v; want 600", b, err)
	}

	// Deleting alice/mod2 decrements alice's module count to 1 and drops content-d (200 bytes)
	// while keeping content-b (still referenced by alice/mod1).
	if err := s.DeleteModule(ctx, m2.ID); err != nil {
		t.Fatalf("DeleteModule(m2): %v", err)
	}
	if n, err := s.CountModulesByOwner(ctx, alice.ID); err != nil || n != 1 {
		t.Fatalf("alice CountModulesByOwner after delete = %d, %v; want 1", n, err)
	}
	if b, err := s.SumStoredBytesByOwner(ctx, alice.ID); err != nil || b != 400 {
		t.Fatalf("alice SumStoredBytesByOwner after delete = %d, %v; want 400", b, err)
	}
}
