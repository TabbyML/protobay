package storetest

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/icycodes/protobuf-registry/internal/storage"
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
