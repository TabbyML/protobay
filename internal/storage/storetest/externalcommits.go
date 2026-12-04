package storetest

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/icycodes/protobay/internal/storage"
)

func testExternalCommits(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()

	// Missing external commit returns ErrNotFound.
	if _, _, _, err := s.GetExternalCommit(ctx, "buf.build", "missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetExternalCommit missing = %v, want ErrNotFound", err)
	}

	// PutExternalCommit + GetExternalCommit round-trip with unsorted files & deps.
	ext1 := storage.ExternalCommit{
		Registry:   "buf.build",
		CommitID:   "extcommit001",
		OwnerID:    "extownerid001",
		ModuleID:   "extmoduleid001",
		OwnerName:  "googleapis",
		ModuleName: "googleapis",
		B5Digest:   digest("ext-b5-1"),
		CreateTime: baseTime,
		FetchedAt:  baseTime.Add(5 * time.Minute),
	}
	files1 := []storage.ExternalCommitFile{
		{Path: "z/b.proto", Type: storage.FileTypeProto, Digest: digest("ext-f-z"), Size: 200},
		{Path: "LICENSE", Type: storage.FileTypeLicense, Digest: digest("ext-f-lic"), Size: 1024},
		{Path: "a/a.proto", Type: storage.FileTypeProto, Digest: digest("ext-f-a"), Size: 50},
	}
	deps1 := []storage.ExternalDep{
		{Registry: "z.example.com", CommitID: "c2", Direct: false},
		{Registry: "buf.build", CommitID: "c9", Direct: true},
		{Registry: "buf.build", CommitID: "c1", Direct: false},
	}
	if err := s.PutExternalCommit(ctx, ext1, files1, deps1); err != nil {
		t.Fatalf("PutExternalCommit ext1: %v", err)
	}

	gotCommit, gotFiles, gotDeps, err := s.GetExternalCommit(ctx, ext1.Registry, ext1.CommitID)
	if err != nil {
		t.Fatalf("GetExternalCommit ext1: %v", err)
	}
	if !reflect.DeepEqual(gotCommit, ext1) {
		t.Fatalf("GetExternalCommit commit:\n got: %+v\nwant: %+v", gotCommit, ext1)
	}
	wantFiles1 := []storage.ExternalCommitFile{
		{Path: "LICENSE", Type: storage.FileTypeLicense, Digest: digest("ext-f-lic"), Size: 1024},
		{Path: "a/a.proto", Type: storage.FileTypeProto, Digest: digest("ext-f-a"), Size: 50},
		{Path: "z/b.proto", Type: storage.FileTypeProto, Digest: digest("ext-f-z"), Size: 200},
	}
	if !reflect.DeepEqual(gotFiles, wantFiles1) {
		t.Fatalf("GetExternalCommit files:\n got: %+v\nwant: %+v", gotFiles, wantFiles1)
	}
	wantDeps1 := []storage.ExternalDep{
		{Registry: "buf.build", CommitID: "c1", Direct: false},
		{Registry: "buf.build", CommitID: "c9", Direct: true},
		{Registry: "z.example.com", CommitID: "c2", Direct: false},
	}
	if !reflect.DeepEqual(gotDeps, wantDeps1) {
		t.Fatalf("GetExternalCommit deps:\n got: %+v\nwant: %+v", gotDeps, wantDeps1)
	}

	// Idempotent on conflict: second PutExternalCommit with same (registry, commit_id)
	// succeeds and preserves the original commit, files, and deps.
	ext1Dup := ext1
	ext1Dup.OwnerName = "mutated"
	ext1Dup.FetchedAt = baseTime.Add(time.Hour)
	err = s.PutExternalCommit(ctx, ext1Dup,
		[]storage.ExternalCommitFile{{Path: "other.proto", Type: storage.FileTypeProto, Digest: digest("other"), Size: 1}},
		[]storage.ExternalDep{{Registry: "other.example", CommitID: "x", Direct: true}},
	)
	if err != nil {
		t.Fatalf("PutExternalCommit duplicate: %v", err)
	}
	gotCommit2, gotFiles2, gotDeps2, err := s.GetExternalCommit(ctx, ext1.Registry, ext1.CommitID)
	if err != nil {
		t.Fatalf("GetExternalCommit after dup: %v", err)
	}
	if !reflect.DeepEqual(gotCommit2, ext1) || !reflect.DeepEqual(gotFiles2, wantFiles1) || !reflect.DeepEqual(gotDeps2, wantDeps1) {
		t.Fatalf("duplicate PutExternalCommit mutated cached state:\n commit=%+v\n files=%+v\n deps=%+v", gotCommit2, gotFiles2, gotDeps2)
	}

	// Same commit_id on a different registry is stored independently.
	ext2 := storage.ExternalCommit{
		Registry:   "bsr.internal",
		CommitID:   "extcommit001",
		OwnerName:  "acme",
		ModuleName: "common",
		B5Digest:   digest("ext-b5-2"),
		CreateTime: baseTime.Add(time.Second),
		FetchedAt:  baseTime.Add(6 * time.Minute),
	}
	if err := s.PutExternalCommit(ctx, ext2, nil, nil); err != nil {
		t.Fatalf("PutExternalCommit ext2: %v", err)
	}
	gotExt2, gotExt2Files, gotExt2Deps, err := s.GetExternalCommit(ctx, ext2.Registry, ext2.CommitID)
	if err != nil {
		t.Fatalf("GetExternalCommit ext2: %v", err)
	}
	if !reflect.DeepEqual(gotExt2, ext2) || len(gotExt2Files) != 0 || len(gotExt2Deps) != 0 {
		t.Fatalf("GetExternalCommit ext2 = %+v files=%v deps=%v", gotExt2, gotExt2Files, gotExt2Deps)
	}

	// Local commit + PutCommitExternalDeps / ListCommitExternalDeps.
	u := mustCreateUser(t, s, "alice")
	m := mustCreateModule(t, s, u.ID, "app")
	c := mustCreateCommit(t, s, newCommit(m, u.ID, "local1", baseTime))

	// No external deps initially.
	list, err := s.ListCommitExternalDeps(ctx, c.ID)
	if err != nil {
		t.Fatalf("ListCommitExternalDeps empty: %v", err)
	}
	if len(list) != 0 {
		t.Fatalf("ListCommitExternalDeps empty = %+v, want empty", list)
	}

	// Empty slice is a no-op.
	if err := s.PutCommitExternalDeps(ctx, c.ID, nil); err != nil {
		t.Fatalf("PutCommitExternalDeps nil: %v", err)
	}

	// Unknown local commit returns ErrNotFound.
	if err := s.PutCommitExternalDeps(ctx, "nonexistent-commit", []storage.ExternalDep{
		{Registry: ext1.Registry, CommitID: ext1.CommitID, Direct: true},
	}); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("PutCommitExternalDeps missing commit = %v, want ErrNotFound", err)
	}

	// Unknown external commit returns ErrNotFound and rolls back earlier entries in the batch.
	if err := s.PutCommitExternalDeps(ctx, c.ID, []storage.ExternalDep{
		{Registry: ext1.Registry, CommitID: ext1.CommitID, Direct: true},
		{Registry: "buf.build", CommitID: "not-cached", Direct: false},
	}); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("PutCommitExternalDeps missing external commit = %v, want ErrNotFound", err)
	}
	if list, err := s.ListCommitExternalDeps(ctx, c.ID); err != nil || len(list) != 0 {
		t.Fatalf("failed PutCommitExternalDeps left partial rows: list=%+v err=%v", list, err)
	}

	// Insert unsorted external deps and verify sorted listing + idempotency.
	wantCommitDeps := []storage.ExternalDep{
		{Registry: ext2.Registry, CommitID: ext2.CommitID, Direct: false},
		{Registry: ext1.Registry, CommitID: ext1.CommitID, Direct: true},
	}
	if err := s.PutCommitExternalDeps(ctx, c.ID, []storage.ExternalDep{
		{Registry: ext1.Registry, CommitID: ext1.CommitID, Direct: true},
		{Registry: ext2.Registry, CommitID: ext2.CommitID, Direct: false},
	}); err != nil {
		t.Fatalf("PutCommitExternalDeps: %v", err)
	}
	// Re-inserting same deps is idempotent.
	if err := s.PutCommitExternalDeps(ctx, c.ID, []storage.ExternalDep{
		{Registry: ext1.Registry, CommitID: ext1.CommitID, Direct: true},
	}); err != nil {
		t.Fatalf("PutCommitExternalDeps duplicate: %v", err)
	}
	list, err = s.ListCommitExternalDeps(ctx, c.ID)
	if err != nil {
		t.Fatalf("ListCommitExternalDeps: %v", err)
	}
	if !reflect.DeepEqual(list, wantCommitDeps) {
		t.Fatalf("ListCommitExternalDeps:\n got: %+v\nwant: %+v", list, wantCommitDeps)
	}

	// Atomic local commit + external deps inside WithTx.
	c2 := newCommit(m, u.ID, "local2", baseTime.Add(2*time.Second))
	sentinel := errors.New("abort-tx")
	err = s.WithTx(ctx, func(tx storage.MetadataStore) error {
		if err := tx.CreateCommit(ctx, c2); err != nil {
			return err
		}
		if err := tx.PutCommitExternalDeps(ctx, c2.ID, []storage.ExternalDep{
			{Registry: ext1.Registry, CommitID: ext1.CommitID, Direct: true},
		}); err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("WithTx rollback err = %v, want sentinel", err)
	}
	if _, err := s.GetCommit(ctx, c2.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("rolled back commit still exists: err=%v", err)
	}
	if list, err := s.ListCommitExternalDeps(ctx, c2.ID); err != nil || len(list) != 0 {
		t.Fatalf("rolled back external deps still exist: list=%+v err=%v", list, err)
	}

	// Deleting the local module cascades commit_external_deps cleanly.
	if err := s.DeleteModule(ctx, m.ID); err != nil {
		t.Fatalf("DeleteModule with external deps: %v", err)
	}
	if list, err := s.ListCommitExternalDeps(ctx, c.ID); err != nil || len(list) != 0 {
		t.Fatalf("ListCommitExternalDeps after DeleteModule = %+v, %v", list, err)
	}
	// Cached external commit remains intact after local module deletion.
	if _, _, _, err := s.GetExternalCommit(ctx, ext1.Registry, ext1.CommitID); err != nil {
		t.Fatalf("external commit missing after local module delete: %v", err)
	}
}
