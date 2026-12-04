package registry

import (
	"slices"
	"testing"
	"time"

	"github.com/TabbyML/protobay/internal/storage"
)

func labelNames(labels []storage.Label) []string {
	names := make([]string, len(labels))
	for i, l := range labels {
		names[i] = l.Name
	}
	return names
}

func TestLabelsLifecycle(t *testing.T) {
	f := newFixture(t)
	f.createModule(t, f.alice, "alice", "weather", storage.VisibilityPublic)
	versions := uploadVersions(t, f, 3)
	ctx := ctxFor(f.alice)
	v1Ref := ModuleLabelRefInput{Owner: "alice", Module: "weather", Label: "v1"}

	// Create (dashed uppercase commit id accepted).
	created, err := f.svc.CreateOrUpdateLabels(ctx, []CreateOrUpdateLabelInput{
		{Label: v1Ref, CommitID: dashed(versions[0].ID)},
		{Label: ModuleLabelRefInput{Owner: "alice", Module: "weather", Label: "beta"}, CommitID: versions[1].ID},
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created[0].Name != "v1" || created[0].CommitID != versions[0].ID || created[0].UpdatedByUserID != f.alice.ID {
		t.Fatalf("created = %+v", created[0])
	}
	// Update by id, then by name.
	if _, err := f.svc.CreateOrUpdateLabels(ctx, []CreateOrUpdateLabelInput{{Label: ModuleLabelRefInput{ID: created[0].ID}, CommitID: versions[1].ID}}); err != nil {
		t.Fatalf("update by id: %v", err)
	}
	updated, err := f.svc.CreateOrUpdateLabels(ctxFor(f.admin), []CreateOrUpdateLabelInput{{Label: v1Ref, CommitID: versions[2].ID}})
	if err != nil || updated[0].ID != created[0].ID || updated[0].CommitID != versions[2].ID || updated[0].UpdatedByUserID != f.admin.ID {
		t.Fatalf("admin update = %+v, %v", updated, err)
	}

	got, err := f.svc.GetLabels(anonCtx(), []ModuleLabelRefInput{v1Ref, {ID: created[1].ID}})
	if err != nil || got[0].CommitID != versions[2].ID || got[1].Name != "beta" {
		t.Fatalf("GetLabels = %+v, %v", got, err)
	}
	_, err = f.svc.GetLabels(anonCtx(), []ModuleLabelRefInput{{Owner: "alice", Module: "weather", Label: "nope"}})
	assertErrIs(t, err, storage.ErrNotFound)
	_, err = f.svc.GetLabels(anonCtx(), []ModuleLabelRefInput{{Owner: "alice", Module: "weather"}})
	assertErrIs(t, err, ErrInvalidArgument)

	// History: v1 pointed at versions 0, 1, 2.
	hist, next, err := f.svc.ListLabelHistory(anonCtx(), ListLabelHistoryInput{Label: v1Ref})
	if err != nil || next != "" {
		t.Fatalf("history: %v next %q", err, next)
	}
	var histIDs []string
	for _, v := range hist {
		histIDs = append(histIDs, v.Commit.ID)
	}
	if !slices.Equal(histIDs, commitIDs(versions)) {
		t.Fatalf("history asc = %v", histIDs)
	}
	desc, next, err := f.svc.ListLabelHistory(anonCtx(), ListLabelHistoryInput{Label: v1Ref, Desc: true, Page: storage.Page{Size: 2}})
	if err != nil || next == "" || desc[0].Commit.ID != versions[2].ID || len(desc) != 2 {
		t.Fatalf("history desc page1 = %+v, %q, %v", desc, next, err)
	}
	desc2, next, err := f.svc.ListLabelHistory(anonCtx(), ListLabelHistoryInput{Label: v1Ref, Desc: true, Page: storage.Page{Size: 2, Token: next}})
	if err != nil || next != "" || len(desc2) != 1 || desc2[0].Commit.ID != versions[0].ID {
		t.Fatalf("history desc page2 = %+v, %q, %v", desc2, next, err)
	}
	start, _, err := f.svc.ListLabelHistory(anonCtx(), ListLabelHistoryInput{Label: v1Ref, StartCommitID: versions[1].ID, OnlyCommitsWithChangedDigests: true})
	if err != nil || len(start) != 2 || start[0].Commit.ID != versions[1].ID {
		t.Fatalf("history from start commit = %+v, %v", start, err)
	}
	_, _, err = f.svc.ListLabelHistory(anonCtx(), ListLabelHistoryInput{Label: v1Ref, StartCommitID: storage.NewID()})
	assertErrIs(t, err, storage.ErrNotFound)

	// List: module, commit and label refs; archive filters; name query.
	mod := ResourceRefInput{Owner: "alice", Module: "weather"}
	list := func(in ListLabelsInput) []string {
		t.Helper()
		labels, _, err := f.svc.ListLabels(anonCtx(), in)
		if err != nil {
			t.Fatalf("ListLabels(%+v): %v", in, err)
		}
		return labelNames(labels)
	}
	if got := list(ListLabelsInput{Resource: mod}); !slices.Equal(got, []string{"main", "v1", "beta"}) {
		t.Fatalf("module labels asc = %v", got)
	}
	if got := list(ListLabelsInput{Resource: mod, Desc: true}); !slices.Equal(got, []string{"beta", "v1", "main"}) {
		t.Fatalf("module labels desc = %v", got)
	}
	if got := list(ListLabelsInput{Resource: ResourceRefInput{ID: versions[2].ID}}); !slices.Equal(got, []string{"main", "v1"}) {
		t.Fatalf("commit labels = %v", got)
	}
	if got := list(ListLabelsInput{Resource: ResourceRefInput{Owner: "alice", Module: "weather", LabelName: "beta"}}); !slices.Equal(got, []string{"beta"}) {
		t.Fatalf("label ref = %v", got)
	}
	if got := list(ListLabelsInput{Resource: mod, NameQuery: "V"}); !slices.Equal(got, []string{"v1"}) {
		t.Fatalf("name query = %v", got)
	}

	// Archive / unarchive.
	if err := f.svc.ArchiveLabels(ctx, []ModuleLabelRefInput{{ID: created[1].ID}}); err != nil {
		t.Fatal(err)
	}
	if got := list(ListLabelsInput{Resource: mod}); !slices.Equal(got, []string{"main", "v1"}) {
		t.Fatalf("unarchived only = %v", got)
	}
	if got := list(ListLabelsInput{Resource: mod, ArchiveFilter: LabelArchiveFilterArchivedOnly}); !slices.Equal(got, []string{"beta"}) {
		t.Fatalf("archived only = %v", got)
	}
	if got := list(ListLabelsInput{Resource: mod, ArchiveFilter: LabelArchiveFilterAll}); !slices.Equal(got, []string{"main", "v1", "beta"}) {
		t.Fatalf("all = %v", got)
	}
	archived, err := f.svc.GetLabels(anonCtx(), []ModuleLabelRefInput{{ID: created[1].ID}})
	if err != nil || archived[0].ArchiveTime == nil {
		t.Fatalf("archived label = %+v, %v", archived, err)
	}
	if err := f.svc.UnarchiveLabels(ctx, []ModuleLabelRefInput{{Owner: "alice", Module: "weather", Label: "beta"}}); err != nil {
		t.Fatal(err)
	}
	if got := list(ListLabelsInput{Resource: mod, ArchiveFilter: LabelArchiveFilterArchivedOnly}); len(got) != 0 {
		t.Fatalf("archived after unarchive = %v", got)
	}
	err = f.svc.ArchiveLabels(ctx, []ModuleLabelRefInput{{Owner: "alice", Module: "weather", Label: "missing"}})
	assertErrIs(t, err, storage.ErrNotFound)
}

func TestLabelWritesAuthzAndValidation(t *testing.T) {
	f := newFixture(t)
	f.createModule(t, f.alice, "alice", "weather", storage.VisibilityPublic)
	f.createModule(t, f.alice, "alice", "other", storage.VisibilityPublic)
	c := uploadVersions(t, f, 1)[0]
	otherCommit := f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "other", protoFile("o/o.proto", "o"))}})[0]
	ref := ModuleLabelRefInput{Owner: "alice", Module: "weather", Label: "v1"}

	_, err := f.svc.CreateOrUpdateLabels(anonCtx(), []CreateOrUpdateLabelInput{{Label: ref, CommitID: c.ID}})
	assertErrIs(t, err, ErrUnauthenticated)
	_, err = f.svc.CreateOrUpdateLabels(ctxFor(f.bob), []CreateOrUpdateLabelInput{{Label: ref, CommitID: c.ID}})
	assertErrIs(t, err, ErrPermissionDenied)
	_, err = f.svc.CreateOrUpdateLabels(ctxFor(f.alice), []CreateOrUpdateLabelInput{{Label: ref, CommitID: otherCommit.ID}})
	assertErrIs(t, err, ErrInvalidArgument)
	_, err = f.svc.CreateOrUpdateLabels(ctxFor(f.alice), []CreateOrUpdateLabelInput{{Label: ref, CommitID: storage.NewID()}})
	assertErrIs(t, err, storage.ErrNotFound)
	_, err = f.svc.CreateOrUpdateLabels(ctxFor(f.alice), []CreateOrUpdateLabelInput{{Label: ref, CommitID: "nope"}})
	assertErrIs(t, err, ErrInvalidArgument)
	_, err = f.svc.CreateOrUpdateLabels(ctxFor(f.alice), nil)
	assertErrIs(t, err, ErrInvalidArgument)

	// Failed batch is atomic: the first label must not exist.
	_, err = f.svc.CreateOrUpdateLabels(ctxFor(f.alice), []CreateOrUpdateLabelInput{
		{Label: ref, CommitID: c.ID},
		{Label: ModuleLabelRefInput{Owner: "alice", Module: "weather", Label: "v2"}, CommitID: otherCommit.ID},
	})
	assertErrIs(t, err, ErrInvalidArgument)
	_, err = f.svc.GetLabels(anonCtx(), []ModuleLabelRefInput{ref})
	assertErrIs(t, err, storage.ErrNotFound)

	main := ModuleLabelRefInput{Owner: "alice", Module: "weather", Label: "main"}
	assertErrIs(t, f.svc.ArchiveLabels(anonCtx(), []ModuleLabelRefInput{main}), ErrUnauthenticated)
	assertErrIs(t, f.svc.ArchiveLabels(ctxFor(f.bob), []ModuleLabelRefInput{main}), ErrPermissionDenied)
	assertErrIs(t, f.svc.UnarchiveLabels(ctxFor(f.bob), []ModuleLabelRefInput{main}), ErrPermissionDenied)
	if err := f.svc.ArchiveLabels(ctxFor(f.admin), []ModuleLabelRefInput{main}); err != nil {
		t.Fatalf("admin archive: %v", err)
	}
}

func TestLabelReadsPrivateAuthz(t *testing.T) {
	f := newFixture(t)
	f.createModule(t, f.alice, "alice", "secret", storage.VisibilityPrivate)
	f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "secret", weatherProto)}})
	ref := ModuleLabelRefInput{Owner: "alice", Module: "secret", Label: "main"}
	missing := ModuleLabelRefInput{Owner: "alice", Module: "secret", Label: "missing"}

	_, err := f.svc.GetLabels(anonCtx(), []ModuleLabelRefInput{ref})
	assertErrIs(t, err, storage.ErrNotFound)
	_, err = f.svc.GetLabels(ctxFor(f.bob), []ModuleLabelRefInput{missing})
	assertErrIs(t, err, storage.ErrNotFound)
	_, _, err = f.svc.ListLabels(ctxFor(f.bob), ListLabelsInput{Resource: ResourceRefInput{Owner: "alice", Module: "secret"}})
	assertErrIs(t, err, storage.ErrNotFound)
	_, _, err = f.svc.ListLabelHistory(anonCtx(), ListLabelHistoryInput{Label: ref})
	assertErrIs(t, err, storage.ErrNotFound)
	if _, err := f.svc.GetLabels(ctxFor(f.alice), []ModuleLabelRefInput{ref}); err != nil {
		t.Fatal(err)
	}
}

func TestListLabelsOrdering(t *testing.T) {
	f := newFixture(t)
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	f.svc.now = func() time.Time { return now }

	f.createModule(t, f.alice, "alice", "weather", storage.VisibilityPublic)
	ctx := ctxFor(f.alice)

	// Upload v1 at t0 (creates label "main" with create_time=t0, update_time=t0).
	c1 := f.upload(t, f.alice, UploadInput{
		Contents: []UploadContent{content("alice", "weather", protoFile("w/v1/w.proto", "w.v1"))},
	})[0]
	// Upload v2 at t1 without moving "main" (creates label "v1" with create_time=t1, update_time=t1).
	now = now.Add(time.Second)
	c2Content := content("alice", "weather", protoFile("w/v2/w.proto", "w.v2"))
	c2Content.Labels = []LabelRefInput{{Name: "v1"}}
	c2 := f.upload(t, f.alice, UploadInput{
		Contents: []UploadContent{c2Content},
	})[0]
	// Create label "v2" at t2 (create_time=t2, update_time=t2).
	now = now.Add(time.Second)
	if _, err := f.svc.CreateOrUpdateLabels(ctx, []CreateOrUpdateLabelInput{
		{Label: ModuleLabelRefInput{Owner: "alice", Module: "weather", Label: "v2"}, CommitID: c1.ID},
	}); err != nil {
		t.Fatalf("create v2: %v", err)
	}
	// Move "main" to c2 at t3 (create_time=t0, update_time=t3).
	now = now.Add(time.Second)
	if _, err := f.svc.CreateOrUpdateLabels(ctx, []CreateOrUpdateLabelInput{
		{Label: ModuleLabelRefInput{Owner: "alice", Module: "weather", Label: "main"}, CommitID: c2.ID},
	}); err != nil {
		t.Fatalf("move main: %v", err)
	}

	mod := ResourceRefInput{Owner: "alice", Module: "weather"}
	for _, tc := range []struct {
		name    string
		orderBy storage.LabelOrderBy
		desc    bool
		want    []string
	}{
		{"create_time_desc", storage.LabelOrderByCreateTime, true, []string{"v2", "v1", "main"}},
		{"create_time_asc", storage.LabelOrderByCreateTime, false, []string{"main", "v1", "v2"}},
		{"update_time_desc", storage.LabelOrderByUpdateTime, true, []string{"main", "v2", "v1"}},
		{"update_time_asc", storage.LabelOrderByUpdateTime, false, []string{"v1", "v2", "main"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			labels, next, err := f.svc.ListLabels(anonCtx(), ListLabelsInput{
				Resource: mod,
				OrderBy:  tc.orderBy,
				Desc:     tc.desc,
			})
			if err != nil || next != "" {
				t.Fatalf("ListLabels(%s): %v, next=%q", tc.name, err, next)
			}
			if got := labelNames(labels); !slices.Equal(got, tc.want) {
				t.Fatalf("ListLabels(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}

	_, _, err := f.svc.ListLabels(anonCtx(), ListLabelsInput{
		Resource: mod,
		OrderBy:  storage.LabelOrderBy(99),
	})
	assertErrIs(t, err, ErrInvalidArgument)
}
