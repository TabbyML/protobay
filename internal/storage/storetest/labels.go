package storetest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/icycodes/protobuf-registry/internal/storage"
)

func testUpsertLabelHistory(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	u := mustCreateUser(t, s, "alice")
	u2 := mustCreateUser(t, s, "bob")
	m := mustCreateModule(t, s, u.ID, "mod")
	c1 := mustCreateCommit(t, s, newCommit(m, u.ID, "1", baseTime))
	c2 := mustCreateCommit(t, s, newCommit(m, u.ID, "2", baseTime.Add(time.Second)))

	t0 := baseTime.Add(time.Minute)
	l, err := s.UpsertLabel(ctx, m.ID, "main", c1.ID, u.ID, t0)
	if err != nil {
		t.Fatalf("UpsertLabel create: %v", err)
	}
	if l.ID == "" || l.Name != "main" || l.CommitID != c1.ID || l.OwnerID != u.ID || l.ModuleID != m.ID ||
		l.UpdatedByUserID != u.ID || !l.CreateTime.Equal(t0) || !l.UpdateTime.Equal(t0) || l.ArchiveTime != nil {
		t.Fatalf("created label = %+v", l)
	}
	assertHistory(t, s, l.ID, c1.ID)

	t1 := t0.Add(time.Minute)
	moved, err := s.UpsertLabel(ctx, m.ID, "main", c2.ID, u2.ID, t1)
	if err != nil {
		t.Fatalf("UpsertLabel move: %v", err)
	}
	if moved.ID != l.ID || moved.CommitID != c2.ID || moved.UpdatedByUserID != u2.ID ||
		!moved.CreateTime.Equal(t0) || !moved.UpdateTime.Equal(t1) {
		t.Fatalf("moved label = %+v", moved)
	}
	assertHistory(t, s, l.ID, c1.ID, c2.ID)

	same, err := s.UpsertLabel(ctx, m.ID, "main", c2.ID, u.ID, t1.Add(time.Minute))
	if err != nil || same != moved {
		t.Fatalf("upsert to same commit changed label: %+v, %v; want %+v", same, err, moved)
	}
	assertHistory(t, s, l.ID, c1.ID, c2.ID)

	// Upserting an archived label to the same commit unarchives it without new history.
	if _, err := s.SetLabelArchived(ctx, l.ID, true, t1); err != nil {
		t.Fatal(err)
	}
	unarchived, err := s.UpsertLabel(ctx, m.ID, "main", c2.ID, u.ID, t1.Add(2*time.Minute))
	if err != nil || unarchived.ArchiveTime != nil || !unarchived.UpdateTime.Equal(t1.Add(2*time.Minute)) {
		t.Fatalf("UpsertLabel unarchive = %+v, %v", unarchived, err)
	}
	assertHistory(t, s, l.ID, c1.ID, c2.ID)

	// Moving an archived label clears archive and appends history.
	if _, err := s.SetLabelArchived(ctx, l.ID, true, t1); err != nil {
		t.Fatal(err)
	}
	back, err := s.UpsertLabel(ctx, m.ID, "main", c1.ID, u.ID, t1.Add(3*time.Minute))
	if err != nil || back.ArchiveTime != nil || back.CommitID != c1.ID {
		t.Fatalf("UpsertLabel move archived = %+v, %v", back, err)
	}
	assertHistory(t, s, l.ID, c1.ID, c2.ID, c1.ID)

	desc, _, err := s.ListLabelHistory(ctx, l.ID, storage.Page{}, true)
	if err != nil || len(desc) != 3 || desc[0].CommitID != c1.ID || desc[1].CommitID != c2.ID ||
		desc[1].UpdatedByUserID != u2.ID || !desc[1].CreateTime.Equal(t1) {
		t.Fatalf("desc history = %+v, %v", desc, err)
	}

	// Labels without an updating user.
	anon, err := s.UpsertLabel(ctx, m.ID, "anon", c1.ID, "", t0)
	if err != nil || anon.UpdatedByUserID != "" {
		t.Fatalf("UpsertLabel anonymous = %+v, %v", anon, err)
	}
	if hist, _, err := s.ListLabelHistory(ctx, anon.ID, storage.Page{}, false); err != nil || len(hist) != 1 || hist[0].UpdatedByUserID != "" {
		t.Fatalf("anonymous history = %+v, %v", hist, err)
	}

	if _, err := s.UpsertLabel(ctx, "missing", "main", c1.ID, u.ID, t0); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("UpsertLabel missing module err = %v, want ErrNotFound", err)
	}
}

func assertHistory(t *testing.T, s storage.MetadataStore, labelID string, commitIDs ...string) {
	t.Helper()
	entries, next, err := s.ListLabelHistory(context.Background(), labelID, storage.Page{}, false)
	if err != nil {
		t.Fatalf("ListLabelHistory: %v", err)
	}
	if next != "" || len(entries) != len(commitIDs) {
		t.Fatalf("history len = %d (next %q), want %d", len(entries), next, len(commitIDs))
	}
	for i, e := range entries {
		if e.LabelID != labelID || e.CommitID != commitIDs[i] {
			t.Fatalf("history[%d] = %+v, want commit %s", i, e, commitIDs[i])
		}
	}
}

func testLabelGetArchiveAndList(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	u := mustCreateUser(t, s, "alice")
	m := mustCreateModule(t, s, u.ID, "mod")
	other := mustCreateModule(t, s, u.ID, "other")
	c1 := mustCreateCommit(t, s, newCommit(m, u.ID, "1", baseTime))
	c2 := mustCreateCommit(t, s, newCommit(m, u.ID, "2", baseTime))
	oc := mustCreateCommit(t, s, newCommit(other, u.ID, "o", baseTime))

	var labels []storage.Label
	for i, name := range []string{"main", "v1", "v2"} {
		commit := c1.ID
		if name == "v2" {
			commit = c2.ID
		}
		l, err := s.UpsertLabel(ctx, m.ID, name, commit, u.ID, baseTime.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		labels = append(labels, l)
	}
	if _, err := s.UpsertLabel(ctx, other.ID, "main", oc.ID, u.ID, baseTime); err != nil {
		t.Fatal(err)
	}

	got, err := s.GetLabelByID(ctx, labels[1].ID)
	if err != nil || got != labels[1] {
		t.Fatalf("GetLabelByID = %+v, %v", got, err)
	}
	got, err = s.GetLabelByName(ctx, m.ID, "v1")
	if err != nil || got != labels[1] {
		t.Fatalf("GetLabelByName = %+v, %v", got, err)
	}
	if _, err := s.GetLabelByName(ctx, m.ID, "nope"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetLabelByName missing err = %v", err)
	}
	if _, err := s.GetLabelByID(ctx, "nope"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetLabelByID missing err = %v", err)
	}

	archiveAt := baseTime.Add(time.Hour)
	archived, err := s.SetLabelArchived(ctx, labels[1].ID, true, archiveAt)
	if err != nil || archived.ArchiveTime == nil || !archived.ArchiveTime.Equal(archiveAt) || !archived.UpdateTime.Equal(archiveAt) {
		t.Fatalf("SetLabelArchived(true) = %+v, %v", archived, err)
	}
	// Archiving again keeps the original archive time.
	again, err := s.SetLabelArchived(ctx, labels[1].ID, true, archiveAt.Add(time.Hour))
	if err != nil || again.ArchiveTime == nil || !again.ArchiveTime.Equal(archiveAt) {
		t.Fatalf("re-archive = %+v, %v", again, err)
	}

	active, next, err := s.ListLabels(ctx, storage.ListLabelsQuery{ModuleID: m.ID})
	if err != nil || next != "" || labelNames(active) != "main,v2," {
		t.Fatalf("ListLabels active = %s, %q, %v", labelNames(active), next, err)
	}
	all, _, err := s.ListLabels(ctx, storage.ListLabelsQuery{ModuleID: m.ID, IncludeArchived: true})
	if err != nil || labelNames(all) != "main,v1,v2," {
		t.Fatalf("ListLabels include archived = %s, %v", labelNames(all), err)
	}
	desc, _, err := s.ListLabels(ctx, storage.ListLabelsQuery{ModuleID: m.ID, IncludeArchived: true, Desc: true})
	if err != nil || labelNames(desc) != "v2,v1,main," {
		t.Fatalf("ListLabels desc = %s, %v", labelNames(desc), err)
	}
	byCommit, _, err := s.ListLabels(ctx, storage.ListLabelsQuery{ModuleID: m.ID, CommitID: c1.ID, IncludeArchived: true})
	if err != nil || labelNames(byCommit) != "main,v1," {
		t.Fatalf("ListLabels by commit = %s, %v", labelNames(byCommit), err)
	}
	p1, next, err := s.ListLabels(ctx, storage.ListLabelsQuery{ModuleID: m.ID, IncludeArchived: true, Page: storage.Page{Size: 2}})
	if err != nil || labelNames(p1) != "main,v1," || next == "" {
		t.Fatalf("ListLabels page1 = %s, %q, %v", labelNames(p1), next, err)
	}
	p2, next, err := s.ListLabels(ctx, storage.ListLabelsQuery{ModuleID: m.ID, IncludeArchived: true, Page: storage.Page{Size: 2, Token: next}})
	if err != nil || labelNames(p2) != "v2," || next != "" {
		t.Fatalf("ListLabels page2 = %s, %q, %v", labelNames(p2), next, err)
	}
	if _, _, err := s.ListLabels(ctx, storage.ListLabelsQuery{ModuleID: m.ID, Page: storage.Page{Token: "!!"}}); err == nil {
		t.Fatal("ListLabels invalid page token accepted")
	}

	unarchiveAt := archiveAt.Add(2 * time.Hour)
	un, err := s.SetLabelArchived(ctx, labels[1].ID, false, unarchiveAt)
	if err != nil || un.ArchiveTime != nil || !un.UpdateTime.Equal(unarchiveAt) {
		t.Fatalf("SetLabelArchived(false) = %+v, %v", un, err)
	}
	active, _, err = s.ListLabels(ctx, storage.ListLabelsQuery{ModuleID: m.ID})
	if err != nil || labelNames(active) != "main,v1,v2," {
		t.Fatalf("ListLabels after unarchive = %s, %v", labelNames(active), err)
	}
	if _, err := s.SetLabelArchived(ctx, "nope", true, archiveAt); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("SetLabelArchived missing err = %v, want ErrNotFound", err)
	}
}

func testListLabelHistoryPagination(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	u := mustCreateUser(t, s, "alice")
	m := mustCreateModule(t, s, u.ID, "mod")
	var commits []string
	for i := 0; i < 5; i++ {
		commits = append(commits, mustCreateCommit(t, s, newCommit(m, u.ID, fmt.Sprint(i), baseTime)).ID)
	}
	var labelID string
	for i := 0; i < 5; i++ {
		l, err := s.UpsertLabel(ctx, m.ID, "main", commits[i], u.ID, baseTime)
		if err != nil {
			t.Fatal(err)
		}
		labelID = l.ID
	}
	for _, desc := range []bool{false, true} {
		var got []string
		token := ""
		for {
			page, next, err := s.ListLabelHistory(ctx, labelID, storage.Page{Size: 2, Token: token}, desc)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range page {
				got = append(got, e.CommitID)
			}
			if next == "" {
				break
			}
			token = next
		}
		want := append([]string(nil), commits...)
		if desc {
			for i, j := 0, len(want)-1; i < j; i, j = i+1, j-1 {
				want[i], want[j] = want[j], want[i]
			}
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("desc=%v history = %v, want %v", desc, got, want)
		}
	}
	if _, _, err := s.ListLabelHistory(ctx, labelID, storage.Page{Token: "bad token"}, false); err == nil {
		t.Fatal("invalid token accepted")
	}
	if hist, next, err := s.ListLabelHistory(ctx, "missing", storage.Page{}, false); err != nil || len(hist) != 0 || next != "" {
		t.Fatalf("ListLabelHistory(missing) = %+v, %q, %v", hist, next, err)
	}
}

// testConcurrentLabelUpserts races N goroutines on WithTx label upserts: every
// worker owns one label and all of them move a shared label. The result must
// be exactly one label per name with a history consistent with its moves.
func testConcurrentLabelUpserts(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	u := mustCreateUser(t, s, "erin")
	m := mustCreateModule(t, s, u.ID, "mod")
	c1 := mustCreateCommit(t, s, newCommit(m, u.ID, "1", baseTime))
	c2 := mustCreateCommit(t, s, newCommit(m, u.ID, "2", baseTime.Add(time.Second)))

	const workers = 8
	const iterations = 10
	var wg sync.WaitGroup
	errs := make(chan error, 2*workers*iterations)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				commit := c1.ID
				if i%2 == 1 {
					commit = c2.ID
				}
				if err := s.WithTx(ctx, func(tx storage.MetadataStore) error {
					_, err := tx.UpsertLabel(ctx, m.ID, "shared", commit, u.ID, baseTime)
					return err
				}); err != nil {
					errs <- fmt.Errorf("shared: %w", err)
				}
				if _, err := s.UpsertLabel(ctx, m.ID, fmt.Sprintf("w%d", w), commit, u.ID, baseTime); err != nil {
					errs <- fmt.Errorf("w%d: %w", w, err)
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent UpsertLabel: %v", err)
	}
	if t.Failed() {
		return
	}

	labels, _, err := s.ListLabels(ctx, storage.ListLabelsQuery{ModuleID: m.ID, Page: storage.Page{Size: 250}})
	if err != nil || len(labels) != workers+1 {
		t.Fatalf("labels = %d, %v; want %d", len(labels), err, workers+1)
	}
	for w := 0; w < workers; w++ {
		l, err := s.GetLabelByName(ctx, m.ID, fmt.Sprintf("w%d", w))
		if err != nil {
			t.Fatal(err)
		}
		hist, _, err := s.ListLabelHistory(ctx, l.ID, storage.Page{Size: 250}, false)
		if err != nil || len(hist) != iterations {
			t.Fatalf("label w%d history = %d, %v; want %d", w, len(hist), err, iterations)
		}
	}

	shared, err := s.GetLabelByName(ctx, m.ID, "shared")
	if err != nil {
		t.Fatal(err)
	}
	hist, _, err := s.ListLabelHistory(ctx, shared.ID, storage.Page{Size: 250}, false)
	if err != nil || len(hist) == 0 || len(hist) > workers*iterations {
		t.Fatalf("shared history = %d, %v", len(hist), err)
	}
	for i := 1; i < len(hist); i++ {
		if hist[i].CommitID == hist[i-1].CommitID {
			t.Fatalf("shared history[%d] repeats commit %s: history only grows when the commit changes", i, hist[i].CommitID)
		}
	}
	if last := hist[len(hist)-1]; last.CommitID != shared.CommitID {
		t.Fatalf("shared label at %s but last history entry is %s", shared.CommitID, last.CommitID)
	}
}
