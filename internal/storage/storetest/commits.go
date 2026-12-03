package storetest

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/icycodes/protobay/internal/storage"
)

func testCommitRoundTrip(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	u := mustCreateUser(t, s, "alice")
	dep := mustCreateModule(t, s, u.ID, "dep")
	m := mustCreateModule(t, s, u.ID, "mod")

	d1 := mustCreateCommit(t, s, newCommit(dep, u.ID, "d1", baseTime))
	d2 := mustCreateCommit(t, s, newCommit(dep, u.ID, "d2", baseTime.Add(time.Second)))

	c := newCommit(m, u.ID, "c", baseTime.Add(time.Minute))
	c.V1BufLockDigest = digest("lock")
	c.SourceControlURL = "https://git.example.com/c"
	// Inserted unsorted; reads return files sorted bytewise by path and deps by commit id.
	c.Files = []storage.CommitFile{
		{Path: "z/b.proto", Type: storage.FileTypeProto, Digest: digest("zb"), SizeBytes: 42},
		{Path: "LICENSE", Type: storage.FileTypeLicense, Digest: digest("lic"), SizeBytes: 128},
		{Path: "a.proto", Type: storage.FileTypeProto, Digest: digest("a"), SizeBytes: 15},
		{Path: "README.md", Type: storage.FileTypeDoc, Digest: digest("readme"), SizeBytes: 64},
	}
	c.Deps = []storage.CommitDep{{CommitID: d2.ID, Direct: false}, {CommitID: d1.ID, Direct: true}}
	mustCreateCommit(t, s, c)

	want := c
	want.Files = []storage.CommitFile{c.Files[1], c.Files[3], c.Files[2], c.Files[0]}
	want.Deps = []storage.CommitDep{{CommitID: d1.ID, Direct: true}, {CommitID: d2.ID, Direct: false}}

	got, err := s.GetCommit(ctx, c.ID)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("GetCommit =\n%+v, %v\nwant\n%+v", got, err, want)
	}
	got, err = s.GetCommitByDigest(ctx, m.ID, c.B5Digest)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("GetCommitByDigest =\n%+v, %v\nwant\n%+v", got, err, want)
	}

	// Commit without lock digest, files or deps.
	got, err = s.GetCommit(ctx, d1.ID)
	if err != nil || got.V1BufLockDigest != nil || got.Files != nil || got.Deps != nil || got.CreatedByUserID != u.ID {
		t.Fatalf("bare commit = %+v, %v", got, err)
	}
	if _, err := s.GetCommit(ctx, "missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetCommit missing err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetCommitByDigest(ctx, dep.ID, c.B5Digest); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetCommitByDigest wrong module err = %v, want ErrNotFound", err)
	}

	dup := newCommit(m, u.ID, "c", baseTime)
	if err := s.CreateCommit(ctx, dup); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("CreateCommit duplicate b5 err = %v, want ErrAlreadyExists", err)
	}
	if _, err := s.GetCommit(ctx, dup.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("failed duplicate commit persisted: %v", err)
	}
	// Same digest in another module is allowed.
	mustCreateCommit(t, s, newCommit(dep, u.ID, "c", baseTime))
}

func testCommitWithoutCreator(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	u := mustCreateUser(t, s, "alice")
	m := mustCreateModule(t, s, u.ID, "mod")
	c := mustCreateCommit(t, s, newCommit(m, "", "anon", baseTime))
	got, err := s.GetCommit(ctx, c.ID)
	if err != nil || got.CreatedByUserID != "" {
		t.Fatalf("GetCommit = %+v, %v", got, err)
	}
}

func testCreateCommitIsAtomic(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	u := mustCreateUser(t, s, "dave")
	m := mustCreateModule(t, s, u.ID, "mod")
	c := newCommit(m, u.ID, "x", baseTime)
	c.Files = []storage.CommitFile{
		{Path: "a.proto", Type: storage.FileTypeProto, Digest: digest("a")},
		{Path: "a.proto", Type: storage.FileTypeProto, Digest: digest("dup")}, // duplicate path
	}
	if err := s.CreateCommit(ctx, c); err == nil {
		t.Fatal("CreateCommit with duplicate file path succeeded")
	}
	if _, err := s.GetCommit(ctx, c.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("partial commit persisted: %v", err)
	}
	// The same commit without the duplicate now succeeds.
	c.Files = c.Files[:1]
	mustCreateCommit(t, s, c)
}

func testListCommitsPagination(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	u := mustCreateUser(t, s, "alice")
	m := mustCreateModule(t, s, u.ID, "mod")
	other := mustCreateModule(t, s, u.ID, "other")
	mustCreateCommit(t, s, newCommit(other, u.ID, "o", baseTime))

	const total = 120
	ids := make([]string, total)
	err := s.WithTx(ctx, func(tx storage.MetadataStore) error {
		for i := 0; i < total; i++ {
			c := newCommit(m, u.ID, string(rune(0x100+i)), baseTime.Add(time.Duration(i)*time.Second))
			c.Files = []storage.CommitFile{{Path: "a.proto", Type: storage.FileTypeProto, Digest: digest("a")}}
			if err := tx.CreateCommit(ctx, c); err != nil {
				return err
			}
			ids[i] = c.ID
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, desc := range []bool{false, true} {
		var (
			seen  []string
			sizes []int
			token string
		)
		for {
			page, next, err := s.ListCommits(ctx, storage.ListCommitsQuery{ModuleID: m.ID, Desc: desc,
				Page: storage.Page{Size: 50, Token: token}})
			if err != nil {
				t.Fatalf("ListCommits: %v", err)
			}
			sizes = append(sizes, len(page))
			for _, c := range page {
				if c.Files != nil || c.Deps != nil {
					t.Fatal("ListCommits populated Files/Deps")
				}
				seen = append(seen, c.ID)
			}
			if next == "" {
				break
			}
			token = next
		}
		if !reflect.DeepEqual(sizes, []int{50, 50, 20}) {
			t.Fatalf("desc=%v page sizes = %v, want [50 50 20]", desc, sizes)
		}
		for i := range seen {
			want := ids[i]
			if desc {
				want = ids[total-1-i]
			}
			if seen[i] != want {
				t.Fatalf("desc=%v position %d = %s, want %s", desc, i, seen[i], want)
			}
		}
	}

	// Default size is 50; sizes over 250 are capped.
	page, next, err := s.ListCommits(ctx, storage.ListCommitsQuery{ModuleID: m.ID})
	if err != nil || len(page) != 50 || next == "" {
		t.Fatalf("default page = %d, %q, %v", len(page), next, err)
	}
	page, next, err = s.ListCommits(ctx, storage.ListCommitsQuery{ModuleID: m.ID, Page: storage.Page{Size: 1000}})
	if err != nil || len(page) != total || next != "" {
		t.Fatalf("capped page = %d, %q, %v", len(page), next, err)
	}

	// IDQuery is a case-insensitive commit-id prefix filter; wildcards are literal.
	target := ids[7]
	for _, q := range []string{target[:30], strings.ToUpper(target[:30]), target} {
		page, _, err = s.ListCommits(ctx, storage.ListCommitsQuery{ModuleID: m.ID, IDQuery: q, Page: storage.Page{Size: 250}})
		if err != nil || len(page) != 1 || page[0].ID != target {
			t.Fatalf("IDQuery %q = %+v, %v", q, page, err)
		}
	}
	for _, q := range []string{"%", "_"} {
		page, _, err = s.ListCommits(ctx, storage.ListCommitsQuery{ModuleID: m.ID, IDQuery: q})
		if err != nil || len(page) != 0 {
			t.Fatalf("IDQuery %q = %d, %v", q, len(page), err)
		}
	}
	if _, _, err := s.ListCommits(ctx, storage.ListCommitsQuery{ModuleID: m.ID, Page: storage.Page{Token: "!!"}}); err == nil {
		t.Fatal("invalid page token accepted")
	}
}
