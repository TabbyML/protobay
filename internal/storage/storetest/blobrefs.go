package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/icycodes/protobay/internal/storage"
)

func testScanBlobReferences(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()

	// Empty store: no callbacks.
	calls := 0
	if err := s.ScanBlobReferences(ctx, func([]byte) error { calls++; return nil }); err != nil {
		t.Fatalf("ScanBlobReferences empty: %v", err)
	}
	if calls != 0 {
		t.Fatalf("empty scan called back %d times, want 0", calls)
	}

	u := mustCreateUser(t, s, "alice")
	m := mustCreateModule(t, s, u.ID, "mod")

	shared := digest("shared")
	c1 := newCommit(m, u.ID, "c1", baseTime)
	c1.V1BufYAMLDigest = digest("yaml1")
	c1.Files = []storage.CommitFile{
		{Path: "a.proto", Type: storage.FileTypeProto, Digest: shared},
		{Path: "LICENSE", Type: storage.FileTypeLicense, Digest: digest("lic")},
	}
	mustCreateCommit(t, s, c1)

	c2 := newCommit(m, u.ID, "c2", baseTime.Add(time.Second))
	c2.V1BufYAMLDigest = digest("yaml2")
	c2.V1BufLockDigest = digest("lock2")
	c2.Files = []storage.CommitFile{
		{Path: "a.proto", Type: storage.FileTypeProto, Digest: shared}, // duplicate digest across commits
	}
	mustCreateCommit(t, s, c2)

	got := map[string]int{}
	if err := s.ScanBlobReferences(ctx, func(d []byte) error {
		got[string(d)]++
		return nil
	}); err != nil {
		t.Fatalf("ScanBlobReferences: %v", err)
	}
	for _, name := range []string{"shared", "lic", "yaml1", "yaml2", "lock2"} {
		if got[string(digest(name))] != 1 {
			t.Fatalf("digest %q seen %d times, want exactly once (got %v)", name, got[string(digest(name))], got)
		}
	}
	if len(got) != 5 {
		t.Fatalf("scan returned %d distinct digests, want 5 (%v)", len(got), got)
	}

	// A callback error aborts the scan and is returned unchanged.
	boom := errors.New("boom")
	if err := s.ScanBlobReferences(ctx, func([]byte) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("ScanBlobReferences fn error = %v, want boom", err)
	}
}
