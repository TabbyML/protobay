package storetest

import (
	"context"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/icycodes/protobay/internal/storage"
)

// NewBlobStoreFunc returns an empty BlobStore for one test. It must register
// any cleanup with t.Cleanup.
type NewBlobStoreFunc func(t *testing.T) storage.BlobStore

// RunBlob executes the BlobStore contract tests as subtests, each against a
// fresh store.
func RunBlob(t *testing.T, newStore NewBlobStoreFunc) {
	for _, tc := range []struct {
		name string
		fn   func(t *testing.T, s storage.BlobStore)
	}{
		{"EmptyList", testBlobEmptyList},
		{"PutListGetDelete", testBlobPutListGetDelete},
		{"DeleteMissingOrInvalidIsNoop", testBlobDeleteMissingOrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) { tc.fn(t, newStore(t)) })
	}
}

// blobKey returns the lowercase hex SHAKE256-512 key for content.
func blobKey(content []byte) string { return hex.EncodeToString(digest(string(content))) }

func testBlobEmptyList(t *testing.T, s storage.BlobStore) {
	infos, err := s.List(context.Background())
	if err != nil {
		t.Fatalf("List empty: %v", err)
	}
	if len(infos) != 0 {
		t.Fatalf("List empty = %d blobs, want 0", len(infos))
	}
}

func testBlobPutListGetDelete(t *testing.T, s storage.BlobStore) {
	ctx := context.Background()
	contents := map[string][]byte{
		blobKey([]byte("alpha")): []byte("alpha"),
		blobKey([]byte("beta")):  []byte("beta"),
		blobKey([]byte("gamma")): []byte("gamma"),
	}
	for key, content := range contents {
		if err := s.Put(ctx, key, content); err != nil {
			t.Fatalf("Put %s: %v", key, err)
		}
	}

	infos, err := s.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(infos) != len(contents) {
		t.Fatalf("List = %d blobs, want %d", len(infos), len(contents))
	}
	for _, info := range infos {
		content, ok := contents[info.Key]
		if !ok {
			t.Fatalf("List returned unexpected key %q", info.Key)
		}
		if info.Size != int64(len(content)) {
			t.Fatalf("List size for %s = %d, want %d", info.Key, info.Size, len(content))
		}
		if info.ModTime.IsZero() {
			t.Fatalf("List modtime for %s is zero", info.Key)
		}
		if info.ModTime.After(time.Now().Add(time.Minute)) {
			t.Fatalf("List modtime for %s = %v, want not in the future", info.Key, info.ModTime)
		}
	}

	// Delete one blob; it disappears from List and Get/Has report absence.
	var deleted string
	for key := range contents {
		deleted = key
		break
	}
	if err := s.Delete(ctx, deleted); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s.Get(ctx, deleted); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("Get deleted err = %v, want ErrNotFound", err)
	}
	if has, err := s.Has(ctx, deleted); err != nil || has {
		t.Fatalf("Has deleted = %v, %v; want false, nil", has, err)
	}
	infos, err = s.List(ctx)
	if err != nil {
		t.Fatalf("List after delete: %v", err)
	}
	if len(infos) != len(contents)-1 {
		t.Fatalf("List after delete = %d blobs, want %d", len(infos), len(contents)-1)
	}
	for _, info := range infos {
		if info.Key == deleted {
			t.Fatalf("deleted blob %s still listed", deleted)
		}
	}
}

func testBlobDeleteMissingOrInvalid(t *testing.T, s storage.BlobStore) {
	ctx := context.Background()
	if err := s.Delete(ctx, blobKey([]byte("never-stored"))); err != nil {
		t.Fatalf("Delete missing: %v", err)
	}
	for _, invalid := range []string{"", "zz", "not-a-digest", "../../etc/passwd"} {
		if err := s.Delete(ctx, invalid); err != nil {
			t.Fatalf("Delete(%q) = %v, want nil", invalid, err)
		}
	}

	key := blobKey([]byte("keep"))
	if err := s.Put(ctx, key, []byte("keep")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := s.Delete(ctx, "not-a-digest"); err != nil {
		t.Fatalf("Delete invalid: %v", err)
	}
	if has, err := s.Has(ctx, key); err != nil || !has {
		t.Fatalf("stored blob lost after invalid delete: has=%v err=%v", has, err)
	}
}
