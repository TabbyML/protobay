package blobfs

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/icycodes/protobay/internal/storage"
	"github.com/icycodes/protobay/internal/storage/storetest"
)

func keyOf(content []byte) string {
	return hex.EncodeToString(sha3.SumSHAKE256(content, 64))
}

func newStore(t *testing.T) (*Store, string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "blobs")
	s, err := New(root)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s, root
}

func TestPutGetHasRoundTrip(t *testing.T) {
	ctx := context.Background()
	s, root := newStore(t)
	content := []byte("syntax = \"proto3\";\n")
	key := keyOf(content)

	if has, err := s.Has(ctx, key); err != nil || has {
		t.Fatalf("Has before Put = %v, %v; want false, nil", has, err)
	}
	if err := s.Put(ctx, key, content); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := s.Get(ctx, key)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("Get = %q, want %q", got, content)
	}
	if has, err := s.Has(ctx, key); err != nil || !has {
		t.Fatalf("Has after Put = %v, %v; want true, nil", has, err)
	}
	want := filepath.Join(root, "shake256", key[:2], key)
	if _, err := os.Stat(want); err != nil {
		t.Fatalf("object not at %s: %v", want, err)
	}
}

func TestPutEmptyContent(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	key := keyOf(nil)
	if err := s.Put(ctx, key, nil); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := s.Get(ctx, key)
	if err != nil || len(got) != 0 {
		t.Fatalf("Get = %q, %v; want empty, nil", got, err)
	}
}

func TestPutDigestMismatch(t *testing.T) {
	ctx := context.Background()
	s, root := newStore(t)
	key := keyOf([]byte("a"))
	if err := s.Put(ctx, key, []byte("b")); !errors.Is(err, storage.ErrDigestMismatch) {
		t.Fatalf("Put wrong key err = %v, want ErrDigestMismatch", err)
	}
	if err := s.Put(ctx, "not-hex", []byte("b")); !errors.Is(err, storage.ErrDigestMismatch) {
		t.Fatalf("Put invalid key err = %v, want ErrDigestMismatch", err)
	}
	if _, err := os.Stat(filepath.Join(root, "shake256", key[:2], key)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("mismatched object was written: %v", err)
	}
}

func TestPutIdempotent(t *testing.T) {
	ctx := context.Background()
	s, root := newStore(t)
	content := []byte("hello")
	key := keyOf(content)
	if err := s.Put(ctx, key, content); err != nil {
		t.Fatalf("Put: %v", err)
	}
	path := filepath.Join(root, "shake256", key[:2], key)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, key, content); err != nil {
		t.Fatalf("second Put: %v", err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("second Put replaced the existing object")
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("shard dir has %d entries, want 1 (no temp leftovers)", len(entries))
	}
}

func TestGetNotFound(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	if _, err := s.Get(ctx, keyOf([]byte("missing"))); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("Get missing err = %v, want ErrNotFound", err)
	}
	if _, err := s.Get(ctx, "../../etc/passwd"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("Get invalid key err = %v, want ErrNotFound", err)
	}
	if has, err := s.Has(ctx, "zz"); err != nil || has {
		t.Fatalf("Has invalid key = %v, %v; want false, nil", has, err)
	}
}

func TestConcurrentPutSameKey(t *testing.T) {
	ctx := context.Background()
	s, root := newStore(t)
	content := bytes.Repeat([]byte("concurrent"), 10000)
	key := keyOf(content)

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.Put(ctx, key, content); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Put: %v", err)
	}
	got, err := s.Get(ctx, key)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("Get after concurrent Put: err=%v equal=%v", err, bytes.Equal(got, content))
	}
	entries, err := os.ReadDir(filepath.Join(root, "shake256", key[:2]))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("shard dir has %d entries, want 1", len(entries))
	}
}

func TestConcurrentPutDistinctKeys(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			content := []byte(fmt.Sprintf("blob-%d", i))
			if err := s.Put(ctx, keyOf(content), content); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("Put: %v", err)
	}
	for i := 0; i < 32; i++ {
		content := []byte(fmt.Sprintf("blob-%d", i))
		got, err := s.Get(ctx, keyOf(content))
		if err != nil || !bytes.Equal(got, content) {
			t.Fatalf("Get blob-%d: %v", i, err)
		}
	}
}

func TestPing(t *testing.T) {
	ctx := context.Background()
	s, root := newStore(t)
	if err := s.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if err := os.RemoveAll(root); err != nil {
		t.Fatal(err)
	}
	if err := s.Ping(ctx); err == nil {
		t.Fatal("Ping on removed root succeeded, want error")
	}
}

// TestBlobStoreContract runs the shared storage.BlobStore suite (List/Delete).
func TestBlobStoreContract(t *testing.T) {
	storetest.RunBlob(t, func(t *testing.T) storage.BlobStore {
		s, _ := newStore(t)
		return s
	})
}
