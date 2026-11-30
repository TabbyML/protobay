package sqlite

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/icycodes/protobuf-registry/internal/storage"
	"github.com/icycodes/protobuf-registry/internal/storage/storetest"
)

// TestMetadataStoreContract runs the shared MetadataStore contract suite
// against a fresh on-disk SQLite database per test.
func TestMetadataStoreContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T) storage.MetadataStore {
		s, err := Open(context.Background(), filepath.Join(t.TempDir(), "meta.db"))
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	})
}
