// Package blobfs implements storage.BlobStore as a content-addressed store on
// the local filesystem. Objects live at <root>/shake256/<key[0:2]>/<key>.
package blobfs

import (
	"context"
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/icycodes/protobay/internal/storage"
)

// shake256Size is the SHAKE256 output length in bytes; keys are its lowercase hex.
const shake256Size = 64

var _ storage.BlobStore = (*Store)(nil)

// Store is a filesystem content-addressed blob store.
type Store struct {
	root string
}

// New returns a Store rooted at root, creating the directory if needed.
func New(root string) (*Store, error) {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, fmt.Errorf("blobfs: create root %s: %w", root, err)
	}
	return &Store{root: root}, nil
}

// validKey reports whether key is lowercase hex of a 64-byte digest.
func validKey(key string) bool {
	if len(key) != 2*shake256Size {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (s *Store) objectPath(key string) string {
	return filepath.Join(s.root, "shake256", key[:2], key)
}

// Put stores content under key after verifying key == hex(shake256(content)).
// Existing objects are left untouched. Writes go to a temp file in the target
// directory which is fsynced and renamed into place.
func (s *Store) Put(ctx context.Context, key string, content []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if hex.EncodeToString(sha3.SumSHAKE256(content, shake256Size)) != key {
		return storage.ErrDigestMismatch
	}
	path := s.objectPath(key)
	if _, err := os.Stat(path); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("blobfs: stat %s: %w", key, err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("blobfs: create dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-"+key+"-*")
	if err != nil {
		return fmt.Errorf("blobfs: create temp: %w", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("blobfs: write temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("blobfs: sync temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("blobfs: close temp: %w", err)
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return fmt.Errorf("blobfs: chmod temp: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("blobfs: rename: %w", err)
	}
	committed = true
	syncDir(dir)
	return nil
}

// syncDir makes the rename durable; errors are ignored because some
// platforms do not support fsync on directories.
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// Get returns the content stored under key, or storage.ErrNotFound.
func (s *Store) Get(ctx context.Context, key string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !validKey(key) {
		return nil, storage.ErrNotFound
	}
	data, err := os.ReadFile(s.objectPath(key))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, storage.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("blobfs: read %s: %w", key, err)
	}
	return data, nil
}

// List walks the content-addressed layout and returns every blob. Files that
// are not valid blob keys (interrupted-Put temp files) are skipped.
func (s *Store) List(ctx context.Context) ([]storage.BlobInfo, error) {
	var out []storage.BlobInfo
	err := filepath.WalkDir(filepath.Join(s.root, "shake256"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		key := d.Name()
		if !validKey(key) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil // raced with a concurrent delete
			}
			return err
		}
		out = append(out, storage.BlobInfo{Key: key, Size: info.Size(), ModTime: info.ModTime().UTC()})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("blobfs: list: %w", err)
	}
	return out, nil
}

// Delete removes the blob under key. A missing or invalid key is a no-op.
func (s *Store) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validKey(key) {
		return nil
	}
	if err := os.Remove(s.objectPath(key)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("blobfs: delete %s: %w", key, err)
	}
	return nil
}

// Has reports whether an object exists under key.
func (s *Store) Has(ctx context.Context, key string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !validKey(key) {
		return false, nil
	}
	_, err := os.Stat(s.objectPath(key))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("blobfs: stat %s: %w", key, err)
	}
	return true, nil
}

// Ping verifies the root directory exists and is writable.
func (s *Store) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := os.CreateTemp(s.root, ".ping-*")
	if err != nil {
		return fmt.Errorf("blobfs: root not writable: %w", err)
	}
	name := f.Name()
	_ = f.Close()
	if err := os.Remove(name); err != nil {
		return fmt.Errorf("blobfs: remove ping file: %w", err)
	}
	return nil
}
