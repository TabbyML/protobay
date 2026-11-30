package digest

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
)

const (
	fileTypeProto   = 1
	fileTypeDoc     = 2
	fileTypeLicense = 3
)

// ManifestEntry is a single path-to-digest pair in a canonical module manifest.
type ManifestEntry struct {
	Path   string
	Digest []byte
}

// ValidatePath checks that p obeys §4.1 path rules: non-empty, relative,
// '/'-separated, no leading '/', no '.' or '..' components, no '\', no
// control/newline characters, and already normalized (path.Clean(p) == p).
func ValidatePath(p string) error {
	if p == "" {
		return errors.New("digest: empty path")
	}
	if strings.HasPrefix(p, "/") {
		return fmt.Errorf("digest: path %q must be relative", p)
	}
	if strings.ContainsAny(p, "\\\x00\n\r") {
		return fmt.Errorf("digest: path %q contains invalid character", p)
	}
	if path.Clean(p) != p {
		return fmt.Errorf("digest: path %q is not normalized", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("digest: path %q contains invalid component %q", p, seg)
		}
	}
	return nil
}

// FileTypeForPath classifies a module file path into its storage/proto FileType
// integer (1 = proto, 2 = doc, 3 = license). Only *.proto files at any depth,
// LICENSE at the root, and buf.md / README.md / README.markdown at the root are
// accepted.
func FileTypeForPath(p string) (fileType int, ok bool) {
	if err := ValidatePath(p); err != nil {
		return 0, false
	}
	switch p {
	case "LICENSE":
		return fileTypeLicense, true
	case "buf.md", "README.md", "README.markdown":
		return fileTypeDoc, true
	}
	if strings.HasSuffix(p, ".proto") && path.Base(p) != ".proto" {
		return fileTypeProto, true
	}
	return 0, false
}

// Entries computes a Shake256 ManifestEntry for each file without mutating files.
func Entries(files []File) []ManifestEntry {
	entries := make([]ManifestEntry, len(files))
	for i, f := range files {
		entries[i] = ManifestEntry{
			Path:   f.Path,
			Digest: Shake256(f.Content),
		}
	}
	return entries
}

// Manifest encodes entries in canonical Buf manifest format: entries sorted
// byte-wise by Path, each formatted as "shake256:<hex>  <path>\n" (two spaces,
// trailing LF on every line). Returns an error if any path is invalid, any
// digest is not Size bytes, or duplicate paths exist. Does not mutate entries.
func Manifest(entries []ManifestEntry) ([]byte, error) {
	if len(entries) == 0 {
		return []byte{}, nil
	}

	sorted := make([]ManifestEntry, len(entries))
	for i, e := range entries {
		if err := ValidatePath(e.Path); err != nil {
			return nil, err
		}
		if len(e.Digest) != Size {
			return nil, fmt.Errorf("digest: entry %q has digest length %d, want %d", e.Path, len(e.Digest), Size)
		}
		sorted[i] = e
	}

	slices.SortFunc(sorted, func(a, b ManifestEntry) int {
		return cmp.Compare(a.Path, b.Path)
	})

	var buf bytes.Buffer
	for i, e := range sorted {
		if i > 0 && sorted[i-1].Path == e.Path {
			return nil, fmt.Errorf("digest: duplicate path %q", e.Path)
		}
		buf.WriteString("shake256:")
		buf.WriteString(hex.EncodeToString(e.Digest))
		buf.WriteString("  ")
		buf.WriteString(e.Path)
		buf.WriteByte('\n')
	}
	return buf.Bytes(), nil
}
