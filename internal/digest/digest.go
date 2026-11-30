// Package digest implements Buf-compatible SHAKE256 digests, canonical
// manifests, and B4/B5 module digest computation (architecture spec §3.2, §4).
package digest

import (
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Size is the SHAKE256 digest length in bytes (512 bits / 128 lowercase hex chars).
const Size = 64

// Type identifies a Buf module digest scheme.
type Type int

const (
	// TypeB4 is the legacy manifest-only digest ("shake256:<hex>").
	TypeB4 Type = 1
	// TypeB5 is the v1 digest over files + transitive dep B5 digests ("b5:<hex>").
	TypeB5 Type = 2
)

// File pairs a normalized module-relative path with its raw file bytes.
type File struct {
	Path    string
	Content []byte
}

// Shake256 returns the 64-byte SHAKE256 XOF output for content.
func Shake256(content []byte) []byte {
	return sha3.SumSHAKE256(content, Size)
}

// FilesDigest computes Shake256(Manifest(Entries(files))).
func FilesDigest(files []File) ([]byte, error) {
	m, err := Manifest(Entries(files))
	if err != nil {
		return nil, err
	}
	return Shake256(m), nil
}

// B5 computes the B5 module digest over files and all transitive dependency B5 digests.
//
// Format (§4.3):
//
//	filesDigest = "shake256:" + hex(FilesDigest(files))
//	deps        = sorted(["b5:" + hex(d) for d in depB5])  // no dedup
//	content     = strings.Join([filesDigest] + deps, "\n") // no trailing newline
//	B5          = Shake256(content)
func B5(files []File, depB5 [][]byte) ([]byte, error) {
	fd, err := FilesDigest(files)
	if err != nil {
		return nil, err
	}
	fdStr := String(TypeB4, fd)
	if len(depB5) == 0 {
		return Shake256([]byte(fdStr)), nil
	}

	deps := make([]string, len(depB5))
	for i, d := range depB5 {
		if len(d) != Size {
			return nil, fmt.Errorf("digest: dep %d has length %d, want %d", i, len(d), Size)
		}
		deps[i] = String(TypeB5, d)
	}
	slices.Sort(deps)

	var b strings.Builder
	// Preallocate: filesDigest line + each "\n" + "b5:" + 128 hex chars.
	b.Grow(len(fdStr) + len(deps)*(1+3+Size*2))
	b.WriteString(fdStr)
	for _, dep := range deps {
		b.WriteByte('\n')
		b.WriteString(dep)
	}
	return Shake256([]byte(b.String())), nil
}

// B4 computes the legacy B4 digest: Shake256(manifest(files ∪ {buf.yaml?, buf.lock?})).
// When non-nil, v1BufYAML and v1BufLock are included under the exact manifest paths
// "buf.yaml" and "buf.lock" respectively. B4 does not incorporate dependency digests.
func B4(files []File, v1BufYAML, v1BufLock *File) ([]byte, error) {
	extra := 0
	if v1BufYAML != nil {
		extra++
	}
	if v1BufLock != nil {
		extra++
	}
	combined := make([]File, 0, len(files)+extra)
	combined = append(combined, files...)
	if v1BufYAML != nil {
		combined = append(combined, File{Path: "buf.yaml", Content: v1BufYAML.Content})
	}
	if v1BufLock != nil {
		combined = append(combined, File{Path: "buf.lock", Content: v1BufLock.Content})
	}
	return FilesDigest(combined)
}

// String formats a digest as "b5:<hex>" (TypeB5) or "shake256:<hex>" (TypeB4).
// Returns "" for an unrecognized Type.
func String(t Type, value []byte) string {
	switch t {
	case TypeB4:
		return "shake256:" + hex.EncodeToString(value)
	case TypeB5:
		return "b5:" + hex.EncodeToString(value)
	default:
		return ""
	}
}

// Parse parses a formatted digest string ("b5:<128 lowercase hex>" or
// "shake256:<128 lowercase hex>"). Uppercase hex, wrong lengths, and unknown
// prefixes are rejected.
func Parse(s string) (Type, []byte, error) {
	prefix, hexVal, ok := strings.Cut(s, ":")
	if !ok {
		return 0, nil, errors.New("digest: missing type prefix")
	}

	var t Type
	switch prefix {
	case "b5":
		t = TypeB5
	case "shake256":
		t = TypeB4
	default:
		return 0, nil, fmt.Errorf("digest: unsupported prefix %q", prefix)
	}

	if len(hexVal) != Size*2 {
		return 0, nil, fmt.Errorf("digest: invalid hex length %d, want %d", len(hexVal), Size*2)
	}
	for i := range len(hexVal) {
		c := hexVal[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return 0, nil, fmt.Errorf("digest: invalid lowercase hex character %q at offset %d", c, i)
		}
	}

	val, err := hex.DecodeString(hexVal)
	if err != nil {
		return 0, nil, fmt.Errorf("digest: decode hex: %w", err)
	}
	return t, val, nil
}
