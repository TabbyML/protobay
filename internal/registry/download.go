package registry

import (
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/TabbyML/protobay/internal/digest"
	"github.com/TabbyML/protobay/internal/storage"
)

// DownloadInput selects the files of one resource to download.
type DownloadInput struct {
	Resource  ResourceRefInput
	FileTypes []storage.FileType // empty = all types
	// Paths are exact file paths or directory prefixes; empty = all files. A path
	// matching no file (after FileTypes filtering) is NotFound unless PathsAllowNotExist.
	Paths              []string
	PathsAllowNotExist bool
}

// DownloadContent is the content of one downloaded commit.
type DownloadContent struct {
	Commit storage.Commit
	Files  []digest.File // sorted by path
	// V1BufYAML and V1BufLock are the synthesized v1 files (§4.4); V1BufLock is nil without deps.
	V1BufYAML []byte
	V1BufLock []byte
}

// Download resolves each input to a commit and returns its filtered files (§7.3).
func (s *Service) Download(ctx context.Context, inputs []DownloadInput) ([]DownloadContent, error) {
	if err := s.checkAnonymousRead(ctx); err != nil {
		return nil, err
	}
	if len(inputs) == 0 {
		return nil, invalidArgumentf("at least one value is required")
	}
	out := make([]DownloadContent, 0, len(inputs))
	for _, in := range inputs {
		for _, ft := range in.FileTypes {
			if ft != storage.FileTypeProto && ft != storage.FileTypeDoc && ft != storage.FileTypeLicense {
				return nil, invalidArgumentf("invalid file type %d", ft)
			}
		}
		for _, p := range in.Paths {
			if err := digest.ValidatePath(p); err != nil {
				return nil, invalidArgumentf("invalid path %q", p)
			}
		}
		c, err := s.ResolveCommit(ctx, in.Resource)
		if err != nil {
			return nil, err
		}
		selected, err := selectCommitFiles(c, in)
		if err != nil {
			return nil, err
		}
		content := DownloadContent{Commit: c, Files: make([]digest.File, 0, len(selected))}
		for _, f := range selected {
			b, err := s.blobs.Get(ctx, hex.EncodeToString(f.Digest))
			if err != nil {
				return nil, fmt.Errorf("commit %s file %s: %w", c.ID, f.Path, err)
			}
			content.Files = append(content.Files, digest.File{Path: f.Path, Content: b})
		}
		if content.V1BufYAML, err = s.blobs.Get(ctx, hex.EncodeToString(c.V1BufYAMLDigest)); err != nil {
			return nil, fmt.Errorf("commit %s buf.yaml: %w", c.ID, err)
		}
		if c.V1BufLockDigest != nil {
			if content.V1BufLock, err = s.blobs.Get(ctx, hex.EncodeToString(c.V1BufLockDigest)); err != nil {
				return nil, fmt.Errorf("commit %s buf.lock: %w", c.ID, err)
			}
		}
		out = append(out, content)
	}
	return out, nil
}

// selectCommitFiles applies the file type and path filters to c's files (already sorted by path).
func selectCommitFiles(c storage.Commit, in DownloadInput) ([]storage.CommitFile, error) {
	var out []storage.CommitFile
	matched := make([]bool, len(in.Paths))
	for _, f := range c.Files {
		if len(in.FileTypes) > 0 && !slices.Contains(in.FileTypes, f.Type) {
			continue
		}
		if len(in.Paths) == 0 {
			out = append(out, f)
			continue
		}
		hit := false
		for i, p := range in.Paths {
			if f.Path == p || strings.HasPrefix(f.Path, p+"/") {
				matched[i] = true
				hit = true
			}
		}
		if hit {
			out = append(out, f)
		}
	}
	if !in.PathsAllowNotExist {
		for i, ok := range matched {
			if !ok {
				return nil, fmt.Errorf("path %q in commit %s: %w", in.Paths[i], c.ID, storage.ErrNotFound)
			}
		}
	}
	return out, nil
}
