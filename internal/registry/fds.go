package registry

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/TabbyML/protobay/internal/compiler"
	"github.com/TabbyML/protobay/internal/digest"
	"github.com/TabbyML/protobay/internal/storage"
	"google.golang.org/protobuf/types/descriptorpb"
)

// FDSResourceRef identifies a module, label, or commit for GetFileDescriptorSet (§7.1).
// Set either ID or (Owner, Module) with an optional LabelName or Ref child.
type FDSResourceRef struct {
	ID        string
	Owner     string
	Module    string
	LabelName string
	Ref       string
}

type fdsCompiler interface {
	FileDescriptorSet(ctx context.Context, files, deps []digest.File, opts compiler.FDSOptions) (*descriptorpb.FileDescriptorSet, error)
}

// GetFileDescriptorSet resolves ref to a commit (enforcing read authorization),
// loads the commit's .proto files and all transitive dependency .proto files,
// and compiles them into a FileDescriptorSet.
func (s *Service) GetFileDescriptorSet(ctx context.Context, ref FDSResourceRef, opts compiler.FDSOptions) (*descriptorpb.FileDescriptorSet, storage.Commit, error) {
	if err := s.checkAnonymousRead(ctx); err != nil {
		return nil, storage.Commit{}, err
	}
	c, err := s.resolveCommitForFDS(ctx, ref)
	if err != nil {
		return nil, storage.Commit{}, err
	}

	files, err := s.loadCommitProtoFiles(ctx, c)
	if err != nil {
		return nil, storage.Commit{}, err
	}

	var depFiles []digest.File
	for _, d := range c.Deps {
		dc, err := s.meta.GetCommit(ctx, d.CommitID)
		if err != nil {
			return nil, storage.Commit{}, fmt.Errorf("dep commit %s: %w", d.CommitID, err)
		}
		dm, err := s.meta.GetModuleByID(ctx, dc.ModuleID)
		if err != nil {
			return nil, storage.Commit{}, fmt.Errorf("dep commit %s module: %w", d.CommitID, err)
		}
		if err := s.checkModuleReadNotFound(ctx, dm); err != nil {
			return nil, storage.Commit{}, fmt.Errorf("dep commit %s: %w", d.CommitID, err)
		}
		df, err := s.loadCommitProtoFiles(ctx, dc)
		if err != nil {
			return nil, storage.Commit{}, err
		}
		depFiles = append(depFiles, df...)
	}

	// T023: load cached external dependency .proto files from BlobStore (0 network calls).
	seenExt := make(map[externalCommitKey]struct{})
	var loadExtFiles func(reg, commitID string) error
	loadExtFiles = func(reg, commitID string) error {
		k := externalCommitKey{registry: normalizeRegistry(reg), commitID: commitID}
		if _, ok := seenExt[k]; ok {
			return nil
		}
		seenExt[k] = struct{}{}
		_, extFiles, transDeps, err := s.meta.GetExternalCommit(ctx, k.registry, k.commitID)
		if err != nil {
			return fmt.Errorf("external dep commit %s: %w", k, err)
		}
		for _, f := range extFiles {
			if f.Type != storage.FileTypeProto {
				continue
			}
			content, err := s.blobs.Get(ctx, hex.EncodeToString(f.Digest))
			if err != nil {
				return fmt.Errorf("external dep commit %s file %s: %w", k, f.Path, err)
			}
			depFiles = append(depFiles, digest.File{Path: f.Path, Content: content})
		}
		for _, td := range transDeps {
			if err := loadExtFiles(td.Registry, td.CommitID); err != nil {
				return err
			}
		}
		return nil
	}

	extDeps, err := s.meta.ListCommitExternalDeps(ctx, c.ID)
	if err != nil {
		return nil, storage.Commit{}, fmt.Errorf("commit %s external deps: %w", c.ID, err)
	}
	for _, ed := range extDeps {
		if err := loadExtFiles(ed.Registry, ed.CommitID); err != nil {
			return nil, storage.Commit{}, err
		}
	}

	comp, ok := s.opts.Compiler.(fdsCompiler)
	if !ok {
		comp = compiler.New()
	}
	fds, err := comp.FileDescriptorSet(ctx, files, depFiles, opts)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, storage.Commit{}, err
		}
		return nil, storage.Commit{}, fmt.Errorf("%w: compile commit %s: %v", ErrFailedPrecondition, c.ID, err)
	}
	return fds, c, nil
}

func (s *Service) loadCommitProtoFiles(ctx context.Context, c storage.Commit) ([]digest.File, error) {
	out := make([]digest.File, 0, len(c.Files))
	for _, f := range c.Files {
		if f.Type != storage.FileTypeProto {
			continue
		}
		content, err := s.blobs.Get(ctx, hex.EncodeToString(f.Digest))
		if err != nil {
			return nil, fmt.Errorf("commit %s file %s: %w", c.ID, f.Path, err)
		}
		out = append(out, digest.File{Path: f.Path, Content: content})
	}
	return out, nil
}

// resolveCommitForFDS resolves ref per architecture spec §7.1 and enforces read
// authorization on the resolved module.
func (s *Service) resolveCommitForFDS(ctx context.Context, ref FDSResourceRef) (storage.Commit, error) {
	switch {
	case ref.ID != "" && (ref.Owner != "" || ref.Module != "" || ref.LabelName != "" || ref.Ref != ""):
		return storage.Commit{}, invalidArgumentf("resource ref must set either id or name, not both")

	case ref.ID != "":
		if cid, err := NormalizeCommitID(ref.ID); err == nil {
			c, err := s.meta.GetCommit(ctx, cid)
			switch {
			case err == nil:
				m, err := s.meta.GetModuleByID(ctx, c.ModuleID)
				if err != nil {
					return storage.Commit{}, fmt.Errorf("commit %s module: %w", c.ID, err)
				}
				if err := s.checkModuleReadNotFound(ctx, m); err != nil {
					return storage.Commit{}, fmt.Errorf("resource %q: %w", ref.ID, err)
				}
				return c, nil
			case !errors.Is(err, storage.ErrNotFound):
				return storage.Commit{}, err
			}
		}

		l, err := s.meta.GetLabelByID(ctx, ref.ID)
		switch {
		case err == nil:
			m, err := s.meta.GetModuleByID(ctx, l.ModuleID)
			if err != nil {
				return storage.Commit{}, fmt.Errorf("label %s module: %w", l.ID, err)
			}
			if err := s.checkModuleReadNotFound(ctx, m); err != nil {
				return storage.Commit{}, fmt.Errorf("resource %q: %w", ref.ID, err)
			}
			c, err := s.meta.GetCommit(ctx, l.CommitID)
			if err != nil {
				return storage.Commit{}, fmt.Errorf("label %s commit: %w", l.ID, err)
			}
			return c, nil
		case !errors.Is(err, storage.ErrNotFound):
			return storage.Commit{}, err
		}

		m, err := s.meta.GetModuleByID(ctx, ref.ID)
		if err != nil {
			return storage.Commit{}, fmt.Errorf("resource %q: %w", ref.ID, err)
		}
		if err := s.checkModuleReadNotFound(ctx, m); err != nil {
			return storage.Commit{}, fmt.Errorf("resource %q: %w", ref.ID, err)
		}
		l, err = s.meta.GetLabelByName(ctx, m.ID, m.DefaultLabelName)
		if err != nil {
			return storage.Commit{}, fmt.Errorf("module %s default label %q: %w", m.ID, m.DefaultLabelName, err)
		}
		c, err := s.meta.GetCommit(ctx, l.CommitID)
		if err != nil {
			return storage.Commit{}, fmt.Errorf("module %s default label commit: %w", m.ID, err)
		}
		return c, nil

	case ref.Owner != "" && ref.Module != "":
		if ref.LabelName != "" && ref.Ref != "" {
			return storage.Commit{}, invalidArgumentf("resource ref name must set at most one of label_name or ref")
		}
		m, err := s.ResolveModuleRef(ctx, ModuleRefInput{Owner: ref.Owner, Module: ref.Module})
		if err != nil {
			return storage.Commit{}, err
		}
		if err := s.checkModuleReadNotFound(ctx, m); err != nil {
			return storage.Commit{}, fmt.Errorf("module %s/%s: %w", ref.Owner, ref.Module, err)
		}

		switch {
		case ref.LabelName != "":
			l, err := s.meta.GetLabelByName(ctx, m.ID, ref.LabelName)
			if err != nil {
				return storage.Commit{}, fmt.Errorf("label %s/%s:%s: %w", ref.Owner, ref.Module, ref.LabelName, err)
			}
			return s.meta.GetCommit(ctx, l.CommitID)

		case ref.Ref != "":
			if cid, err := NormalizeCommitID(ref.Ref); err == nil {
				c, err := s.meta.GetCommit(ctx, cid)
				switch {
				case err == nil && c.ModuleID == m.ID:
					return c, nil
				case err != nil && !errors.Is(err, storage.ErrNotFound):
					return storage.Commit{}, err
				}
			}
			l, err := s.meta.GetLabelByName(ctx, m.ID, ref.Ref)
			if err != nil {
				return storage.Commit{}, fmt.Errorf("resource %s/%s:%s: %w", ref.Owner, ref.Module, ref.Ref, err)
			}
			return s.meta.GetCommit(ctx, l.CommitID)

		default:
			l, err := s.meta.GetLabelByName(ctx, m.ID, m.DefaultLabelName)
			if err != nil {
				return storage.Commit{}, fmt.Errorf("module %s/%s default label %q: %w", ref.Owner, ref.Module, m.DefaultLabelName, err)
			}
			return s.meta.GetCommit(ctx, l.CommitID)
		}

	default:
		return storage.Commit{}, invalidArgumentf("resource ref requires an id or an owner and module name")
	}
}
