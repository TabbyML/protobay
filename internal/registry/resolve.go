package registry

import (
	"context"
	"errors"
	"fmt"

	"github.com/TabbyML/protobay/internal/storage"
)

// ResourceRefInput identifies a module, label or commit (buf.registry.module ResourceRef).
// Exactly one of ID or (Owner, Module) must be set; with a name, at most one of
// LabelName or Ref may be set (neither = the module itself).
type ResourceRefInput struct {
	ID        string
	Owner     string
	Module    string
	LabelName string
	Ref       string // commit id (dashed or dashless, any case) or label name
}

// String renders the reference for error messages.
func (r ResourceRefInput) String() string {
	switch {
	case r.ID != "":
		return r.ID
	case r.LabelName != "":
		return r.Owner + "/" + r.Module + ":" + r.LabelName
	case r.Ref != "":
		return r.Owner + "/" + r.Module + ":" + r.Ref
	default:
		return r.Owner + "/" + r.Module
	}
}

// ResourceKind is the type of entity a ResourceRefInput resolved to.
type ResourceKind int

const (
	ResourceKindModule ResourceKind = 1
	ResourceKindLabel  ResourceKind = 2
	ResourceKindCommit ResourceKind = 3
)

// Resource is a resolved ResourceRefInput. Module is always set; Label is set
// for ResourceKindLabel and Commit (with Files and Deps) for ResourceKindCommit.
type Resource struct {
	Kind   ResourceKind
	Module storage.Module
	Label  storage.Label
	Commit storage.Commit
}

// ResolveResource resolves ref per §7.1 and checks that the caller may read the
// resource's module.
func (s *Service) ResolveResource(ctx context.Context, ref ResourceRefInput) (Resource, error) {
	if err := s.checkAnonymousRead(ctx); err != nil {
		return Resource{}, err
	}
	var (
		res Resource
		err error
	)
	switch {
	case ref.ID != "" && (ref.Owner != "" || ref.Module != "" || ref.LabelName != "" || ref.Ref != ""):
		return Resource{}, invalidArgumentf("resource ref must set either id or name, not both")
	case ref.ID != "":
		res, err = s.resolveResourceByID(ctx, ref.ID)
		if err != nil {
			return Resource{}, err
		}
		if err := s.checkModuleReadNotFound(ctx, res.Module); err != nil {
			return Resource{}, fmt.Errorf("resource %q: %w", ref.ID, err)
		}
		return res, nil
	case ref.Owner != "" && ref.Module != "":
		return s.resolveResourceByName(ctx, ref)
	default:
		return Resource{}, invalidArgumentf("resource ref requires an id or an owner and module name")
	}
}

// resolveResourceByID tries commit, then label, then module IDs (§7.1). No authorization.
func (s *Service) resolveResourceByID(ctx context.Context, rawID string) (Resource, error) {
	id := rawID
	if normalized, err := NormalizeCommitID(rawID); err == nil {
		id = normalized
	}
	c, err := s.meta.GetCommit(ctx, id)
	switch {
	case err == nil:
		m, err := s.meta.GetModuleByID(ctx, c.ModuleID)
		if err != nil {
			return Resource{}, fmt.Errorf("commit %s module: %w", c.ID, err)
		}
		return Resource{Kind: ResourceKindCommit, Module: m, Commit: c}, nil
	case !errors.Is(err, storage.ErrNotFound):
		return Resource{}, err
	}
	l, err := s.meta.GetLabelByID(ctx, id)
	switch {
	case err == nil:
		m, err := s.meta.GetModuleByID(ctx, l.ModuleID)
		if err != nil {
			return Resource{}, fmt.Errorf("label %s module: %w", l.ID, err)
		}
		return Resource{Kind: ResourceKindLabel, Module: m, Label: l}, nil
	case !errors.Is(err, storage.ErrNotFound):
		return Resource{}, err
	}
	m, err := s.meta.GetModuleByID(ctx, id)
	if err != nil {
		return Resource{}, fmt.Errorf("resource %q: %w", rawID, err)
	}
	return Resource{Kind: ResourceKindModule, Module: m}, nil
}

// resolveResourceByName resolves owner/module[:label|:ref], checking read access
// before resolving the child so private modules never reveal their labels.
func (s *Service) resolveResourceByName(ctx context.Context, ref ResourceRefInput) (Resource, error) {
	if ref.LabelName != "" && ref.Ref != "" {
		return Resource{}, invalidArgumentf("resource ref must set at most one of label_name or ref")
	}
	modRef := ModuleRefInput{Owner: ref.Owner, Module: ref.Module}
	m, err := s.ResolveModuleRef(ctx, modRef)
	if err != nil {
		return Resource{}, err
	}
	if err := s.checkModuleReadNotFound(ctx, m); err != nil {
		return Resource{}, moduleRefError(modRef, err)
	}
	switch {
	case ref.LabelName != "":
		l, err := s.meta.GetLabelByName(ctx, m.ID, ref.LabelName)
		if err != nil {
			return Resource{}, fmt.Errorf("label %s: %w", ref, err)
		}
		return Resource{Kind: ResourceKindLabel, Module: m, Label: l}, nil
	case ref.Ref != "":
		if id, err := NormalizeCommitID(ref.Ref); err == nil {
			c, err := s.meta.GetCommit(ctx, id)
			switch {
			case err == nil && c.ModuleID == m.ID:
				return Resource{Kind: ResourceKindCommit, Module: m, Commit: c}, nil
			case err != nil && !errors.Is(err, storage.ErrNotFound):
				return Resource{}, err
			}
		}
		l, err := s.meta.GetLabelByName(ctx, m.ID, ref.Ref)
		if err != nil {
			return Resource{}, fmt.Errorf("ref %s: %w", ref, err)
		}
		return Resource{Kind: ResourceKindLabel, Module: m, Label: l}, nil
	default:
		return Resource{Kind: ResourceKindModule, Module: m}, nil
	}
}

// ResolveCommit resolves ref and returns its commit (with Files and Deps): a
// module resolves to the commit of its default label, a label to its commit.
func (s *Service) ResolveCommit(ctx context.Context, ref ResourceRefInput) (storage.Commit, error) {
	res, err := s.ResolveResource(ctx, ref)
	if err != nil {
		return storage.Commit{}, err
	}
	return s.resourceCommit(ctx, res)
}

// resourceCommit returns the commit a resolved resource points at.
func (s *Service) resourceCommit(ctx context.Context, res Resource) (storage.Commit, error) {
	switch res.Kind {
	case ResourceKindCommit:
		return res.Commit, nil
	case ResourceKindLabel:
		c, err := s.meta.GetCommit(ctx, res.Label.CommitID)
		if err != nil {
			return storage.Commit{}, fmt.Errorf("commit of label %q: %w", res.Label.Name, err)
		}
		return c, nil
	default:
		l, err := s.meta.GetLabelByName(ctx, res.Module.ID, res.Module.DefaultLabelName)
		if err != nil {
			return storage.Commit{}, fmt.Errorf("module %s default label %q: %w", res.Module.Name, res.Module.DefaultLabelName, err)
		}
		c, err := s.meta.GetCommit(ctx, l.CommitID)
		if err != nil {
			return storage.Commit{}, fmt.Errorf("commit of label %q: %w", l.Name, err)
		}
		return c, nil
	}
}

// GetResources resolves each ref (ResourceService.GetResources) in request order.
func (s *Service) GetResources(ctx context.Context, refs []ResourceRefInput) ([]Resource, error) {
	if err := s.checkAnonymousRead(ctx); err != nil {
		return nil, err
	}
	if len(refs) == 0 {
		return nil, invalidArgumentf("at least one resource ref is required")
	}
	out := make([]Resource, 0, len(refs))
	for _, ref := range refs {
		res, err := s.ResolveResource(ctx, ref)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}
