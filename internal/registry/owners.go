package registry

import (
	"context"
	"fmt"
	"regexp"

	"github.com/icycodes/protobuf-registry/internal/auth"
	"github.com/icycodes/protobuf-registry/internal/storage"
)

var (
	ownerNamePattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,47}$`)
	moduleNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,99}$`)
)

// validateOwnerName checks a new user/organization name against the owner name
// pattern and the reserved-name list.
func validateOwnerName(name string) error {
	if !ownerNamePattern.MatchString(name) {
		return invalidArgumentf("invalid owner name %q: must match %s", name, ownerNamePattern)
	}
	if auth.IsReservedOwnerName(name) {
		return invalidArgumentf("owner name %q is reserved", name)
	}
	return nil
}

// OwnerRefInput identifies an owner by ID or by name. Exactly one must be set.
type OwnerRefInput struct {
	ID   string
	Name string
}

// ResolveOwnerRef looks up the owner identified by ref (no authorization).
func (s *Service) ResolveOwnerRef(ctx context.Context, ref OwnerRefInput) (storage.Owner, error) {
	switch {
	case ref.ID != "" && ref.Name != "":
		return storage.Owner{}, invalidArgumentf("owner ref must set either id or name, not both")
	case ref.ID != "":
		o, err := s.meta.GetOwnerByID(ctx, ref.ID)
		if err != nil {
			return storage.Owner{}, fmt.Errorf("owner %q: %w", ref.ID, err)
		}
		return o, nil
	case ref.Name != "":
		o, err := s.meta.GetOwnerByName(ctx, ref.Name)
		if err != nil {
			return storage.Owner{}, fmt.Errorf("owner %q: %w", ref.Name, err)
		}
		return o, nil
	default:
		return storage.Owner{}, invalidArgumentf("owner ref requires an id or a name")
	}
}

// GetOwners returns the owners identified by refs, in request order.
func (s *Service) GetOwners(ctx context.Context, refs []OwnerRefInput) ([]storage.Owner, error) {
	if err := s.checkAnonymousRead(ctx); err != nil {
		return nil, err
	}
	if len(refs) == 0 {
		return nil, invalidArgumentf("at least one owner ref is required")
	}
	out := make([]storage.Owner, 0, len(refs))
	for _, ref := range refs {
		o, err := s.ResolveOwnerRef(ctx, ref)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, nil
}
