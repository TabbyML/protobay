package registry

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/TabbyML/protobay/internal/audit"
	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/storage"
)

const defaultLabelName = "main"

// CreateModuleInput describes one module to create.
type CreateModuleInput struct {
	Owner            OwnerRefInput
	Name             string
	Visibility       storage.Visibility // 0 = private
	Description      string
	URL              string
	DefaultLabelName string // "" = "main"
}

// UpdateModuleInput describes the fields to change on one module; nil fields are left unchanged.
type UpdateModuleInput struct {
	Module           ModuleRefInput
	Visibility       *storage.Visibility
	State            *storage.ModuleState
	Description      *string
	URL              *string
	DefaultLabelName *string
}

// ListModulesInput filters and pages ListModules.
type ListModulesInput struct {
	Owners []OwnerRefInput // at most one owner; empty = all owners
	Page   storage.Page
	Desc   bool // order by create_time descending
}

// CreateModules creates all modules atomically and returns them in request order.
//
// Owners are resolved per §6: an existing owner requires the caller to be that
// user or an admin; a missing owner name is auto-created as an organization
// when the caller is an admin and is PermissionDenied otherwise.
func (s *Service) CreateModules(ctx context.Context, inputs []CreateModuleInput) ([]storage.Module, error) {
	p := auth.FromContext(ctx)
	logFail := func(err error) ([]storage.Module, error) {
		targets := make([]string, 0, len(inputs))
		for _, in := range inputs {
			targets = append(targets, ownerRefTarget(in.Owner)+"/"+in.Name)
		}
		audit.Log(ctx, s.logger(), audit.Event{
			Actor:   auditActor(p),
			Action:  "module.create",
			Target:  "module:" + strings.Join(targets, ","),
			Outcome: auditErrorOutcome(err),
			Attrs:   []slog.Attr{slog.String("error", err.Error())},
		})
		return nil, err
	}
	if !p.Authenticated() {
		return logFail(ErrUnauthenticated)
	}
	if p.TokenScope == storage.TokenScopeRead {
		return logFail(ErrPermissionDenied)
	}
	if err := s.checkWriteRate(p); err != nil {
		return logFail(err)
	}
	if len(inputs) == 0 {
		return logFail(invalidArgumentf("at least one module is required"))
	}
	for _, in := range inputs {
		if !moduleNamePattern.MatchString(in.Name) {
			return logFail(invalidArgumentf("invalid module name %q: must match %s", in.Name, moduleNamePattern))
		}
		if in.Visibility != 0 && in.Visibility != storage.VisibilityPublic && in.Visibility != storage.VisibilityPrivate {
			return logFail(invalidArgumentf("invalid visibility %d", in.Visibility))
		}
		if err := validateHTTPURL(in.URL); err != nil {
			return logFail(err)
		}
		if s.opts.RestrictPublicToAdmins && (!p.Admin || p.TokenScope == storage.TokenScopeRead) && in.Visibility == storage.VisibilityPublic {
			return logFail(fmt.Errorf("%w: creating public modules requires admin privileges", auth.ErrPermissionDenied))
		}
	}

	now := s.timestamp()
	out := make([]storage.Module, 0, len(inputs))
	var createdOwners []storage.Owner
	err := s.meta.WithTx(ctx, func(tx storage.MetadataStore) error {
		out = out[:0]
		owners := make([]storage.Owner, len(inputs))
		var userOrder []string
		newByUser := make(map[string]int)
		for i, in := range inputs {
			owner, err := ownerForCreate(ctx, tx, p, in.Owner, now)
			if err != nil {
				return err
			}
			owners[i] = owner
			if owner.Kind == storage.OwnerKindUser {
				if _, seen := newByUser[owner.ID]; !seen {
					userOrder = append(userOrder, owner.ID)
				}
				newByUser[owner.ID]++
			}
		}
		// T026: enforce per-user module count quota atomically inside the write
		// transaction before inserting any module rows.
		if maxMods := s.opts.Quotas.MaxModulesPerUser; maxMods > 0 {
			for _, ownerID := range userOrder {
				existing, err := tx.CountModulesByOwner(ctx, ownerID)
				if err != nil {
					return fmt.Errorf("count modules for owner %s: %w", ownerID, err)
				}
				adding := newByUser[ownerID]
				if existing+adding > maxMods {
					return &QuotaExceededError{
						Resource: "modules",
						Current:  int64(existing),
						Delta:    int64(adding),
						Limit:    int64(maxMods),
					}
				}
			}
		}
		for i, in := range inputs {
			owner := owners[i]
			m := storage.Module{
				ID:               storage.NewID(),
				OwnerID:          owner.ID,
				Name:             in.Name,
				Visibility:       in.Visibility,
				State:            storage.ModuleStateActive,
				Description:      in.Description,
				URL:              in.URL,
				DefaultLabelName: in.DefaultLabelName,
				CreateTime:       now,
				UpdateTime:       now,
			}
			if m.Visibility == 0 {
				m.Visibility = storage.VisibilityPrivate
			}
			if m.DefaultLabelName == "" {
				m.DefaultLabelName = defaultLabelName
			}
			if err := tx.CreateModule(ctx, m); err != nil {
				return fmt.Errorf("module %s/%s: %w", owner.Name, in.Name, err)
			}
			out = append(out, m)
		}
		createdOwners = owners
		return nil
	})
	if err != nil {
		return logFail(err)
	}
	for i, m := range out {
		audit.Log(ctx, s.logger(), audit.Event{
			Actor:   auditActor(p),
			Action:  "module.create",
			Target:  "module:" + createdOwners[i].Name + "/" + m.Name,
			Outcome: audit.OutcomeSuccess,
			Attrs: []slog.Attr{
				slog.String("module_id", m.ID),
				slog.String("visibility", visibilityName(m.Visibility)),
			},
		})
	}
	return out, nil
}

// ownerForCreate resolves the owner a module is created under and enforces write access.
func ownerForCreate(ctx context.Context, tx storage.MetadataStore, p auth.Principal, ref OwnerRefInput, now time.Time) (storage.Owner, error) {
	var (
		owner storage.Owner
		err   error
	)
	switch {
	case ref.ID != "" && ref.Name != "":
		return storage.Owner{}, invalidArgumentf("owner ref must set either id or name, not both")
	case ref.ID != "":
		owner, err = tx.GetOwnerByID(ctx, ref.ID)
	case ref.Name != "":
		owner, err = tx.GetOwnerByName(ctx, ref.Name)
	default:
		return storage.Owner{}, invalidArgumentf("owner ref requires an id or a name")
	}
	switch {
	case err == nil:
		role, err := orgRoleOf(ctx, tx, p, owner.ID)
		if err != nil {
			return storage.Owner{}, err
		}
		if err := auth.CanCreateModuleUnder(p, owner, role); err != nil {
			return storage.Owner{}, fmt.Errorf("create module under owner %q: %w", owner.Name, err)
		}
		return owner, nil
	case errors.Is(err, storage.ErrNotFound) && ref.Name != "":
		if err := auth.CanAdminWrite(p, ""); err != nil {
			return storage.Owner{}, fmt.Errorf("create module under owner %q: %w", ref.Name, err)
		}
		if err := validateOwnerName(ref.Name); err != nil {
			return storage.Owner{}, err
		}
		owner = storage.Owner{
			ID:         storage.NewID(),
			Name:       ref.Name,
			Kind:       storage.OwnerKindOrganization,
			CreateTime: now,
			UpdateTime: now,
		}
		if err := tx.CreateOwner(ctx, owner); err != nil {
			return storage.Owner{}, fmt.Errorf("create organization %q: %w", ref.Name, err)
		}
		return owner, nil
	default:
		return storage.Owner{}, fmt.Errorf("owner: %w", err)
	}
}

// GetModules returns the modules identified by refs in request order, enforcing read access.
func (s *Service) GetModules(ctx context.Context, refs []ModuleRefInput) ([]storage.Module, error) {
	if err := s.checkAnonymousRead(ctx); err != nil {
		return nil, err
	}
	if len(refs) == 0 {
		return nil, invalidArgumentf("at least one module ref is required")
	}
	out := make([]storage.Module, 0, len(refs))
	for _, ref := range refs {
		m, err := s.ResolveModuleRef(ctx, ref)
		if err != nil {
			return nil, err
		}
		if err := s.checkModuleReadNotFound(ctx, m); err != nil {
			return nil, moduleRefError(ref, err)
		}
		out = append(out, m)
	}
	return out, nil
}

// ListModules pages modules ordered by create_time, omitting modules the caller cannot read.
// Pages may therefore contain fewer than Page.Size modules.
func (s *Service) ListModules(ctx context.Context, in ListModulesInput) ([]storage.Module, string, error) {
	if err := s.checkAnonymousRead(ctx); err != nil {
		return nil, "", err
	}
	if len(in.Owners) > 1 {
		return nil, "", invalidArgumentf("at most one owner ref is supported")
	}
	if err := validatePageToken(in.Page.Token); err != nil {
		return nil, "", err
	}
	q := storage.ListModulesQuery{Page: in.Page, Desc: in.Desc}
	if len(in.Owners) == 1 {
		owner, err := s.ResolveOwnerRef(ctx, in.Owners[0])
		if err != nil {
			return nil, "", err
		}
		q.OwnerID = owner.ID
	}
	mods, next, err := s.meta.ListModules(ctx, q)
	if err != nil {
		return nil, "", err
	}
	p := auth.FromContext(ctx)
	roles := map[string]storage.OrgRole{}
	if p.Authenticated() {
		memberships, err := s.meta.ListUserOrgMemberships(ctx, p.UserID)
		if err != nil {
			return nil, "", err
		}
		for _, mem := range memberships {
			roles[mem.OrgID] = mem.Role
		}
	}
	visible := make([]storage.Module, 0, len(mods))
	for _, m := range mods {
		if auth.CanReadModule(p, m, roles[m.OwnerID], s.opts.AllowAnonymousRead) == nil {
			visible = append(visible, m)
		}
	}
	return visible, next, nil
}

// UpdateModules applies all updates atomically and returns the updated modules in request order.
func (s *Service) UpdateModules(ctx context.Context, inputs []UpdateModuleInput) ([]storage.Module, error) {
	p := auth.FromContext(ctx)
	logFail := func(err error) ([]storage.Module, error) {
		targets := make([]string, 0, len(inputs))
		for _, in := range inputs {
			targets = append(targets, in.Module.String())
		}
		audit.Log(ctx, s.logger(), audit.Event{
			Actor:   auditActor(p),
			Action:  "module.update",
			Target:  "module:" + strings.Join(targets, ","),
			Outcome: auditErrorOutcome(err),
			Attrs:   []slog.Attr{slog.String("error", err.Error())},
		})
		return nil, err
	}
	if !p.Authenticated() {
		return logFail(ErrUnauthenticated)
	}
	if p.TokenScope == storage.TokenScopeRead {
		return logFail(ErrPermissionDenied)
	}
	if err := s.checkWriteRate(p); err != nil {
		return logFail(err)
	}
	if len(inputs) == 0 {
		return logFail(invalidArgumentf("at least one module is required"))
	}
	type updatedAudit struct {
		target string
		modID  string
		oldVis storage.Visibility
		newVis storage.Visibility
	}
	now := s.timestamp()
	out := make([]storage.Module, 0, len(inputs))
	audits := make([]updatedAudit, 0, len(inputs))
	err := s.meta.WithTx(ctx, func(tx storage.MetadataStore) error {
		out = out[:0]
		audits = audits[:0]
		for _, in := range inputs {
			m, err := resolveModuleRef(ctx, tx, in.Module)
			if err != nil {
				return err
			}
			if err := checkModuleWrite(ctx, tx, m); err != nil {
				return fmt.Errorf("module %s: %w", in.Module, err)
			}
			oldVis := m.Visibility
			if in.Visibility != nil {
				if *in.Visibility != storage.VisibilityPublic && *in.Visibility != storage.VisibilityPrivate {
					return invalidArgumentf("invalid visibility %d", *in.Visibility)
				}
				if s.opts.RestrictPublicToAdmins && auth.CanAdminWrite(p, m.OwnerID) != nil && *in.Visibility == storage.VisibilityPublic {
					return fmt.Errorf("%w: publishing a module as public requires admin privileges", auth.ErrPermissionDenied)
				}
				m.Visibility = *in.Visibility
			}
			if in.State != nil {
				if *in.State != storage.ModuleStateActive && *in.State != storage.ModuleStateDeprecated {
					return invalidArgumentf("invalid module state %d", *in.State)
				}
				m.State = *in.State
			}
			if in.Description != nil {
				m.Description = *in.Description
			}
			if in.URL != nil {
				if err := validateHTTPURL(*in.URL); err != nil {
					return err
				}
				m.URL = *in.URL
			}
			if in.DefaultLabelName != nil {
				if *in.DefaultLabelName == "" {
					return invalidArgumentf("default label name must not be empty")
				}
				m.DefaultLabelName = *in.DefaultLabelName
			}
			m.UpdateTime = now
			if err := tx.UpdateModule(ctx, m); err != nil {
				return fmt.Errorf("module %s: %w", in.Module, err)
			}
			ownerName := ownerNameOrID(ctx, tx, in.Module.Owner, m.OwnerID)
			audits = append(audits, updatedAudit{
				target: "module:" + ownerName + "/" + m.Name,
				modID:  m.ID,
				oldVis: oldVis,
				newVis: m.Visibility,
			})
			out = append(out, m)
		}
		return nil
	})
	if err != nil {
		return logFail(err)
	}
	for _, a := range audits {
		attrs := []slog.Attr{
			slog.String("module_id", a.modID),
			slog.String("visibility", visibilityName(a.newVis)),
		}
		if a.oldVis != a.newVis {
			attrs = append(attrs,
				slog.Bool("visibility_changed", true),
				slog.String("visibility_from", visibilityName(a.oldVis)),
				slog.String("visibility_to", visibilityName(a.newVis)),
			)
		}
		audit.Log(ctx, s.logger(), audit.Event{
			Actor:   auditActor(p),
			Action:  "module.update",
			Target:  a.target,
			Outcome: audit.OutcomeSuccess,
			Attrs:   attrs,
		})
	}
	return out, nil
}

// DeleteModules deletes all modules atomically. A module whose commits are
// depended on by another module's commits fails with storage.ErrInUse
// (FailedPrecondition).
func (s *Service) DeleteModules(ctx context.Context, refs []ModuleRefInput) error {
	p := auth.FromContext(ctx)
	logFail := func(err error) error {
		targets := make([]string, 0, len(refs))
		for _, ref := range refs {
			targets = append(targets, ref.String())
		}
		audit.Log(ctx, s.logger(), audit.Event{
			Actor:   auditActor(p),
			Action:  "module.delete",
			Target:  "module:" + strings.Join(targets, ","),
			Outcome: auditErrorOutcome(err),
			Attrs:   []slog.Attr{slog.String("error", err.Error())},
		})
		return err
	}
	if !p.Authenticated() {
		return logFail(ErrUnauthenticated)
	}
	if p.TokenScope == storage.TokenScopeRead {
		return logFail(ErrPermissionDenied)
	}
	if err := s.checkWriteRate(p); err != nil {
		return logFail(err)
	}
	if len(refs) == 0 {
		return logFail(invalidArgumentf("at least one module ref is required"))
	}
	type deletedAudit struct {
		target string
		modID  string
	}
	deleted := make([]deletedAudit, 0, len(refs))
	err := s.meta.WithTx(ctx, func(tx storage.MetadataStore) error {
		deleted = deleted[:0]
		for _, ref := range refs {
			m, err := resolveModuleRef(ctx, tx, ref)
			if err != nil {
				return err
			}
			if err := checkModuleWrite(ctx, tx, m); err != nil {
				return fmt.Errorf("module %s: %w", ref, err)
			}
			ownerName := ownerNameOrID(ctx, tx, ref.Owner, m.OwnerID)
			if err := tx.DeleteModule(ctx, m.ID); err != nil {
				return fmt.Errorf("delete module %s: %w", ref, err)
			}
			deleted = append(deleted, deletedAudit{
				target: "module:" + ownerName + "/" + m.Name,
				modID:  m.ID,
			})
		}
		return nil
	})
	if err != nil {
		return logFail(err)
	}
	for _, d := range deleted {
		audit.Log(ctx, s.logger(), audit.Event{
			Actor:   auditActor(p),
			Action:  "module.delete",
			Target:  d.target,
			Outcome: audit.OutcomeSuccess,
			Attrs:   []slog.Attr{slog.String("module_id", d.modID)},
		})
	}
	return nil
}

// validateHTTPURL accepts "" or an absolute http(s) URL (module url, source control url).
func validateHTTPURL(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return invalidArgumentf("invalid url %q: must be an http or https URL", raw)
	}
	return nil
}

// validatePageToken checks the storage page token format (base64url of a
// non-negative offset) so malformed client tokens surface as InvalidArgument.
func validatePageToken(token string) error {
	if token == "" {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return invalidArgumentf("invalid page token")
	}
	if n, err := strconv.Atoi(string(raw)); err != nil || n < 0 {
		return invalidArgumentf("invalid page token")
	}
	return nil
}
