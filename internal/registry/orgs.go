package registry

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/icycodes/protobay/internal/audit"
	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/storage"
)

// CreateOrganizationInput describes one organization to create.
type CreateOrganizationInput struct {
	Name        string
	Description string
}

// UpdateOrganizationInput describes the changes to one organization; nil fields are left unchanged.
type UpdateOrganizationInput struct {
	Ref         OwnerRefInput
	Description *string
}

// ListOrganizationsInput filters and pages ListOrganizations.
type ListOrganizationsInput struct {
	UserRefs  []OwnerRefInput // non-empty: only organizations these users are members of
	NameQuery string          // case-insensitive substring match on name
	Page      storage.Page
	Desc      bool // order by create_time descending
}

// OrgMemberInfo is a membership together with the member's username.
type OrgMemberInfo struct {
	storage.OrgMember
	Username string
}

// CreateOrganizations creates all organizations atomically; the caller becomes
// owner of each. Returns them in request order.
func (s *Service) CreateOrganizations(ctx context.Context, inputs []CreateOrganizationInput) ([]storage.Owner, error) {
	p := auth.FromContext(ctx)
	logFail := func(err error) ([]storage.Owner, error) {
		names := make([]string, 0, len(inputs))
		for _, in := range inputs {
			names = append(names, in.Name)
		}
		audit.Log(ctx, s.logger(), audit.Event{
			Actor:   auditActor(p),
			Action:  "org.create",
			Target:  "org:" + strings.Join(names, ","),
			Outcome: auditErrorOutcome(err),
			Attrs:   []slog.Attr{slog.String("error", err.Error())},
		})
		return nil, err
	}
	if err := auth.CanCreateOrg(p); err != nil {
		return logFail(err)
	}
	if err := s.checkWriteRate(p); err != nil {
		return logFail(err)
	}
	if len(inputs) == 0 {
		return logFail(invalidArgumentf("at least one organization is required"))
	}
	for _, in := range inputs {
		if err := validateOwnerName(in.Name); err != nil {
			return logFail(err)
		}
	}
	now := s.timestamp()
	out := make([]storage.Owner, 0, len(inputs))
	err := s.meta.WithTx(ctx, func(tx storage.MetadataStore) error {
		out = out[:0]
		for _, in := range inputs {
			org, err := createOrganization(ctx, tx, in.Name, in.Description, p.UserID, now)
			if err != nil {
				return err
			}
			out = append(out, org)
		}
		return nil
	})
	if err != nil {
		return logFail(err)
	}
	for _, org := range out {
		audit.Log(ctx, s.logger(), audit.Event{
			Actor:   auditActor(p),
			Action:  "org.create",
			Target:  "org:" + org.Name,
			Outcome: audit.OutcomeSuccess,
			Attrs:   []slog.Attr{slog.String("org_id", org.ID)},
		})
	}
	return out, nil
}

// createOrganization inserts an organization (name already validated) and, when
// ownerUserID is set, adds that user as its owner.
func createOrganization(ctx context.Context, tx storage.MetadataStore, name, description, ownerUserID string, now time.Time) (storage.Owner, error) {
	org := storage.Owner{
		ID:          storage.NewID(),
		Name:        name,
		Kind:        storage.OwnerKindOrganization,
		Description: description,
		CreateTime:  now,
		UpdateTime:  now,
	}
	if err := tx.CreateOwner(ctx, org); err != nil {
		return storage.Owner{}, fmt.Errorf("create organization %q: %w", name, err)
	}
	if ownerUserID != "" {
		if err := tx.PutOrgMember(ctx, storage.OrgMember{
			OrgID: org.ID, UserID: ownerUserID, Role: storage.OrgRoleOwner, CreateTime: now, UpdateTime: now,
		}); err != nil {
			return storage.Owner{}, fmt.Errorf("organization %q: add owner: %w", name, err)
		}
	}
	return org, nil
}

// GetOrganizations returns the organizations identified by refs in request
// order. A ref naming a user is NotFound.
func (s *Service) GetOrganizations(ctx context.Context, refs []OwnerRefInput) ([]storage.Owner, error) {
	if err := s.checkAnonymousRead(ctx); err != nil {
		return nil, err
	}
	if len(refs) == 0 {
		return nil, invalidArgumentf("at least one organization ref is required")
	}
	out := make([]storage.Owner, 0, len(refs))
	for _, ref := range refs {
		org, err := resolveOrg(ctx, s.meta, ref)
		if err != nil {
			return nil, err
		}
		out = append(out, org)
	}
	return out, nil
}

// ListOrganizations pages organizations ordered by create_time. With UserRefs,
// only organizations any of those users belong to are listed.
func (s *Service) ListOrganizations(ctx context.Context, in ListOrganizationsInput) ([]storage.Owner, string, error) {
	if err := s.checkAnonymousRead(ctx); err != nil {
		return nil, "", err
	}
	if err := validatePageToken(in.Page.Token); err != nil {
		return nil, "", err
	}
	if len(in.UserRefs) == 0 {
		return s.meta.ListOwners(ctx, storage.ListOwnersQuery{
			Kind: storage.OwnerKindOrganization, NameQuery: in.NameQuery, Page: in.Page, Desc: in.Desc,
		})
	}

	seen := map[string]bool{}
	var orgs []storage.Owner
	for _, ref := range in.UserRefs {
		user, err := s.ResolveOwnerRef(ctx, ref)
		if err != nil {
			return nil, "", err
		}
		if user.Kind != storage.OwnerKindUser {
			return nil, "", fmt.Errorf("user %q: %w", user.Name, storage.ErrNotFound)
		}
		memberships, err := s.meta.ListUserOrgMemberships(ctx, user.ID)
		if err != nil {
			return nil, "", err
		}
		for _, mem := range memberships {
			if seen[mem.OrgID] {
				continue
			}
			seen[mem.OrgID] = true
			org, err := s.meta.GetOwnerByID(ctx, mem.OrgID)
			if err != nil {
				return nil, "", fmt.Errorf("organization %q: %w", mem.OrgID, err)
			}
			if in.NameQuery != "" && !strings.Contains(strings.ToLower(org.Name), strings.ToLower(in.NameQuery)) {
				continue
			}
			orgs = append(orgs, org)
		}
	}
	sort.Slice(orgs, func(i, j int) bool {
		a, b := orgs[i], orgs[j]
		if !a.CreateTime.Equal(b.CreateTime) {
			return a.CreateTime.Before(b.CreateTime) != in.Desc
		}
		return (a.ID < b.ID) != in.Desc
	})
	return pageSlice(orgs, in.Page)
}

// pageSlice applies storage.Page offset semantics to an in-memory list.
func pageSlice[T any](items []T, page storage.Page) ([]T, string, error) {
	offset, limit, err := memoryPageBounds(page)
	if err != nil {
		return nil, "", err
	}
	if offset >= len(items) {
		return nil, "", nil
	}
	end := offset + limit
	if end >= len(items) {
		return items[offset:], "", nil
	}
	return items[offset:end], base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(end))), nil
}

// UpdateOrganizations applies all updates atomically; each requires CanManageOrg.
func (s *Service) UpdateOrganizations(ctx context.Context, inputs []UpdateOrganizationInput) ([]storage.Owner, error) {
	p := auth.FromContext(ctx)
	logFail := func(err error) ([]storage.Owner, error) {
		refs := make([]string, 0, len(inputs))
		for _, in := range inputs {
			refs = append(refs, ownerRefTarget(in.Ref))
		}
		audit.Log(ctx, s.logger(), audit.Event{
			Actor:   auditActor(p),
			Action:  "org.update",
			Target:  "org:" + strings.Join(refs, ","),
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
		return logFail(invalidArgumentf("at least one organization is required"))
	}
	now := s.timestamp()
	out := make([]storage.Owner, 0, len(inputs))
	err := s.meta.WithTx(ctx, func(tx storage.MetadataStore) error {
		out = out[:0]
		for _, in := range inputs {
			org, err := resolveManagedOrg(ctx, tx, p, in.Ref)
			if err != nil {
				return err
			}
			if in.Description != nil {
				org.Description = *in.Description
			}
			org.UpdateTime = now
			if err := tx.UpdateOwner(ctx, org); err != nil {
				return fmt.Errorf("organization %q: %w", org.Name, err)
			}
			out = append(out, org)
		}
		return nil
	})
	if err != nil {
		return logFail(err)
	}
	for _, org := range out {
		audit.Log(ctx, s.logger(), audit.Event{
			Actor:   auditActor(p),
			Action:  "org.update",
			Target:  "org:" + org.Name,
			Outcome: audit.OutcomeSuccess,
			Attrs:   []slog.Attr{slog.String("org_id", org.ID)},
		})
	}
	return out, nil
}

// DeleteOrganizations deletes all organizations atomically; each requires
// CanManageOrg. An organization that still owns modules fails with
// storage.ErrInUse (FailedPrecondition).
func (s *Service) DeleteOrganizations(ctx context.Context, refs []OwnerRefInput) error {
	p := auth.FromContext(ctx)
	logFail := func(err error) error {
		targets := make([]string, 0, len(refs))
		for _, ref := range refs {
			targets = append(targets, ownerRefTarget(ref))
		}
		audit.Log(ctx, s.logger(), audit.Event{
			Actor:   auditActor(p),
			Action:  "org.delete",
			Target:  "org:" + strings.Join(targets, ","),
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
		return logFail(invalidArgumentf("at least one organization ref is required"))
	}
	deleted := make([]storage.Owner, 0, len(refs))
	err := s.meta.WithTx(ctx, func(tx storage.MetadataStore) error {
		deleted = deleted[:0]
		for _, ref := range refs {
			org, err := resolveManagedOrg(ctx, tx, p, ref)
			if err != nil {
				return err
			}
			if err := tx.DeleteOwner(ctx, org.ID); err != nil {
				return fmt.Errorf("delete organization %q: %w", org.Name, err)
			}
			deleted = append(deleted, org)
		}
		return nil
	})
	if err != nil {
		return logFail(err)
	}
	for _, org := range deleted {
		audit.Log(ctx, s.logger(), audit.Event{
			Actor:   auditActor(p),
			Action:  "org.delete",
			Target:  "org:" + org.Name,
			Outcome: audit.OutcomeSuccess,
			Attrs:   []slog.Attr{slog.String("org_id", org.ID)},
		})
	}
	return nil
}

// ListOrgMembers returns the organization's members ordered by join time.
func (s *Service) ListOrgMembers(ctx context.Context, org OwnerRefInput) ([]OrgMemberInfo, error) {
	if err := s.checkAnonymousRead(ctx); err != nil {
		return nil, err
	}
	o, err := resolveOrg(ctx, s.meta, org)
	if err != nil {
		return nil, err
	}
	return listOrgMembers(ctx, s.meta, o)
}

// PutOrgMember adds username to org with role, or changes its role. Requires
// CanManageOrg; a non-admin cannot demote the last owner.
func (s *Service) PutOrgMember(ctx context.Context, org OwnerRefInput, username string, role storage.OrgRole) (OrgMemberInfo, error) {
	p := auth.FromContext(ctx)
	logFail := func(err error) (OrgMemberInfo, error) {
		audit.Log(ctx, s.logger(), audit.Event{
			Actor:   auditActor(p),
			Action:  "org.member.add",
			Target:  "org:" + ownerRefTarget(org) + "/member:" + username,
			Outcome: auditErrorOutcome(err),
			Attrs:   []slog.Attr{slog.String("role", orgRoleName(role)), slog.String("error", err.Error())},
		})
		return OrgMemberInfo{}, err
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
	if err := validateOrgRole(role); err != nil {
		return logFail(err)
	}
	now := s.timestamp()
	var (
		out      OrgMemberInfo
		resolved storage.Owner
	)
	err := s.meta.WithTx(ctx, func(tx storage.MetadataStore) error {
		o, err := resolveManagedOrg(ctx, tx, p, org)
		if err != nil {
			return err
		}
		resolved = o
		out, err = putOrgMember(ctx, tx, o, username, role, now, auth.CanAdminWrite(p, o.ID) != nil)
		return err
	})
	if err != nil {
		return logFail(err)
	}
	audit.Log(ctx, s.logger(), audit.Event{
		Actor:   auditActor(p),
		Action:  "org.member.add",
		Target:  "org:" + resolved.Name + "/member:" + out.Username,
		Outcome: audit.OutcomeSuccess,
		Attrs: []slog.Attr{
			slog.String("org_id", resolved.ID),
			slog.String("role", orgRoleName(out.Role)),
		},
	})
	return out, nil
}

// RemoveOrgMember removes username from org. Requires CanManageOrg; a non-admin
// cannot remove the last owner.
func (s *Service) RemoveOrgMember(ctx context.Context, org OwnerRefInput, username string) error {
	p := auth.FromContext(ctx)
	logFail := func(err error) error {
		audit.Log(ctx, s.logger(), audit.Event{
			Actor:   auditActor(p),
			Action:  "org.member.remove",
			Target:  "org:" + ownerRefTarget(org) + "/member:" + username,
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
	var resolved storage.Owner
	err := s.meta.WithTx(ctx, func(tx storage.MetadataStore) error {
		o, err := resolveManagedOrg(ctx, tx, p, org)
		if err != nil {
			return err
		}
		resolved = o
		return removeOrgMember(ctx, tx, o, username, auth.CanAdminWrite(p, o.ID) != nil)
	})
	if err != nil {
		return logFail(err)
	}
	audit.Log(ctx, s.logger(), audit.Event{
		Actor:   auditActor(p),
		Action:  "org.member.remove",
		Target:  "org:" + resolved.Name + "/member:" + username,
		Outcome: audit.OutcomeSuccess,
		Attrs:   []slog.Attr{slog.String("org_id", resolved.ID)},
	})
	return nil
}

// AdminCreateOrganization creates an organization without a principal check
// (operator CLI). ownerUsername, when set, becomes the organization's owner.
func AdminCreateOrganization(ctx context.Context, meta storage.MetadataStore, name, description, ownerUsername string) (storage.Owner, error) {
	if err := validateOwnerName(name); err != nil {
		return storage.Owner{}, err
	}
	now := adminTimestamp()
	var org storage.Owner
	err := meta.WithTx(ctx, func(tx storage.MetadataStore) error {
		ownerID := ""
		if ownerUsername != "" {
			u, err := tx.GetUserByUsername(ctx, ownerUsername)
			if err != nil {
				return fmt.Errorf("user %q: %w", ownerUsername, err)
			}
			ownerID = u.ID
		}
		var err error
		org, err = createOrganization(ctx, tx, name, description, ownerID, now)
		return err
	})
	if err != nil {
		return storage.Owner{}, err
	}
	return org, nil
}

// AdminPutOrgMember upserts a membership without a principal check (operator CLI).
func AdminPutOrgMember(ctx context.Context, meta storage.MetadataStore, org, username string, role storage.OrgRole) (OrgMemberInfo, error) {
	if err := validateOrgRole(role); err != nil {
		return OrgMemberInfo{}, err
	}
	now := adminTimestamp()
	var out OrgMemberInfo
	err := meta.WithTx(ctx, func(tx storage.MetadataStore) error {
		o, err := resolveOrg(ctx, tx, OwnerRefInput{Name: org})
		if err != nil {
			return err
		}
		out, err = putOrgMember(ctx, tx, o, username, role, now, false)
		return err
	})
	if err != nil {
		return OrgMemberInfo{}, err
	}
	return out, nil
}

// AdminRemoveOrgMember removes a membership without a principal check (operator CLI).
func AdminRemoveOrgMember(ctx context.Context, meta storage.MetadataStore, org, username string) error {
	return meta.WithTx(ctx, func(tx storage.MetadataStore) error {
		o, err := resolveOrg(ctx, tx, OwnerRefInput{Name: org})
		if err != nil {
			return err
		}
		return removeOrgMember(ctx, tx, o, username, false)
	})
}

// AdminListOrgMembers lists an organization's members without a principal check (operator CLI).
func AdminListOrgMembers(ctx context.Context, meta storage.MetadataStore, org string) ([]OrgMemberInfo, error) {
	o, err := resolveOrg(ctx, meta, OwnerRefInput{Name: org})
	if err != nil {
		return nil, err
	}
	return listOrgMembers(ctx, meta, o)
}

func adminTimestamp() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }

func validateOrgRole(role storage.OrgRole) error {
	if role != storage.OrgRoleViewer && role != storage.OrgRoleMember && role != storage.OrgRoleOwner {
		return invalidArgumentf("invalid organization role %d", role)
	}
	return nil
}

// resolveOrg resolves ref to an organization; users are reported as NotFound.
func resolveOrg(ctx context.Context, meta storage.MetadataStore, ref OwnerRefInput) (storage.Owner, error) {
	var (
		o   storage.Owner
		err error
	)
	switch {
	case ref.ID != "" && ref.Name != "":
		return storage.Owner{}, invalidArgumentf("organization ref must set either id or name, not both")
	case ref.ID != "":
		o, err = meta.GetOwnerByID(ctx, ref.ID)
	case ref.Name != "":
		o, err = meta.GetOwnerByName(ctx, ref.Name)
	default:
		return storage.Owner{}, invalidArgumentf("organization ref requires an id or a name")
	}
	name := ref.Name
	if name == "" {
		name = ref.ID
	}
	if err != nil {
		return storage.Owner{}, fmt.Errorf("organization %q: %w", name, err)
	}
	if o.Kind != storage.OwnerKindOrganization {
		return storage.Owner{}, fmt.Errorf("organization %q: %w", name, storage.ErrNotFound)
	}
	return o, nil
}

// resolveManagedOrg resolves ref and checks that p may manage it.
func resolveManagedOrg(ctx context.Context, tx storage.MetadataStore, p auth.Principal, ref OwnerRefInput) (storage.Owner, error) {
	org, err := resolveOrg(ctx, tx, ref)
	if err != nil {
		return storage.Owner{}, err
	}
	role, err := orgRoleOf(ctx, tx, p, org.ID)
	if err != nil {
		return storage.Owner{}, err
	}
	if err := auth.CanManageOrg(p, org.ID, role); err != nil {
		return storage.Owner{}, fmt.Errorf("organization %q: %w", org.Name, err)
	}
	return org, nil
}

func listOrgMembers(ctx context.Context, meta storage.MetadataStore, org storage.Owner) ([]OrgMemberInfo, error) {
	members, err := meta.ListOrgMembers(ctx, org.ID)
	if err != nil {
		return nil, err
	}
	out := make([]OrgMemberInfo, 0, len(members))
	for _, m := range members {
		u, err := meta.GetUserByID(ctx, m.UserID)
		if err != nil {
			return nil, fmt.Errorf("organization %q: member %q: %w", org.Name, m.UserID, err)
		}
		out = append(out, OrgMemberInfo{OrgMember: m, Username: u.Username})
	}
	return out, nil
}

// putOrgMember upserts username's membership in org. With guardLastOwner, demoting
// the organization's only owner fails with ErrFailedPrecondition.
func putOrgMember(ctx context.Context, tx storage.MetadataStore, org storage.Owner, username string, role storage.OrgRole, now time.Time, guardLastOwner bool) (OrgMemberInfo, error) {
	u, err := tx.GetUserByUsername(ctx, username)
	if err != nil {
		return OrgMemberInfo{}, fmt.Errorf("user %q: %w", username, err)
	}
	if guardLastOwner && role != storage.OrgRoleOwner {
		if err := checkNotLastOwner(ctx, tx, org, u.ID); err != nil {
			return OrgMemberInfo{}, err
		}
	}
	if err := tx.PutOrgMember(ctx, storage.OrgMember{
		OrgID: org.ID, UserID: u.ID, Role: role, CreateTime: now, UpdateTime: now,
	}); err != nil {
		return OrgMemberInfo{}, fmt.Errorf("organization %q: member %q: %w", org.Name, u.Username, err)
	}
	m, err := tx.GetOrgMember(ctx, org.ID, u.ID)
	if err != nil {
		return OrgMemberInfo{}, err
	}
	return OrgMemberInfo{OrgMember: m, Username: u.Username}, nil
}

// removeOrgMember deletes username's membership in org. With guardLastOwner,
// removing the organization's only owner fails with ErrFailedPrecondition.
func removeOrgMember(ctx context.Context, tx storage.MetadataStore, org storage.Owner, username string, guardLastOwner bool) error {
	u, err := tx.GetUserByUsername(ctx, username)
	if err != nil {
		return fmt.Errorf("user %q: %w", username, err)
	}
	if guardLastOwner {
		if err := checkNotLastOwner(ctx, tx, org, u.ID); err != nil {
			return err
		}
	}
	if err := tx.DeleteOrgMember(ctx, org.ID, u.ID); err != nil {
		return fmt.Errorf("organization %q: member %q: %w", org.Name, u.Username, err)
	}
	return nil
}

// checkNotLastOwner fails when userID is the only owner of org.
func checkNotLastOwner(ctx context.Context, tx storage.MetadataStore, org storage.Owner, userID string) error {
	current, err := tx.GetOrgMember(ctx, org.ID, userID)
	if errors.Is(err, storage.ErrNotFound) || (err == nil && current.Role != storage.OrgRoleOwner) {
		return nil
	}
	if err != nil {
		return err
	}
	members, err := tx.ListOrgMembers(ctx, org.ID)
	if err != nil {
		return err
	}
	owners := 0
	for _, m := range members {
		if m.Role == storage.OrgRoleOwner {
			owners++
		}
	}
	if owners <= 1 {
		return fmt.Errorf("%w: cannot remove or demote the last owner of organization %q", ErrFailedPrecondition, org.Name)
	}
	return nil
}
