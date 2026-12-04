package auth

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/TabbyML/protobay/internal/storage"
)

// GroupSyncConfig holds the provider-agnostic settings controlling how IdP
// groups are reconciled onto a user's admin flag and organization memberships.
type GroupSyncConfig struct {
	AdminGroups        []string
	OrgGroupMap        map[string]string
	SyncRemoveUnlisted bool
}

// ExtractGroups extracts a deduplicated slice of non-empty group names from
// claims[claimName]. It gracefully handles []string, []any (from JSON
// unmarshaling), and missing or unexpected claim types.
func ExtractGroups(claims map[string]any, claimName string) []string {
	if claimName == "" || claims == nil {
		return nil
	}
	raw, ok := claims[claimName]
	if !ok || raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case []string:
		return MergeGroups(v)
	case []any:
		out := make([]string, 0, len(v))
		seen := make(map[string]bool, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok || s == "" || seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
		if len(out) == 0 {
			return nil
		}
		return out
	default:
		return nil
	}
}

// MergeGroups combines one or more group slices into a deduplicated slice of
// non-empty group names, preserving first-seen order.
func MergeGroups(slices ...[]string) []string {
	var out []string
	var seen map[string]bool
	for _, sl := range slices {
		for _, g := range sl {
			if g == "" {
				continue
			}
			if seen == nil {
				seen = make(map[string]bool, len(sl))
			}
			if seen[g] {
				continue
			}
			seen[g] = true
			out = append(out, g)
		}
	}
	return out
}

// orgRoleRank defines the privilege hierarchy (owner > member > viewer) because
// storage.OrgRole enum numbers are not monotonic with privilege.
func orgRoleRank(r storage.OrgRole) int {
	switch r {
	case storage.OrgRoleViewer:
		return 1
	case storage.OrgRoleMember:
		return 2
	case storage.OrgRoleOwner:
		return 3
	default:
		return 0
	}
}

func parseOrgGroupTarget(target string) (orgName string, role storage.OrgRole, err error) {
	org, roleStr, ok := strings.Cut(target, ":")
	if !ok {
		return "", 0, fmt.Errorf("invalid org_group_map target %q: must be \"<org>:<role>\"", target)
	}
	org = strings.ToLower(strings.TrimSpace(org))
	if org == "" || strings.ContainsAny(org, " \t\r\n:") {
		return "", 0, fmt.Errorf("invalid org_group_map target %q: empty or invalid org name", target)
	}
	switch roleStr {
	case "viewer":
		return org, storage.OrgRoleViewer, nil
	case "member":
		return org, storage.OrgRoleMember, nil
	case "owner":
		return org, storage.OrgRoleOwner, nil
	default:
		return "", 0, fmt.Errorf("invalid org_group_map target %q: unknown role %q", target, roleStr)
	}
}

// SyncUserGroups reconciles user's admin privilege and organization memberships
// against groups according to cfg.
//
//   - If len(cfg.AdminGroups) > 0: promotes user to admin if any group matches;
//     demotes if no group matches and cfg.SyncRemoveUnlisted is true. Never
//     demotes when cfg.AdminGroups is empty.
//   - For cfg.OrgGroupMap: computes the highest role (owner > member > viewer)
//     per mapped org, auto-creating missing organizations, and upserts the
//     membership via PutOrgMember.
//   - If cfg.SyncRemoveUnlisted is true: removes memberships from organizations
//     managed by cfg.OrgGroupMap where the user has no matching group.
//     Organizations not appearing in cfg.OrgGroupMap are never touched.
func SyncUserGroups(ctx context.Context, meta storage.MetadataStore, cfg GroupSyncConfig, user storage.User, groups []string) error {
	if len(cfg.AdminGroups) == 0 && len(cfg.OrgGroupMap) == 0 {
		return nil
	}

	now := time.Now().UTC()
	groupSet := make(map[string]bool, len(groups))
	for _, g := range groups {
		if g != "" {
			groupSet[g] = true
		}
	}

	// 1. Reconcile admin status only when AdminGroups is configured.
	if len(cfg.AdminGroups) > 0 {
		wantAdmin := false
		for _, ag := range cfg.AdminGroups {
			if groupSet[ag] {
				wantAdmin = true
				break
			}
		}
		if wantAdmin && !user.Admin {
			user.Admin = true
			user.UpdateTime = now
			if err := meta.UpdateUser(ctx, user); err != nil {
				return fmt.Errorf("auth: group sync promote admin %q: %w", user.Username, err)
			}
		} else if !wantAdmin && cfg.SyncRemoveUnlisted && user.Admin {
			user.Admin = false
			user.UpdateTime = now
			if err := meta.UpdateUser(ctx, user); err != nil {
				return fmt.Errorf("auth: group sync demote admin %q: %w", user.Username, err)
			}
		}
	}

	if len(cfg.OrgGroupMap) == 0 {
		return nil
	}

	// 2. Compute managed orgs and the highest desired role per org.
	managedOrgs := make(map[string]bool)
	desiredRoles := make(map[string]storage.OrgRole)
	for group, target := range cfg.OrgGroupMap {
		orgName, role, err := parseOrgGroupTarget(target)
		if err != nil {
			return fmt.Errorf("auth: group sync %w", err)
		}
		managedOrgs[orgName] = true
		if groupSet[group] {
			if orgRoleRank(role) > orgRoleRank(desiredRoles[orgName]) {
				desiredRoles[orgName] = role
			}
		}
	}

	orgNames := make([]string, 0, len(managedOrgs))
	for name := range managedOrgs {
		orgNames = append(orgNames, name)
	}
	sort.Strings(orgNames)

	// 3. Apply desired memberships and optionally remove unlisted ones.
	for _, orgName := range orgNames {
		role, wantMember := desiredRoles[orgName]
		if wantMember {
			owner, err := ensureSyncOrg(ctx, meta, orgName, now)
			if err != nil {
				return err
			}
			if err := meta.PutOrgMember(ctx, storage.OrgMember{
				OrgID:      owner.ID,
				UserID:     user.ID,
				Role:       role,
				CreateTime: now,
				UpdateTime: now,
			}); err != nil {
				return fmt.Errorf("auth: group sync put member %q in org %q: %w", user.Username, orgName, err)
			}
			continue
		}

		if !cfg.SyncRemoveUnlisted {
			continue
		}
		owner, err := meta.GetOwnerByName(ctx, orgName)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				continue
			}
			return fmt.Errorf("auth: group sync lookup org %q: %w", orgName, err)
		}
		if owner.Kind != storage.OwnerKindOrganization {
			continue
		}
		if err := meta.DeleteOrgMember(ctx, owner.ID, user.ID); err != nil && !errors.Is(err, storage.ErrNotFound) {
			return fmt.Errorf("auth: group sync remove member %q from org %q: %w", user.Username, orgName, err)
		}
	}

	return nil
}

func ensureSyncOrg(ctx context.Context, meta storage.MetadataStore, orgName string, now time.Time) (storage.Owner, error) {
	owner, err := meta.GetOwnerByName(ctx, orgName)
	if err == nil {
		if owner.Kind != storage.OwnerKindOrganization {
			return storage.Owner{}, fmt.Errorf("auth: group sync target %q is not an organization", orgName)
		}
		return owner, nil
	}
	if !errors.Is(err, storage.ErrNotFound) {
		return storage.Owner{}, fmt.Errorf("auth: group sync lookup org %q: %w", orgName, err)
	}
	if IsReservedOwnerName(orgName) {
		return storage.Owner{}, fmt.Errorf("auth: group sync org %q is reserved", orgName)
	}
	owner = storage.Owner{
		ID:         storage.NewID(),
		Name:       orgName,
		Kind:       storage.OwnerKindOrganization,
		CreateTime: now,
		UpdateTime: now,
	}
	if err := meta.CreateOwner(ctx, owner); err != nil {
		if errors.Is(err, storage.ErrAlreadyExists) {
			existing, getErr := meta.GetOwnerByName(ctx, orgName)
			if getErr != nil {
				return storage.Owner{}, fmt.Errorf("auth: group sync reload org %q: %w", orgName, getErr)
			}
			if existing.Kind != storage.OwnerKindOrganization {
				return storage.Owner{}, fmt.Errorf("auth: group sync target %q is not an organization", orgName)
			}
			return existing, nil
		}
		return storage.Owner{}, fmt.Errorf("auth: group sync create org %q: %w", orgName, err)
	}
	return owner, nil
}
