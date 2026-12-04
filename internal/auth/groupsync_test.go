package auth_test

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/storage"
	"github.com/TabbyML/protobay/internal/storage/sqlite"
)

func openTestSQLite(t *testing.T) storage.MetadataStore {
	t.Helper()
	store, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "groupsync.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func createOrg(t *testing.T, meta storage.MetadataStore, name string) storage.Owner {
	t.Helper()
	now := time.Now().UTC()
	o := storage.Owner{
		ID:         storage.NewID(),
		Name:       name,
		Kind:       storage.OwnerKindOrganization,
		CreateTime: now,
		UpdateTime: now,
	}
	if err := meta.CreateOwner(context.Background(), o); err != nil {
		t.Fatalf("CreateOwner(%s): %v", name, err)
	}
	return o
}

func TestExtractGroups(t *testing.T) {
	tests := []struct {
		name      string
		claims    map[string]any
		claimName string
		want      []string
	}{
		{
			name:      "empty claim name",
			claims:    map[string]any{"groups": []string{"a"}},
			claimName: "",
			want:      nil,
		},
		{
			name:      "nil claims",
			claims:    nil,
			claimName: "groups",
			want:      nil,
		},
		{
			name:      "missing claim",
			claims:    map[string]any{"sub": "123"},
			claimName: "groups",
			want:      nil,
		},
		{
			name:      "string slice with duplicates and empty",
			claims:    map[string]any{"groups": []string{"eng", "", "ops", "eng"}},
			claimName: "groups",
			want:      []string{"eng", "ops"},
		},
		{
			name:      "any slice from JSON with mixed types",
			claims:    map[string]any{"groups": []any{"eng", 42, "", nil, "platform", "eng"}},
			claimName: "groups",
			want:      []string{"eng", "platform"},
		},
		{
			name:      "non-slice claim ignored gracefully",
			claims:    map[string]any{"groups": "not-a-slice"},
			claimName: "groups",
			want:      nil,
		},
		{
			name:      "empty any slice",
			claims:    map[string]any{"groups": []any{}},
			claimName: "groups",
			want:      nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := auth.ExtractGroups(tc.claims, tc.claimName)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("ExtractGroups() = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestSyncUserGroupsOrgRolesAndAutoCreate(t *testing.T) {
	ctx := context.Background()
	meta := openTestSQLite(t)

	alice, err := auth.CreateUser(ctx, meta, "alice", false)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	// Pre-create one org; leave the others to be auto-created by SyncUserGroups.
	existingOrg := createOrg(t, meta, "existing")

	cfg := auth.GroupSyncConfig{
		OrgGroupMap: map[string]string{
			"g-view":   "existing:viewer",
			"g-member": "new-member-org:member",
			"g-owner":  "new-owner-org:owner",
		},
	}

	err = auth.SyncUserGroups(ctx, meta, cfg, alice, []string{"g-view", "g-member", "g-owner", "unmapped"})
	if err != nil {
		t.Fatalf("SyncUserGroups: %v", err)
	}

	// Verify viewer role on pre-existing org.
	m1, err := meta.GetOrgMember(ctx, existingOrg.ID, alice.ID)
	if err != nil || m1.Role != storage.OrgRoleViewer {
		t.Fatalf("existing org membership = %+v, %v; want viewer", m1, err)
	}

	// Verify auto-created org with member role.
	memOrg, err := meta.GetOwnerByName(ctx, "new-member-org")
	if err != nil || memOrg.Kind != storage.OwnerKindOrganization {
		t.Fatalf("new-member-org = %+v, %v", memOrg, err)
	}
	m2, err := meta.GetOrgMember(ctx, memOrg.ID, alice.ID)
	if err != nil || m2.Role != storage.OrgRoleMember {
		t.Fatalf("new-member-org membership = %+v, %v; want member", m2, err)
	}

	// Verify auto-created org with owner role.
	ownOrg, err := meta.GetOwnerByName(ctx, "new-owner-org")
	if err != nil || ownOrg.Kind != storage.OwnerKindOrganization {
		t.Fatalf("new-owner-org = %+v, %v", ownOrg, err)
	}
	m3, err := meta.GetOrgMember(ctx, ownOrg.ID, alice.ID)
	if err != nil || m3.Role != storage.OrgRoleOwner {
		t.Fatalf("new-owner-org membership = %+v, %v; want owner", m3, err)
	}
}

func TestSyncUserGroupsHighestRolePrecedence(t *testing.T) {
	ctx := context.Background()
	meta := openTestSQLite(t)

	bob, err := auth.CreateUser(ctx, meta, "bob", false)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	acme := createOrg(t, meta, "acme")

	cfg := auth.GroupSyncConfig{
		OrgGroupMap: map[string]string{
			"eng-all":      "acme:viewer",
			"eng-devs":     "acme:member",
			"eng-platform": "acme:owner",
		},
	}

	cases := []struct {
		name   string
		groups []string
		want   storage.OrgRole
	}{
		{"viewer only", []string{"eng-all"}, storage.OrgRoleViewer},
		{"viewer + member => member", []string{"eng-all", "eng-devs"}, storage.OrgRoleMember},
		{"viewer + owner => owner", []string{"eng-all", "eng-platform"}, storage.OrgRoleOwner},
		{"member + owner => owner", []string{"eng-devs", "eng-platform"}, storage.OrgRoleOwner},
		{"all three => owner", []string{"eng-all", "eng-devs", "eng-platform"}, storage.OrgRoleOwner},
		{"downgrade back to viewer", []string{"eng-all"}, storage.OrgRoleViewer},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := auth.SyncUserGroups(ctx, meta, cfg, bob, tc.groups); err != nil {
				t.Fatalf("SyncUserGroups(%v): %v", tc.groups, err)
			}
			m, err := meta.GetOrgMember(ctx, acme.ID, bob.ID)
			if err != nil {
				t.Fatalf("GetOrgMember: %v", err)
			}
			if m.Role != tc.want {
				t.Errorf("role = %v, want %v", m.Role, tc.want)
			}
		})
	}
}

func TestSyncUserGroupsAdminPromotionAndDemotion(t *testing.T) {
	ctx := context.Background()
	meta := openTestSQLite(t)

	carol, err := auth.CreateUser(ctx, meta, "carol", false)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Promote when matching AdminGroups.
	cfgNoRemove := auth.GroupSyncConfig{
		AdminGroups:        []string{"protobay-admins"},
		SyncRemoveUnlisted: false,
	}
	if err := auth.SyncUserGroups(ctx, meta, cfgNoRemove, carol, []string{"protobay-admins"}); err != nil {
		t.Fatalf("promote: %v", err)
	}
	carol, err = meta.GetUserByID(ctx, carol.ID)
	if err != nil || !carol.Admin {
		t.Fatalf("after promote: admin=%v, err=%v; want true", carol.Admin, err)
	}

	// SyncRemoveUnlisted=false does NOT demote when group is missing.
	if err := auth.SyncUserGroups(ctx, meta, cfgNoRemove, carol, []string{"other"}); err != nil {
		t.Fatalf("no-demote: %v", err)
	}
	carol, err = meta.GetUserByID(ctx, carol.ID)
	if err != nil || !carol.Admin {
		t.Fatalf("with SyncRemoveUnlisted=false: admin=%v, err=%v; want true", carol.Admin, err)
	}

	// Empty AdminGroups with SyncRemoveUnlisted=true MUST NEVER demote.
	cfgEmptyAdmin := auth.GroupSyncConfig{
		AdminGroups:        nil,
		OrgGroupMap:        map[string]string{"g": "acme:viewer"},
		SyncRemoveUnlisted: true,
	}
	if err := auth.SyncUserGroups(ctx, meta, cfgEmptyAdmin, carol, nil); err != nil {
		t.Fatalf("empty admin groups: %v", err)
	}
	carol, err = meta.GetUserByID(ctx, carol.ID)
	if err != nil || !carol.Admin {
		t.Fatalf("with empty AdminGroups: admin=%v, err=%v; want true (never demote)", carol.Admin, err)
	}

	// Non-empty AdminGroups with SyncRemoveUnlisted=true demotes when no match.
	cfgRemove := auth.GroupSyncConfig{
		AdminGroups:        []string{"protobay-admins"},
		SyncRemoveUnlisted: true,
	}
	if err := auth.SyncUserGroups(ctx, meta, cfgRemove, carol, []string{"other"}); err != nil {
		t.Fatalf("demote: %v", err)
	}
	carol, err = meta.GetUserByID(ctx, carol.ID)
	if err != nil || carol.Admin {
		t.Fatalf("with SyncRemoveUnlisted=true: admin=%v, err=%v; want false", carol.Admin, err)
	}
}

func TestSyncUserGroupsRemoveUnlistedAndUntouchedUnmanagedOrgs(t *testing.T) {
	ctx := context.Background()
	meta := openTestSQLite(t)

	dave, err := auth.CreateUser(ctx, meta, "dave", false)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	managedA := createOrg(t, meta, "managed-a")
	managedB := createOrg(t, meta, "managed-b")
	unmanaged := createOrg(t, meta, "unmanaged")

	now := time.Now().UTC()
	// Give dave an unmanaged org membership.
	if err := meta.PutOrgMember(ctx, storage.OrgMember{
		OrgID: unmanaged.ID, UserID: dave.ID, Role: storage.OrgRoleOwner, CreateTime: now, UpdateTime: now,
	}); err != nil {
		t.Fatalf("PutOrgMember(unmanaged): %v", err)
	}

	orgMap := map[string]string{
		"team-a":      "managed-a:member",
		"team-b":      "managed-b:viewer",
		"team-absent": "never-created:member",
	}

	// First sync: dave is in team-a and team-b.
	if err := auth.SyncUserGroups(ctx, meta, auth.GroupSyncConfig{
		OrgGroupMap:        orgMap,
		SyncRemoveUnlisted: false,
	}, dave, []string{"team-a", "team-b"}); err != nil {
		t.Fatalf("initial sync: %v", err)
	}

	// Second sync with SyncRemoveUnlisted=false and only team-a: managed-b stays.
	if err := auth.SyncUserGroups(ctx, meta, auth.GroupSyncConfig{
		OrgGroupMap:        orgMap,
		SyncRemoveUnlisted: false,
	}, dave, []string{"team-a"}); err != nil {
		t.Fatalf("sync without remove: %v", err)
	}
	if _, err := meta.GetOrgMember(ctx, managedB.ID, dave.ID); err != nil {
		t.Fatalf("managed-b membership should be retained when SyncRemoveUnlisted=false: %v", err)
	}

	// Third sync with SyncRemoveUnlisted=true and only team-a:
	// - managed-a retained
	// - managed-b removed
	// - never-created is NOT auto-created
	// - unmanaged is completely untouched!
	if err := auth.SyncUserGroups(ctx, meta, auth.GroupSyncConfig{
		OrgGroupMap:        orgMap,
		SyncRemoveUnlisted: true,
	}, dave, []string{"team-a"}); err != nil {
		t.Fatalf("sync with remove: %v", err)
	}

	if m, err := meta.GetOrgMember(ctx, managedA.ID, dave.ID); err != nil || m.Role != storage.OrgRoleMember {
		t.Fatalf("managed-a = %+v, %v; want member", m, err)
	}
	if _, err := meta.GetOrgMember(ctx, managedB.ID, dave.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("managed-b err = %v, want storage.ErrNotFound", err)
	}
	if _, err := meta.GetOwnerByName(ctx, "never-created"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("never-created should not have been auto-created: err = %v", err)
	}
	if m, err := meta.GetOrgMember(ctx, unmanaged.ID, dave.ID); err != nil || m.Role != storage.OrgRoleOwner {
		t.Fatalf("unmanaged org membership was modified: %+v, %v; want owner", m, err)
	}
}
