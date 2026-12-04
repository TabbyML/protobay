package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/TabbyML/protobay/internal/storage"
)

func mustCreateOrg(t *testing.T, s *Store, name string, at time.Time) storage.Owner {
	t.Helper()
	o := storage.Owner{ID: storage.NewID(), Name: name, Kind: storage.OwnerKindOrganization,
		CreateTime: at, UpdateTime: at}
	if err := s.CreateOwner(context.Background(), o); err != nil {
		t.Fatalf("CreateOwner(%s): %v", name, err)
	}
	return o
}

func TestMigrateUpgradesPhase1Database(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "protobay.db")

	// Build a schema-v1 database by hand: only 0001_init.sql recorded.
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	script, err := migrationFS.ReadFile("migrations/0001_init.sql")
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`,
		string(script),
		`INSERT INTO schema_migrations (version, applied_at) VALUES (1, 0)`,
		`INSERT INTO owners (id, name, kind, description, create_time, update_time) VALUES ('u1', 'alice', 1, '', 0, 0)`,
		`INSERT INTO users (id, is_admin, deactivated) VALUES ('u1', 1, 0)`,
		`INSERT INTO tokens (id, user_id, token_hash, note, create_time) VALUES ('t1', 'u1', zeroblob(32), 'legacy', 0)`,
	}
	for _, q := range stmts {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("seed v1: %v", err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open v1 db: %v", err)
	}
	defer s.Close()
	rows, err := s.db.QueryContext(ctx, `SELECT version FROM schema_migrations ORDER BY version`)
	if err != nil {
		t.Fatal(err)
	}
	var versions []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			t.Fatal(err)
		}
		versions = append(versions, v)
	}
	rows.Close()
	if !reflect.DeepEqual(versions, []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}) {
		t.Fatalf("versions = %v, want [1 2 3 4 5 6 7 8 9 10 11]", versions)
	}
	u, err := s.GetUserByUsername(ctx, "alice")
	if err != nil || !u.Admin {
		t.Fatalf("existing user after upgrade = %+v, %v", u, err)
	}
	if h, err := s.GetUserPasswordHash(ctx, "u1"); err != nil || h != "" {
		t.Fatalf("GetUserPasswordHash after upgrade = %q, %v", h, err)
	}
	tok, err := s.GetTokenByID(ctx, "t1")
	if err != nil || tok.Scope != storage.TokenScopeWrite || tok.OwnerID != "" {
		t.Fatalf("legacy token after upgrade = %+v, %v; want scope=write owner_id=''", tok, err)
	}
}

func TestMigrateOrgViewerRolePreservesMembersAndFKs(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "protobay.db")

	// Build a schema-v8 database with existing org_members rows.
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	ms, err := migrations()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if m.version >= 9 {
			continue
		}
		script, err := migrationFS.ReadFile("migrations/" + m.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, string(script)); err != nil {
			t.Fatalf("apply %s: %v", m.name, err)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, 0)`, m.version); err != nil {
			t.Fatal(err)
		}
	}
	seedStmts := []string{
		`INSERT INTO owners (id, name, kind, description, create_time, update_time) VALUES ('u1', 'alice', 1, '', 100, 100)`,
		`INSERT INTO users (id, is_admin, deactivated) VALUES ('u1', 0, 0)`,
		`INSERT INTO owners (id, name, kind, description, create_time, update_time) VALUES ('u2', 'bob', 1, '', 100, 100)`,
		`INSERT INTO users (id, is_admin, deactivated) VALUES ('u2', 0, 0)`,
		`INSERT INTO owners (id, name, kind, description, create_time, update_time) VALUES ('o1', 'acme', 2, '', 100, 100)`,
		`INSERT INTO org_members (org_id, user_id, role, create_time, update_time) VALUES ('o1', 'u1', 2, 100, 100)`,
		`INSERT INTO org_members (org_id, user_id, role, create_time, update_time) VALUES ('o1', 'u2', 1, 200, 200)`,
	}
	for _, q := range seedStmts {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("seed v8: %v", err)
		}
	}
	// Pre-migration v8 rejects viewer role (3).
	if _, err := db.ExecContext(ctx, `UPDATE org_members SET role = 3 WHERE org_id = 'o1' AND user_id = 'u2'`); err == nil {
		t.Fatal("v8 unexpectedly allowed role=3")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	// Open runs migration 0009_org_viewer_role.sql.
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open v8 db: %v", err)
	}
	defer s.Close()

	// Existing rows preserved intact.
	mAlice, err := s.GetOrgMember(ctx, "o1", "u1")
	if err != nil || mAlice.Role != storage.OrgRoleOwner {
		t.Fatalf("alice membership after upgrade = %+v, %v", mAlice, err)
	}
	mBob, err := s.GetOrgMember(ctx, "o1", "u2")
	if err != nil || mBob.Role != storage.OrgRoleMember {
		t.Fatalf("bob membership after upgrade = %+v, %v", mBob, err)
	}

	// Viewer role is now accepted; invalid role still rejected by CHECK.
	carol := mustCreateUser(t, s, "carol")
	if err := s.PutOrgMember(ctx, storage.OrgMember{
		OrgID: "o1", UserID: carol.ID, Role: storage.OrgRoleViewer, CreateTime: baseTime, UpdateTime: baseTime,
	}); err != nil {
		t.Fatalf("PutOrgMember viewer after upgrade: %v", err)
	}
	mCarol, err := s.GetOrgMember(ctx, "o1", carol.ID)
	if err != nil || mCarol.Role != storage.OrgRoleViewer {
		t.Fatalf("carol membership = %+v, %v", mCarol, err)
	}
	if err := s.PutOrgMember(ctx, storage.OrgMember{
		OrgID: "o1", UserID: carol.ID, Role: storage.OrgRole(99), CreateTime: baseTime, UpdateTime: baseTime,
	}); err == nil {
		t.Fatal("PutOrgMember with invalid role 99 succeeded")
	}

	// Foreign key ON DELETE CASCADE still works after table recreation.
	if err := s.DeleteOwner(ctx, "o1"); err != nil {
		t.Fatalf("DeleteOwner: %v", err)
	}
	if n := countRows(t, s, "org_members"); n != 0 {
		t.Fatalf("org_members after DeleteOwner = %d, want 0 (cascade)", n)
	}
}

func TestUpdateOwner(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	o := mustCreateOrg(t, s, "acme", baseTime)
	o.Description = "new"
	o.UpdateTime = baseTime.Add(time.Hour)
	if err := s.UpdateOwner(ctx, o); err != nil {
		t.Fatalf("UpdateOwner: %v", err)
	}
	got, err := s.GetOwnerByID(ctx, o.ID)
	if err != nil || got != o {
		t.Fatalf("after UpdateOwner = %+v, %v; want %+v", got, err, o)
	}
	if err := s.UpdateOwner(ctx, storage.Owner{ID: "missing"}); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("UpdateOwner missing err = %v, want ErrNotFound", err)
	}
}

func TestDeleteOwner(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	u := mustCreateUser(t, s, "alice")
	org := mustCreateOrg(t, s, "acme", baseTime)
	if err := s.PutOrgMember(ctx, storage.OrgMember{OrgID: org.ID, UserID: u.ID, Role: storage.OrgRoleOwner,
		CreateTime: baseTime, UpdateTime: baseTime}); err != nil {
		t.Fatal(err)
	}
	m := mustCreateModule(t, s, org.ID, "petapis")

	if err := s.DeleteOwner(ctx, org.ID); !errors.Is(err, storage.ErrInUse) {
		t.Fatalf("DeleteOwner with modules err = %v, want ErrInUse", err)
	}
	if err := s.DeleteOwner(ctx, u.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("DeleteOwner(user) err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteOwner(ctx, "missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("DeleteOwner(missing) err = %v, want ErrNotFound", err)
	}
	if err := s.DeleteModule(ctx, m.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteOwner(ctx, org.ID); err != nil {
		t.Fatalf("DeleteOwner: %v", err)
	}
	if _, err := s.GetOwnerByID(ctx, org.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetOwnerByID after delete err = %v", err)
	}
	if n := countRows(t, s, "org_members"); n != 0 {
		t.Fatalf("org_members after DeleteOwner = %d, want 0 (cascade)", n)
	}
	if _, err := s.GetUserByID(ctx, u.ID); err != nil {
		t.Fatalf("member user deleted by cascade: %v", err)
	}
}

func TestListOwners(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	alice := mustCreateUser(t, s, "alice") // baseTime
	o1 := mustCreateOrg(t, s, "AcmeCorp", baseTime.Add(1*time.Second))
	o2 := mustCreateOrg(t, s, "acme-labs", baseTime.Add(2*time.Second))
	o3 := mustCreateOrg(t, s, "other", baseTime.Add(3*time.Second))

	ids := func(os []storage.Owner) []string {
		var out []string
		for _, o := range os {
			out = append(out, o.ID)
		}
		return out
	}

	all, next, err := s.ListOwners(ctx, storage.ListOwnersQuery{})
	if err != nil || next != "" {
		t.Fatalf("ListOwners all: next=%q err=%v", next, err)
	}
	if want := []string{alice.ID, o1.ID, o2.ID, o3.ID}; !reflect.DeepEqual(ids(all), want) {
		t.Fatalf("ListOwners all = %v, want %v", ids(all), want)
	}

	orgs, _, err := s.ListOwners(ctx, storage.ListOwnersQuery{Kind: storage.OwnerKindOrganization, Desc: true})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{o3.ID, o2.ID, o1.ID}; !reflect.DeepEqual(ids(orgs), want) {
		t.Fatalf("ListOwners orgs desc = %v, want %v", ids(orgs), want)
	}

	users, _, err := s.ListOwners(ctx, storage.ListOwnersQuery{Kind: storage.OwnerKindUser})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{alice.ID}; !reflect.DeepEqual(ids(users), want) {
		t.Fatalf("ListOwners users = %v, want %v", ids(users), want)
	}

	byName, _, err := s.ListOwners(ctx, storage.ListOwnersQuery{NameQuery: "ACME"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{o1.ID, o2.ID}; !reflect.DeepEqual(ids(byName), want) {
		t.Fatalf("ListOwners name=ACME = %v, want %v", ids(byName), want)
	}
	// LIKE wildcards are matched literally.
	if got, _, err := s.ListOwners(ctx, storage.ListOwnersQuery{NameQuery: "%"}); err != nil || len(got) != 0 {
		t.Fatalf("ListOwners name=%% = %v, %v; want none", ids(got), err)
	}

	page1, tok, err := s.ListOwners(ctx, storage.ListOwnersQuery{Page: storage.Page{Size: 3}})
	if err != nil || tok == "" {
		t.Fatalf("page1 tok=%q err=%v", tok, err)
	}
	page2, tok2, err := s.ListOwners(ctx, storage.ListOwnersQuery{Page: storage.Page{Size: 3, Token: tok}})
	if err != nil || tok2 != "" {
		t.Fatalf("page2 tok=%q err=%v", tok2, err)
	}
	if got := append(ids(page1), ids(page2)...); !reflect.DeepEqual(got, ids(all)) {
		t.Fatalf("paged = %v, want %v", got, ids(all))
	}
	if _, _, err := s.ListOwners(ctx, storage.ListOwnersQuery{Page: storage.Page{Token: "!!"}}); err == nil {
		t.Fatal("ListOwners bad token: want error")
	}
}

func TestOrgMembers(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	alice := mustCreateUser(t, s, "alice")
	bob := mustCreateUser(t, s, "bob")
	acme := mustCreateOrg(t, s, "acme", baseTime)
	beta := mustCreateOrg(t, s, "beta", baseTime)

	m1 := storage.OrgMember{OrgID: acme.ID, UserID: alice.ID, Role: storage.OrgRoleMember,
		CreateTime: baseTime, UpdateTime: baseTime}
	if err := s.PutOrgMember(ctx, m1); err != nil {
		t.Fatalf("PutOrgMember insert: %v", err)
	}
	got, err := s.GetOrgMember(ctx, acme.ID, alice.ID)
	if err != nil || got != m1 {
		t.Fatalf("GetOrgMember = %+v, %v; want %+v", got, err, m1)
	}

	// Update keeps CreateTime.
	upd := m1
	upd.Role = storage.OrgRoleOwner
	upd.CreateTime = baseTime.Add(time.Hour)
	upd.UpdateTime = baseTime.Add(2 * time.Hour)
	if err := s.PutOrgMember(ctx, upd); err != nil {
		t.Fatalf("PutOrgMember update: %v", err)
	}
	got, err = s.GetOrgMember(ctx, acme.ID, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := upd
	want.CreateTime = baseTime
	if got != want {
		t.Fatalf("after update = %+v, want %+v", got, want)
	}

	// Not-found cases: user-kind org id, unknown org, unknown user.
	for name, m := range map[string]storage.OrgMember{
		"user as org":  {OrgID: bob.ID, UserID: alice.ID, Role: storage.OrgRoleMember},
		"unknown org":  {OrgID: "missing", UserID: alice.ID, Role: storage.OrgRoleMember},
		"unknown user": {OrgID: acme.ID, UserID: "missing", Role: storage.OrgRoleMember},
		"org as user":  {OrgID: acme.ID, UserID: beta.ID, Role: storage.OrgRoleMember},
	} {
		if err := s.PutOrgMember(ctx, m); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("PutOrgMember %s err = %v, want ErrNotFound", name, err)
		}
	}
	if _, err := s.GetOrgMember(ctx, acme.ID, bob.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetOrgMember non-member err = %v", err)
	}

	m2 := storage.OrgMember{OrgID: acme.ID, UserID: bob.ID, Role: storage.OrgRoleMember,
		CreateTime: baseTime.Add(time.Second), UpdateTime: baseTime.Add(time.Second)}
	m3 := storage.OrgMember{OrgID: beta.ID, UserID: alice.ID, Role: storage.OrgRoleMember,
		CreateTime: baseTime.Add(-time.Second), UpdateTime: baseTime}
	for _, m := range []storage.OrgMember{m2, m3} {
		if err := s.PutOrgMember(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	members, err := s.ListOrgMembers(ctx, acme.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 2 || members[0].UserID != alice.ID || members[1].UserID != bob.ID {
		t.Fatalf("ListOrgMembers = %+v", members)
	}
	memberships, err := s.ListUserOrgMemberships(ctx, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(memberships) != 2 || memberships[0].OrgID != beta.ID || memberships[1].OrgID != acme.ID {
		t.Fatalf("ListUserOrgMemberships = %+v", memberships)
	}
	if none, err := s.ListOrgMembers(ctx, "missing"); err != nil || len(none) != 0 {
		t.Fatalf("ListOrgMembers missing = %v, %v", none, err)
	}

	if err := s.DeleteOrgMember(ctx, acme.ID, bob.ID); err != nil {
		t.Fatalf("DeleteOrgMember: %v", err)
	}
	if err := s.DeleteOrgMember(ctx, acme.ID, bob.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("DeleteOrgMember again err = %v, want ErrNotFound", err)
	}
}

func TestUserPasswordHash(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	u := mustCreateUser(t, s, "alice")
	if h, err := s.GetUserPasswordHash(ctx, u.ID); err != nil || h != "" {
		t.Fatalf("initial hash = %q, %v", h, err)
	}
	at := baseTime.Add(time.Hour)
	if err := s.SetUserPasswordHash(ctx, u.ID, "pbkdf2-sha256$1$x$y", at); err != nil {
		t.Fatalf("SetUserPasswordHash: %v", err)
	}
	if h, err := s.GetUserPasswordHash(ctx, u.ID); err != nil || h != "pbkdf2-sha256$1$x$y" {
		t.Fatalf("hash = %q, %v", h, err)
	}
	if got, _ := s.GetUserByID(ctx, u.ID); !got.UpdateTime.Equal(at) {
		t.Fatalf("UpdateTime = %v, want %v", got.UpdateTime, at)
	}
	if err := s.SetUserPasswordHash(ctx, u.ID, "", at); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if h, err := s.GetUserPasswordHash(ctx, u.ID); err != nil || h != "" {
		t.Fatalf("cleared hash = %q, %v", h, err)
	}
	if err := s.SetUserPasswordHash(ctx, "missing", "x", at); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("Set missing err = %v", err)
	}
	if _, err := s.GetUserPasswordHash(ctx, "missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("Get missing err = %v", err)
	}
	org := mustCreateOrg(t, s, "acme", baseTime)
	if _, err := s.GetUserPasswordHash(ctx, org.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("Get org err = %v", err)
	}
}

func TestGetTokenByID(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	u := mustCreateUser(t, s, "alice")
	expire := baseTime.Add(time.Hour)
	tok := storage.Token{ID: storage.NewID(), UserID: u.ID, Hash: tokenHash("one"), Note: "n",
		Scope: storage.TokenScopeWrite, CreateTime: baseTime, ExpireTime: &expire}
	if err := s.CreateToken(ctx, tok); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetTokenByID(ctx, tok.ID)
	if err != nil || !reflect.DeepEqual(got, tok) {
		t.Fatalf("GetTokenByID = %+v, %v; want %+v", got, err, tok)
	}
	if _, err := s.GetTokenByID(ctx, "missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetTokenByID missing err = %v", err)
	}
}

func TestDeviceAuthorizations(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	u := mustCreateUser(t, s, "alice")
	d := storage.DeviceAuthorization{
		ID: storage.NewID(), DeviceCodeHash: tokenHash("dev1"), UserCode: "BCDFGHJK", ClientID: "protobay-1",
		ClientName: "buf", Status: storage.DeviceAuthorizationPending, CreateTime: baseTime,
		ExpireTime: baseTime.Add(10 * time.Minute),
	}
	if err := s.CreateDeviceAuthorization(ctx, d); err != nil {
		t.Fatalf("CreateDeviceAuthorization: %v", err)
	}
	dupCode := d
	dupCode.ID = storage.NewID()
	dupCode.DeviceCodeHash = tokenHash("dev2")
	if err := s.CreateDeviceAuthorization(ctx, dupCode); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("duplicate user_code err = %v, want ErrAlreadyExists", err)
	}
	dupHash := d
	dupHash.ID = storage.NewID()
	dupHash.UserCode = "LMNPQRST"
	if err := s.CreateDeviceAuthorization(ctx, dupHash); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("duplicate hash err = %v, want ErrAlreadyExists", err)
	}

	got, err := s.GetDeviceAuthorizationByDeviceCodeHash(ctx, tokenHash("dev1"))
	if err != nil || !reflect.DeepEqual(got, d) {
		t.Fatalf("by hash = %+v, %v; want %+v", got, err, d)
	}
	got, err = s.GetDeviceAuthorizationByUserCode(ctx, "BCDFGHJK")
	if err != nil || !reflect.DeepEqual(got, d) {
		t.Fatalf("by user code = %+v, %v; want %+v", got, err, d)
	}
	if _, err := s.GetDeviceAuthorizationByUserCode(ctx, "XXXXXXXX"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("unknown user code err = %v", err)
	}
	if _, err := s.GetDeviceAuthorizationByDeviceCodeHash(ctx, tokenHash("nope")); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("unknown hash err = %v", err)
	}

	poll := baseTime.Add(time.Minute)
	upd := d
	upd.Status = storage.DeviceAuthorizationApproved
	upd.UserID = u.ID
	upd.LastPollTime = &poll
	upd.ClientName = "ignored"
	if err := s.UpdateDeviceAuthorization(ctx, upd); err != nil {
		t.Fatalf("UpdateDeviceAuthorization: %v", err)
	}
	got, err = s.GetDeviceAuthorizationByUserCode(ctx, "BCDFGHJK")
	if err != nil {
		t.Fatal(err)
	}
	want := upd
	want.ClientName = "buf"
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("after update = %+v, want %+v", got, want)
	}
	if err := s.UpdateDeviceAuthorization(ctx, storage.DeviceAuthorization{ID: "missing",
		Status: storage.DeviceAuthorizationDenied}); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("update missing err = %v", err)
	}

	d2 := storage.DeviceAuthorization{
		ID: storage.NewID(), DeviceCodeHash: tokenHash("dev3"), UserCode: "VWXZBCDF", ClientID: "protobay-2",
		Status: storage.DeviceAuthorizationPending, CreateTime: baseTime, ExpireTime: baseTime.Add(time.Hour),
	}
	if err := s.CreateDeviceAuthorization(ctx, d2); err != nil {
		t.Fatal(err)
	}
	n, err := s.DeleteExpiredDeviceAuthorizations(ctx, baseTime.Add(30*time.Minute))
	if err != nil || n != 1 {
		t.Fatalf("DeleteExpired = %d, %v; want 1", n, err)
	}
	if _, err := s.GetDeviceAuthorizationByUserCode(ctx, "BCDFGHJK"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expired row still present: %v", err)
	}
	if _, err := s.GetDeviceAuthorizationByUserCode(ctx, "VWXZBCDF"); err != nil {
		t.Fatalf("unexpired row deleted: %v", err)
	}
	if n, err := s.DeleteExpiredDeviceAuthorizations(ctx, baseTime); err != nil || n != 0 {
		t.Fatalf("DeleteExpired none = %d, %v", n, err)
	}
}
