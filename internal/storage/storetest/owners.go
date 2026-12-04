package storetest

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/icycodes/protobay/internal/storage"
)

func testOwnerCRUD(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	o := storage.Owner{ID: storage.NewID(), Name: "Acme", Kind: storage.OwnerKindOrganization,
		Description: "org", CreateTime: baseTime, UpdateTime: baseTime.Add(time.Second)}
	if err := s.CreateOwner(ctx, o); err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	got, err := s.GetOwnerByID(ctx, o.ID)
	if err != nil || got != o {
		t.Fatalf("GetOwnerByID = %+v, %v; want %+v", got, err, o)
	}
	got, err = s.GetOwnerByName(ctx, "aCmE")
	if err != nil || got.ID != o.ID || got.Name != "Acme" {
		t.Fatalf("GetOwnerByName case-insensitive = %+v, %v", got, err)
	}

	dup := o
	dup.ID = storage.NewID()
	dup.Name = "ACME"
	if err := s.CreateOwner(ctx, dup); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("CreateOwner case-insensitive dup err = %v, want ErrAlreadyExists", err)
	}
	sameID := o
	sameID.Name = "other"
	if err := s.CreateOwner(ctx, sameID); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("CreateOwner duplicate id err = %v, want ErrAlreadyExists", err)
	}
	if _, err := s.GetOwnerByID(ctx, "missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetOwnerByID missing err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetOwnerByName(ctx, "missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetOwnerByName missing err = %v, want ErrNotFound", err)
	}
}

func testUserCRUD(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	u := storage.User{ID: storage.NewID(), Username: "Alice", Admin: true, CreateTime: baseTime, UpdateTime: baseTime}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	owner, err := s.GetOwnerByID(ctx, u.ID)
	if err != nil || owner.Kind != storage.OwnerKindUser || owner.Name != "Alice" {
		t.Fatalf("user owner = %+v, %v; want kind=user name=Alice", owner, err)
	}
	got, err := s.GetUserByID(ctx, u.ID)
	if err != nil || got != u {
		t.Fatalf("GetUserByID = %+v, %v; want %+v", got, err, u)
	}
	got, err = s.GetUserByUsername(ctx, "alice")
	if err != nil || got.ID != u.ID {
		t.Fatalf("GetUserByUsername case-insensitive = %+v, %v", got, err)
	}

	// Usernames collide with owner names regardless of case or kind, and a
	// failed CreateUser leaves no owner row behind.
	dupID := storage.NewID()
	if err := s.CreateUser(ctx, storage.User{ID: dupID, Username: "ALICE",
		CreateTime: baseTime, UpdateTime: baseTime}); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("CreateUser dup err = %v, want ErrAlreadyExists", err)
	}
	if _, err := s.GetOwnerByID(ctx, dupID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("owner of failed CreateUser present: %v", err)
	}
	if err := s.CreateOwner(ctx, storage.Owner{ID: storage.NewID(), Name: "alice",
		Kind: storage.OwnerKindOrganization, CreateTime: baseTime, UpdateTime: baseTime}); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("CreateOwner colliding with user err = %v, want ErrAlreadyExists", err)
	}

	// Organizations are not users.
	mustCreateOrg(t, s, "org", baseTime)
	if _, err := s.GetUserByUsername(ctx, "org"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetUserByUsername(org) err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetUserByID(ctx, "missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetUserByID missing err = %v, want ErrNotFound", err)
	}

	updated := u
	updated.Admin = false
	updated.Deactivated = true
	updated.UpdateTime = baseTime.Add(time.Hour)
	if err := s.UpdateUser(ctx, updated); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	got, err = s.GetUserByID(ctx, u.ID)
	if err != nil || got != updated {
		t.Fatalf("after UpdateUser = %+v, %v; want %+v", got, err, updated)
	}
	if err := s.UpdateUser(ctx, storage.User{ID: "missing"}); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("UpdateUser missing err = %v, want ErrNotFound", err)
	}
}

func testListUsers(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()

	got, err := s.ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers empty: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("ListUsers empty = %+v, want none", got)
	}

	// Organizations must not appear in ListUsers.
	mustCreateOrg(t, s, "acme", baseTime)

	charlie := storage.User{ID: storage.NewID(), Username: "charlie", Admin: false, Deactivated: true,
		CreateTime: baseTime.Add(2 * time.Second), UpdateTime: baseTime.Add(5 * time.Second)}
	alice := storage.User{ID: storage.NewID(), Username: "Alice", Admin: true, Deactivated: false,
		CreateTime: baseTime, UpdateTime: baseTime.Add(time.Second)}
	bob := storage.User{ID: storage.NewID(), Username: "bob", Admin: false, Deactivated: false,
		CreateTime: baseTime.Add(time.Second), UpdateTime: baseTime.Add(3 * time.Second)}

	for _, u := range []storage.User{charlie, alice, bob} {
		if err := s.CreateUser(ctx, u); err != nil {
			t.Fatalf("CreateUser(%s): %v", u.Username, err)
		}
	}

	got, err = s.ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	want := []storage.User{alice, bob, charlie}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ListUsers = %+v, want %+v", got, want)
	}
}

func testListInactiveUsers(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	cutoff := baseTime.Add(30 * 24 * time.Hour)

	// Empty store returns no inactive users.
	got, err := s.ListInactiveUsers(ctx, cutoff)
	if err != nil {
		t.Fatalf("ListInactiveUsers empty: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("ListInactiveUsers empty = %+v, want none", got)
	}

	// Old organization is never returned.
	org := mustCreateOrg(t, s, "acme", baseTime)

	createUser := func(u storage.User) storage.User {
		t.Helper()
		if err := s.CreateUser(ctx, u); err != nil {
			t.Fatalf("CreateUser(%s): %v", u.Username, err)
		}
		return u
	}

	// 1. Old admin user: must never be returned.
	createUser(storage.User{
		ID: storage.NewID(), Username: "oldadmin", Admin: true,
		CreateTime: baseTime, UpdateTime: baseTime,
	})

	// 2. Newly created user (at exact cutoff boundary): strictly before cutoff, so NOT inactive.
	createUser(storage.User{
		ID: storage.NewID(), Username: "boundary",
		CreateTime: cutoff, UpdateTime: cutoff,
	})
	// Newly created user after cutoff: NOT inactive.
	createUser(storage.User{
		ID: storage.NewID(), Username: "fresh",
		CreateTime: cutoff.Add(time.Hour), UpdateTime: cutoff.Add(time.Hour),
	})

	// 3. Old user recently deactivated (UpdateTime bumped >= cutoff): NOT inactive.
	deactRecent := createUser(storage.User{
		ID: storage.NewID(), Username: "deact-recent",
		CreateTime: baseTime, UpdateTime: baseTime,
	})
	deactRecent.Deactivated = true
	deactRecent.UpdateTime = cutoff.Add(time.Minute)
	if err := s.UpdateUser(ctx, deactRecent); err != nil {
		t.Fatalf("UpdateUser(deact-recent): %v", err)
	}

	// 4. Old user with an old token whose LastUsedTime is recent: NOT inactive.
	tokUsedRecent := createUser(storage.User{
		ID: storage.NewID(), Username: "tok-used-recent",
		CreateTime: baseTime, UpdateTime: baseTime,
	})
	tok1 := storage.Token{
		ID: storage.NewID(), UserID: tokUsedRecent.ID, Hash: hash32("tok-used-recent"),
		CreateTime: baseTime.Add(time.Hour),
	}
	if err := s.CreateToken(ctx, tok1); err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	if err := s.TouchToken(ctx, tok1.ID, cutoff.Add(time.Second)); err != nil {
		t.Fatalf("TouchToken: %v", err)
	}

	// 5. Old user with a recently created (unused) token: NOT inactive.
	tokCreatedRecent := createUser(storage.User{
		ID: storage.NewID(), Username: "tok-created-recent",
		CreateTime: baseTime, UpdateTime: baseTime,
	})
	if err := s.CreateToken(ctx, storage.Token{
		ID: storage.NewID(), UserID: tokCreatedRecent.ID, Hash: hash32("tok-created-recent"),
		CreateTime: cutoff.Add(time.Second),
	}); err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	// 6. Old user who recently authored a commit on an org module: NOT inactive.
	orgCommitter := createUser(storage.User{
		ID: storage.NewID(), Username: "org-committer",
		CreateTime: baseTime, UpdateTime: baseTime,
	})
	orgMod := mustCreateModule(t, s, org.ID, "shared")
	mustCreateCommit(t, s, newCommit(orgMod, orgCommitter.ID, "org-recent", cutoff.Add(time.Minute)))

	// 7. Old user with a recent commit on their own module: NOT inactive.
	ownCommitter := createUser(storage.User{
		ID: storage.NewID(), Username: "own-committer",
		CreateTime: baseTime, UpdateTime: baseTime,
	})
	ownMod := mustCreateModule(t, s, ownCommitter.ID, "personal")
	mustCreateCommit(t, s, newCommit(ownMod, ownCommitter.ID, "own-recent", cutoff.Add(time.Minute)))

	// 8. Inactive user A: no modules, no tokens, only old create/update time.
	idleBare := createUser(storage.User{
		ID: storage.NewID(), Username: "idle-bare",
		CreateTime: baseTime, UpdateTime: baseTime.Add(time.Hour),
	})

	// 9. Inactive user B: 2 modules, 2 tokens (one touched, one untouched), old commit;
	// max activity is the touched token's LastUsedTime.
	idleTokMax := createUser(storage.User{
		ID: storage.NewID(), Username: "idle-tok",
		CreateTime: baseTime, UpdateTime: baseTime,
	})
	m1 := mustCreateModule(t, s, idleTokMax.ID, "mod1")
	mustCreateModule(t, s, idleTokMax.ID, "mod2")
	mustCreateCommit(t, s, newCommit(m1, idleTokMax.ID, "idle-tok-c1", baseTime.Add(2*time.Hour)))
	tokOldA := storage.Token{
		ID: storage.NewID(), UserID: idleTokMax.ID, Hash: hash32("idle-tok-a"),
		CreateTime: baseTime.Add(3 * time.Hour),
	}
	tokOldB := storage.Token{
		ID: storage.NewID(), UserID: idleTokMax.ID, Hash: hash32("idle-tok-b"),
		CreateTime: baseTime.Add(4 * time.Hour),
	}
	if err := s.CreateToken(ctx, tokOldA); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateToken(ctx, tokOldB); err != nil {
		t.Fatal(err)
	}
	tokUsedAt := baseTime.Add(5 * time.Hour)
	if err := s.TouchToken(ctx, tokOldA.ID, tokUsedAt); err != nil {
		t.Fatal(err)
	}

	// 10. Inactive user C: 1 module, 0 tokens, max activity is commit CreateTime.
	idleCommitMax := createUser(storage.User{
		ID: storage.NewID(), Username: "idle-commit",
		CreateTime: baseTime, UpdateTime: baseTime,
	})
	mc := mustCreateModule(t, s, idleCommitMax.ID, "lib")
	commitAt := baseTime.Add(10 * time.Hour)
	mustCreateCommit(t, s, newCommit(mc, idleCommitMax.ID, "idle-commit-c1", commitAt))

	got, err = s.ListInactiveUsers(ctx, cutoff)
	if err != nil {
		t.Fatalf("ListInactiveUsers: %v", err)
	}
	want := []storage.InactiveUser{
		{
			User:         idleBare,
			LastActivity: baseTime.Add(time.Hour),
			ModuleCount:  0,
			TokenCount:   0,
		},
		{
			User:         idleTokMax,
			LastActivity: tokUsedAt,
			ModuleCount:  2,
			TokenCount:   2,
		},
		{
			User:         idleCommitMax,
			LastActivity: commitAt,
			ModuleCount:  1,
			TokenCount:   0,
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ListInactiveUsers =\n%+v\nwant:\n%+v", got, want)
	}
}

func testDeleteUser(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()

	// Missing user => ErrNotFound.
	if err := s.DeleteUser(ctx, "missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("DeleteUser(missing) err = %v, want ErrNotFound", err)
	}

	// Organizations cannot be deleted with DeleteUser => ErrNotFound and org stays intact.
	org := mustCreateOrg(t, s, "acme", baseTime)
	if err := s.DeleteUser(ctx, org.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("DeleteUser(org) err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetOwnerByID(ctx, org.ID); err != nil {
		t.Fatalf("org missing after DeleteUser(org): %v", err)
	}

	alice := mustCreateUser(t, s, "alice")
	bob := mustCreateUser(t, s, "bob")

	// Tokens for alice and bob.
	aliceTok := storage.Token{ID: storage.NewID(), UserID: alice.ID, Hash: hash32("alice-tok"), Note: "laptop", CreateTime: baseTime}
	bobTok := storage.Token{ID: storage.NewID(), UserID: bob.ID, Hash: hash32("bob-tok"), Note: "ci", CreateTime: baseTime}
	if err := s.CreateToken(ctx, aliceTok); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateToken(ctx, bobTok); err != nil {
		t.Fatal(err)
	}

	// Two modules owned by alice, where m2 depends on m1 (internal cross-module dep),
	// with files, commits, and labels + label history.
	m1 := mustCreateModule(t, s, alice.ID, "base")
	m2 := mustCreateModule(t, s, alice.ID, "app")
	c1 := newCommit(m1, alice.ID, "alice-c1", baseTime)
	c1.Files = []storage.CommitFile{{Path: "base.proto", Type: storage.FileTypeProto, Digest: digest("base-file")}}
	mustCreateCommit(t, s, c1)

	c2 := newCommit(m2, alice.ID, "alice-c2", baseTime.Add(time.Second))
	c2.Files = []storage.CommitFile{{Path: "app.proto", Type: storage.FileTypeProto, Digest: digest("app-file")}}
	c2.Deps = []storage.CommitDep{{CommitID: c1.ID, Direct: true}}
	mustCreateCommit(t, s, c2)

	aliceLabel, err := s.UpsertLabel(ctx, m2.ID, "main", c2.ID, alice.ID, baseTime.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}

	// Bob also has his own module/commit.
	bobMod := mustCreateModule(t, s, bob.ID, "bobmod")
	bobCommit := mustCreateCommit(t, s, newCommit(bobMod, bob.ID, "bob-c1", baseTime))

	// Org memberships for alice and bob; alice also authors a commit and label in the org's module.
	if err := s.PutOrgMember(ctx, storage.OrgMember{OrgID: org.ID, UserID: alice.ID, Role: storage.OrgRoleOwner, CreateTime: baseTime, UpdateTime: baseTime}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutOrgMember(ctx, storage.OrgMember{OrgID: org.ID, UserID: bob.ID, Role: storage.OrgRoleMember, CreateTime: baseTime, UpdateTime: baseTime}); err != nil {
		t.Fatal(err)
	}
	orgMod := mustCreateModule(t, s, org.ID, "shared")
	orgCommit := mustCreateCommit(t, s, newCommit(orgMod, alice.ID, "org-c1", baseTime))
	orgLabel, err := s.UpsertLabel(ctx, orgMod.ID, "main", orgCommit.ID, alice.ID, baseTime)
	if err != nil {
		t.Fatal(err)
	}

	// External identities for alice and bob.
	if err := s.CreateExternalIdentity(ctx, storage.ExternalIdentity{Provider: "github", Subject: "alice-sub", UserID: alice.ID, CreateTime: baseTime}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateExternalIdentity(ctx, storage.ExternalIdentity{Provider: "github", Subject: "bob-sub", UserID: bob.ID, CreateTime: baseTime}); err != nil {
		t.Fatal(err)
	}

	// Device authorizations for alice and bob.
	aliceDev := storage.DeviceAuthorization{
		ID: storage.NewID(), DeviceCodeHash: hash32("alice-dev"), UserCode: "ALICECOD",
		ClientID: "c1", ClientName: "buf", Status: storage.DeviceAuthorizationApproved,
		UserID: alice.ID, CreateTime: baseTime, ExpireTime: baseTime.Add(time.Hour),
	}
	bobDev := storage.DeviceAuthorization{
		ID: storage.NewID(), DeviceCodeHash: hash32("bob-dev"), UserCode: "BOBCODE1",
		ClientID: "c2", ClientName: "buf", Status: storage.DeviceAuthorizationApproved,
		UserID: bob.ID, CreateTime: baseTime, ExpireTime: baseTime.Add(time.Hour),
	}
	if err := s.CreateDeviceAuthorization(ctx, aliceDev); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateDeviceAuthorization(ctx, bobDev); err != nil {
		t.Fatal(err)
	}

	// Delete alice.
	if err := s.DeleteUser(ctx, alice.ID); err != nil {
		t.Fatalf("DeleteUser(alice): %v", err)
	}
	// Deleting again returns ErrNotFound.
	if err := s.DeleteUser(ctx, alice.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("DeleteUser(alice) twice err = %v, want ErrNotFound", err)
	}

	// Alice user & owner rows are gone.
	if _, err := s.GetUserByID(ctx, alice.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetUserByID(alice) err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetUserByUsername(ctx, "alice"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetUserByUsername(alice) err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetOwnerByID(ctx, alice.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetOwnerByID(alice) err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetOwnerByName(ctx, "alice"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetOwnerByName(alice) err = %v, want ErrNotFound", err)
	}

	// Tokens cascaded.
	if _, err := s.GetTokenByID(ctx, aliceTok.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetTokenByID(aliceTok) err = %v, want ErrNotFound", err)
	}
	if toks, err := s.ListTokensForUser(ctx, alice.ID); err != nil || len(toks) != 0 {
		t.Fatalf("ListTokensForUser(alice) = %+v, %v; want empty", toks, err)
	}

	// Modules, commits, labels cascaded.
	for _, mid := range []string{m1.ID, m2.ID} {
		if _, err := s.GetModuleByID(ctx, mid); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("GetModuleByID(%s) err = %v, want ErrNotFound", mid, err)
		}
	}
	for _, cid := range []string{c1.ID, c2.ID} {
		if _, err := s.GetCommit(ctx, cid); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("GetCommit(%s) err = %v, want ErrNotFound", cid, err)
		}
	}
	if _, err := s.GetLabelByID(ctx, aliceLabel.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetLabelByID(aliceLabel) err = %v, want ErrNotFound", err)
	}

	// Org membership cascaded; org commit and label preserved with cleared user attribution.
	members, err := s.ListOrgMembers(ctx, org.ID)
	if err != nil || len(members) != 1 || members[0].UserID != bob.ID {
		t.Fatalf("ListOrgMembers after delete = %+v, %v; want only bob", members, err)
	}
	gotOrgCommit, err := s.GetCommit(ctx, orgCommit.ID)
	if err != nil || gotOrgCommit.CreatedByUserID != "" {
		t.Fatalf("orgCommit after delete = %+v, %v; want empty CreatedByUserID", gotOrgCommit, err)
	}
	gotOrgLabel, err := s.GetLabelByID(ctx, orgLabel.ID)
	if err != nil || gotOrgLabel.UpdatedByUserID != "" {
		t.Fatalf("orgLabel after delete = %+v, %v; want empty UpdatedByUserID", gotOrgLabel, err)
	}

	// External identity and device authorization cascaded.
	if _, err := s.GetExternalIdentity(ctx, "github", "alice-sub"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetExternalIdentity(alice) err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetExternalIdentityByUser(ctx, alice.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetExternalIdentityByUser(alice) err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetDeviceAuthorizationByUserCode(ctx, aliceDev.UserCode); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetDeviceAuthorization(alice) err = %v, want ErrNotFound", err)
	}

	// Bob and all of bob's data remain untouched.
	users, err := s.ListUsers(ctx)
	if err != nil || len(users) != 1 || users[0].ID != bob.ID {
		t.Fatalf("ListUsers after delete = %+v, %v; want only bob", users, err)
	}
	if _, err := s.GetTokenByID(ctx, bobTok.ID); err != nil {
		t.Fatalf("bobTok missing: %v", err)
	}
	if _, err := s.GetCommit(ctx, bobCommit.ID); err != nil {
		t.Fatalf("bobCommit missing: %v", err)
	}
	if _, err := s.GetExternalIdentity(ctx, "github", "bob-sub"); err != nil {
		t.Fatalf("bob external identity missing: %v", err)
	}
	if _, err := s.GetDeviceAuthorizationByUserCode(ctx, bobDev.UserCode); err != nil {
		t.Fatalf("bob device auth missing: %v", err)
	}

	// ErrInUse: deleting a user whose module commit is depended on by another owner's commit
	// fails with ErrInUse and leaves the user and their data intact.
	carol := mustCreateUser(t, s, "carol")
	carolMod := mustCreateModule(t, s, carol.ID, "lib")
	carolCommit := mustCreateCommit(t, s, newCommit(carolMod, carol.ID, "carol-c1", baseTime))
	bobDep := newCommit(bobMod, bob.ID, "bob-c2", baseTime.Add(time.Minute))
	bobDep.Deps = []storage.CommitDep{{CommitID: carolCommit.ID, Direct: true}}
	mustCreateCommit(t, s, bobDep)

	if err := s.DeleteUser(ctx, carol.ID); !errors.Is(err, storage.ErrInUse) {
		t.Fatalf("DeleteUser(carol) with external dependent err = %v, want ErrInUse", err)
	}
	if _, err := s.GetUserByID(ctx, carol.ID); err != nil {
		t.Fatalf("carol removed despite ErrInUse: %v", err)
	}
	if _, err := s.GetCommit(ctx, carolCommit.ID); err != nil {
		t.Fatalf("carolCommit removed despite ErrInUse: %v", err)
	}
}

func testUpdateOwner(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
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

func testDeleteOwner(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	u := mustCreateUser(t, s, "alice")
	org := mustCreateOrg(t, s, "acme", baseTime)
	if err := s.PutOrgMember(ctx, storage.OrgMember{OrgID: org.ID, UserID: u.ID, Role: storage.OrgRoleOwner,
		CreateTime: baseTime, UpdateTime: baseTime}); err != nil {
		t.Fatal(err)
	}
	m := mustCreateModule(t, s, org.ID, "petapis")
	mustCreateCommit(t, s, newCommit(m, u.ID, "c", baseTime))

	if err := s.DeleteOwner(ctx, org.ID); !errors.Is(err, storage.ErrInUse) {
		t.Fatalf("DeleteOwner with modules err = %v, want ErrInUse", err)
	}
	if _, err := s.GetOwnerByID(ctx, org.ID); err != nil {
		t.Fatalf("org removed despite ErrInUse: %v", err)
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
	if ms, err := s.ListUserOrgMemberships(ctx, u.ID); err != nil || len(ms) != 0 {
		t.Fatalf("memberships after DeleteOwner = %+v, %v; want none (cascade)", ms, err)
	}
	if _, err := s.GetUserByID(ctx, u.ID); err != nil {
		t.Fatalf("member user deleted by cascade: %v", err)
	}
}

func testListOwners(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	alice := mustCreateUser(t, s, "alice") // baseTime
	o1 := mustCreateOrg(t, s, "AcmeCorp", baseTime.Add(1*time.Second))
	o2 := mustCreateOrg(t, s, "acme-labs", baseTime.Add(2*time.Second))
	o3 := mustCreateOrg(t, s, "other", baseTime.Add(3*time.Second))

	all, next, err := s.ListOwners(ctx, storage.ListOwnersQuery{})
	if err != nil || next != "" {
		t.Fatalf("ListOwners all: next=%q err=%v", next, err)
	}
	if want := []string{alice.ID, o1.ID, o2.ID, o3.ID}; !reflect.DeepEqual(ownerIDs(all), want) {
		t.Fatalf("ListOwners all = %v, want %v", ownerIDs(all), want)
	}
	orgs, _, err := s.ListOwners(ctx, storage.ListOwnersQuery{Kind: storage.OwnerKindOrganization, Desc: true})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{o3.ID, o2.ID, o1.ID}; !reflect.DeepEqual(ownerIDs(orgs), want) {
		t.Fatalf("ListOwners orgs desc = %v, want %v", ownerIDs(orgs), want)
	}
	users, _, err := s.ListOwners(ctx, storage.ListOwnersQuery{Kind: storage.OwnerKindUser})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{alice.ID}; !reflect.DeepEqual(ownerIDs(users), want) {
		t.Fatalf("ListOwners users = %v, want %v", ownerIDs(users), want)
	}
	byName, _, err := s.ListOwners(ctx, storage.ListOwnersQuery{NameQuery: "ACME"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{o1.ID, o2.ID}; !reflect.DeepEqual(ownerIDs(byName), want) {
		t.Fatalf("ListOwners name=ACME = %v, want %v", ownerIDs(byName), want)
	}
	byNameKind, _, err := s.ListOwners(ctx, storage.ListOwnersQuery{NameQuery: "e", Kind: storage.OwnerKindUser})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{alice.ID}; !reflect.DeepEqual(ownerIDs(byNameKind), want) {
		t.Fatalf("ListOwners name=e kind=user = %v, want %v", ownerIDs(byNameKind), want)
	}
	// LIKE wildcards are matched literally.
	for _, q := range []string{"%", "_"} {
		if got, _, err := s.ListOwners(ctx, storage.ListOwnersQuery{NameQuery: q}); err != nil || len(got) != 0 {
			t.Fatalf("ListOwners name=%q = %v, %v; want none", q, ownerIDs(got), err)
		}
	}

	page1, tok, err := s.ListOwners(ctx, storage.ListOwnersQuery{Page: storage.Page{Size: 3}})
	if err != nil || tok == "" || len(page1) != 3 {
		t.Fatalf("page1 = %d, tok=%q err=%v", len(page1), tok, err)
	}
	page2, tok2, err := s.ListOwners(ctx, storage.ListOwnersQuery{Page: storage.Page{Size: 3, Token: tok}})
	if err != nil || tok2 != "" {
		t.Fatalf("page2 tok=%q err=%v", tok2, err)
	}
	if got := append(ownerIDs(page1), ownerIDs(page2)...); !reflect.DeepEqual(got, ownerIDs(all)) {
		t.Fatalf("paged = %v, want %v", got, ownerIDs(all))
	}
	if _, _, err := s.ListOwners(ctx, storage.ListOwnersQuery{Page: storage.Page{Token: "!!"}}); err == nil {
		t.Fatal("ListOwners bad token: want error")
	}
}

func testUserPasswordHash(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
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
	if got, err := s.GetUserByID(ctx, u.ID); err != nil || !got.UpdateTime.Equal(at) {
		t.Fatalf("UpdateTime = %v, %v; want %v", got.UpdateTime, err, at)
	}
	if err := s.SetUserPasswordHash(ctx, u.ID, "", at); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if h, err := s.GetUserPasswordHash(ctx, u.ID); err != nil || h != "" {
		t.Fatalf("cleared hash = %q, %v", h, err)
	}
	if err := s.SetUserPasswordHash(ctx, "missing", "x", at); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("Set missing err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetUserPasswordHash(ctx, "missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("Get missing err = %v, want ErrNotFound", err)
	}
	org := mustCreateOrg(t, s, "acme", baseTime)
	if _, err := s.GetUserPasswordHash(ctx, org.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("Get org err = %v, want ErrNotFound", err)
	}
}

func testTokenCRUD(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	u := mustCreateUser(t, s, "alice")
	other := mustCreateUser(t, s, "bob")

	expire := baseTime.Add(24 * time.Hour)
	t1 := storage.Token{ID: storage.NewID(), UserID: u.ID, Hash: hash32("one"), Note: "ci",
		Scope: storage.TokenScopeWrite, CreateTime: baseTime, ExpireTime: &expire}
	t2 := storage.Token{ID: storage.NewID(), UserID: u.ID, Hash: hash32("two"),
		CreateTime: baseTime.Add(time.Second)}
	t3 := storage.Token{ID: storage.NewID(), UserID: other.ID, Hash: hash32("three"), CreateTime: baseTime}
	for _, tok := range []storage.Token{t1, t2, t3} {
		if err := s.CreateToken(ctx, tok); err != nil {
			t.Fatalf("CreateToken: %v", err)
		}
	}

	got, err := s.GetTokenByHash(ctx, hash32("one"))
	if err != nil || !reflect.DeepEqual(got, t1) {
		t.Fatalf("GetTokenByHash = %+v, %v; want %+v", got, err, t1)
	}
	if _, err := s.GetTokenByHash(ctx, hash32("nope")); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetTokenByHash missing err = %v, want ErrNotFound", err)
	}
	dup := t2
	dup.ID = storage.NewID()
	if err := s.CreateToken(ctx, dup); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("CreateToken duplicate hash err = %v, want ErrAlreadyExists", err)
	}

	used := baseTime.Add(time.Minute)
	if err := s.TouchToken(ctx, t2.ID, used); err != nil {
		t.Fatalf("TouchToken: %v", err)
	}
	got, err = s.GetTokenByHash(ctx, hash32("two"))
	if err != nil || got.LastUsedTime == nil || !got.LastUsedTime.Equal(used) || got.ExpireTime != nil {
		t.Fatalf("after TouchToken = %+v, %v", got, err)
	}
	if err := s.TouchToken(ctx, "missing", used); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("TouchToken missing err = %v, want ErrNotFound", err)
	}

	list, err := s.ListTokensForUser(ctx, u.ID)
	if err != nil || len(list) != 2 || list[0].ID != t1.ID || list[1].ID != t2.ID {
		t.Fatalf("ListTokensForUser = %+v, %v", list, err)
	}
	if err := s.DeleteToken(ctx, t1.ID); err != nil {
		t.Fatalf("DeleteToken: %v", err)
	}
	if err := s.DeleteToken(ctx, t1.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("DeleteToken twice err = %v, want ErrNotFound", err)
	}
	list, err = s.ListTokensForUser(ctx, u.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListTokensForUser after delete = %+v, %v", list, err)
	}
	list, err = s.ListTokensForUser(ctx, "nobody")
	if err != nil || len(list) != 0 {
		t.Fatalf("ListTokensForUser(nobody) = %+v, %v", list, err)
	}
}

func testGetTokenByID(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	u := mustCreateUser(t, s, "alice")
	expire := baseTime.Add(time.Hour)
	used := baseTime.Add(time.Minute)
	tok := storage.Token{ID: storage.NewID(), UserID: u.ID, Hash: hash32("one"), Note: "n",
		Scope: storage.TokenScopeWrite, CreateTime: baseTime, ExpireTime: &expire, LastUsedTime: &used}
	if err := s.CreateToken(ctx, tok); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetTokenByID(ctx, tok.ID)
	if err != nil || !reflect.DeepEqual(got, tok) {
		t.Fatalf("GetTokenByID = %+v, %v; want %+v", got, err, tok)
	}
	if _, err := s.GetTokenByID(ctx, "missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetTokenByID missing err = %v, want ErrNotFound", err)
	}
}

func testTokenScopes(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	u := mustCreateUser(t, s, "alice")
	org := mustCreateOrg(t, s, "acme", baseTime)

	// Empty Scope defaults to TokenScopeWrite and empty OwnerID.
	defaultTok := storage.Token{
		ID:         storage.NewID(),
		UserID:     u.ID,
		Hash:       hash32("default-scope"),
		Note:       "default",
		CreateTime: baseTime,
	}
	readTok := storage.Token{
		ID:         storage.NewID(),
		UserID:     u.ID,
		Hash:       hash32("read-scope"),
		Note:       "ci-read",
		Scope:      storage.TokenScopeRead,
		OwnerID:    org.ID,
		CreateTime: baseTime.Add(time.Second),
	}
	writeOwnerTok := storage.Token{
		ID:         storage.NewID(),
		UserID:     u.ID,
		Hash:       hash32("write-owner-scope"),
		Note:       "ci-write-org",
		Scope:      storage.TokenScopeWrite,
		OwnerID:    org.ID,
		CreateTime: baseTime.Add(2 * time.Second),
	}

	for _, tok := range []storage.Token{defaultTok, readTok, writeOwnerTok} {
		if err := s.CreateToken(ctx, tok); err != nil {
			t.Fatalf("CreateToken(%s): %v", tok.Note, err)
		}
	}

	wantDefault := defaultTok
	wantDefault.Scope = storage.TokenScopeWrite
	wantAll := []storage.Token{wantDefault, readTok, writeOwnerTok}

	for _, want := range wantAll {
		gotByHash, err := s.GetTokenByHash(ctx, want.Hash)
		if err != nil || !reflect.DeepEqual(gotByHash, want) {
			t.Fatalf("GetTokenByHash(%s) = %+v, %v; want %+v", want.Note, gotByHash, err, want)
		}
		gotByID, err := s.GetTokenByID(ctx, want.ID)
		if err != nil || !reflect.DeepEqual(gotByID, want) {
			t.Fatalf("GetTokenByID(%s) = %+v, %v; want %+v", want.Note, gotByID, err, want)
		}
	}

	list, err := s.ListTokensForUser(ctx, u.ID)
	if err != nil || !reflect.DeepEqual(list, wantAll) {
		t.Fatalf("ListTokensForUser = %+v, %v; want %+v", list, err, wantAll)
	}

	// Invalid scope is rejected by database constraint.
	badTok := storage.Token{
		ID:         storage.NewID(),
		UserID:     u.ID,
		Hash:       hash32("bad-scope"),
		Scope:      "admin",
		CreateTime: baseTime.Add(3 * time.Second),
	}
	if err := s.CreateToken(ctx, badTok); err == nil {
		t.Fatal("CreateToken with invalid scope succeeded, want error")
	}
}
