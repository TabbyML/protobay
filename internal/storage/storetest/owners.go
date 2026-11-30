package storetest

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/icycodes/protobuf-registry/internal/storage"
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
		CreateTime: baseTime, ExpireTime: &expire}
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
		CreateTime: baseTime, ExpireTime: &expire, LastUsedTime: &used}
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
