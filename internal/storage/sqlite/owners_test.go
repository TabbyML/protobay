package sqlite

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/icycodes/protobay/internal/storage"
)

func TestOwnerCRUD(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	o := storage.Owner{ID: storage.NewID(), Name: "Acme", Kind: storage.OwnerKindOrganization,
		Description: "org", CreateTime: baseTime, UpdateTime: baseTime.Add(time.Second)}
	if err := s.CreateOwner(ctx, o); err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	got, err := s.GetOwnerByID(ctx, o.ID)
	if err != nil {
		t.Fatalf("GetOwnerByID: %v", err)
	}
	if got != o {
		t.Fatalf("GetOwnerByID = %+v, want %+v", got, o)
	}
	got, err = s.GetOwnerByName(ctx, "aCmE")
	if err != nil {
		t.Fatalf("GetOwnerByName case-insensitive: %v", err)
	}
	if got.ID != o.ID || got.Name != "Acme" {
		t.Fatalf("GetOwnerByName = %+v", got)
	}

	dup := o
	dup.ID = storage.NewID()
	dup.Name = "ACME"
	if err := s.CreateOwner(ctx, dup); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("CreateOwner case-insensitive dup err = %v, want ErrAlreadyExists", err)
	}
	if _, err := s.GetOwnerByID(ctx, "missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetOwnerByID missing err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetOwnerByName(ctx, "missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetOwnerByName missing err = %v, want ErrNotFound", err)
	}
}

func TestUserCRUD(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	u := storage.User{ID: storage.NewID(), Username: "Alice", Admin: true, CreateTime: baseTime, UpdateTime: baseTime}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	owner, err := s.GetOwnerByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetOwnerByID for user: %v", err)
	}
	if owner.Kind != storage.OwnerKindUser || owner.Name != "Alice" {
		t.Fatalf("user owner = %+v, want kind=user name=Alice", owner)
	}

	got, err := s.GetUserByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if got != u {
		t.Fatalf("GetUserByID = %+v, want %+v", got, u)
	}
	got, err = s.GetUserByUsername(ctx, "alice")
	if err != nil || got.ID != u.ID {
		t.Fatalf("GetUserByUsername case-insensitive = %+v, %v", got, err)
	}

	// Username collides with existing owner names regardless of case or kind.
	if err := s.CreateUser(ctx, storage.User{ID: storage.NewID(), Username: "ALICE",
		CreateTime: baseTime, UpdateTime: baseTime}); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("CreateUser dup err = %v, want ErrAlreadyExists", err)
	}
	if err := s.CreateOwner(ctx, storage.Owner{ID: storage.NewID(), Name: "alice",
		Kind: storage.OwnerKindOrganization, CreateTime: baseTime, UpdateTime: baseTime}); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("CreateOwner colliding with user err = %v, want ErrAlreadyExists", err)
	}
	if n := countRows(t, s, "owners"); n != 1 {
		t.Fatalf("owners = %d after failed CreateUser, want 1", n)
	}

	// Organizations are not users.
	org := storage.Owner{ID: storage.NewID(), Name: "org", Kind: storage.OwnerKindOrganization,
		CreateTime: baseTime, UpdateTime: baseTime}
	if err := s.CreateOwner(ctx, org); err != nil {
		t.Fatal(err)
	}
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
	if err != nil {
		t.Fatal(err)
	}
	if got != updated {
		t.Fatalf("after UpdateUser = %+v, want %+v", got, updated)
	}
	if err := s.UpdateUser(ctx, storage.User{ID: "missing"}); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("UpdateUser missing err = %v, want ErrNotFound", err)
	}
}

func TestDeleteUserNoOrphanedRows(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)

	u := storage.User{ID: storage.NewID(), Username: "alice", CreateTime: baseTime, UpdateTime: baseTime}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateToken(ctx, storage.Token{
		ID: storage.NewID(), UserID: u.ID, Hash: make([]byte, 32), Note: "t", CreateTime: baseTime,
	}); err != nil {
		t.Fatal(err)
	}
	m := storage.Module{
		ID: storage.NewID(), OwnerID: u.ID, Name: "mod", Visibility: storage.VisibilityPublic,
		CreateTime: baseTime, UpdateTime: baseTime,
	}
	if err := s.CreateModule(ctx, m); err != nil {
		t.Fatal(err)
	}
	c := storage.Commit{
		ID: storage.NewID(), OwnerID: u.ID, ModuleID: m.ID,
		B5Digest: make([]byte, 64), B4Digest: make([]byte, 64), V1BufYAMLDigest: make([]byte, 64),
		CreatedByUserID: u.ID, CreateTime: baseTime,
		Files: []storage.CommitFile{{Path: "a.proto", Type: storage.FileTypeProto, Digest: make([]byte, 64)}},
	}
	if err := s.CreateCommit(ctx, c); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpsertLabel(ctx, m.ID, "main", c.ID, u.ID, baseTime); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateExternalIdentity(ctx, storage.ExternalIdentity{
		Provider: "github", Subject: "1", UserID: u.ID, CreateTime: baseTime,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateDeviceAuthorization(ctx, storage.DeviceAuthorization{
		ID: storage.NewID(), DeviceCodeHash: make([]byte, 32), UserCode: "ABCDEFGH",
		ClientID: "cli", Status: storage.DeviceAuthorizationApproved, UserID: u.ID,
		CreateTime: baseTime, ExpireTime: baseTime.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	if err := s.DeleteUser(ctx, u.ID); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}

	for _, table := range []string{
		"owners", "users", "tokens", "modules", "commits",
		"commit_files", "commit_deps", "labels", "label_history",
		"org_members", "external_identities", "device_authorizations",
	} {
		if n := countRows(t, s, table); n != 0 {
			t.Errorf("table %s has %d orphaned row(s) after DeleteUser, want 0", table, n)
		}
	}
}
