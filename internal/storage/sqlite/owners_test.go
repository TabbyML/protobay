package sqlite

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/icycodes/protobuf-registry/internal/storage"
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
