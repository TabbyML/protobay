package storetest

import (
	"context"
	"errors"
	"testing"

	"github.com/icycodes/protobay/internal/storage"
)

func testExternalIdentities(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	alice := mustCreateUser(t, s, "alice")
	bob := mustCreateUser(t, s, "bob")

	github := storage.ExternalIdentity{Provider: "github", Subject: "42", UserID: alice.ID, CreateTime: baseTime}
	if err := s.CreateExternalIdentity(ctx, github); err != nil {
		t.Fatalf("CreateExternalIdentity: %v", err)
	}
	got, err := s.GetExternalIdentity(ctx, "github", "42")
	if err != nil || got != github {
		t.Fatalf("GetExternalIdentity = %+v, %v; want %+v", got, err, github)
	}
	// Provider and subject are both part of the key.
	if _, err := s.GetExternalIdentity(ctx, "github", "99"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetExternalIdentity(other subject) err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetExternalIdentity(ctx, "gitlab", "42"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetExternalIdentity(other provider) err = %v, want ErrNotFound", err)
	}

	// A (provider, subject) pair maps to exactly one user.
	dup := github
	dup.UserID = bob.ID
	if err := s.CreateExternalIdentity(ctx, dup); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("CreateExternalIdentity dup err = %v, want ErrAlreadyExists", err)
	}
	if got, err := s.GetExternalIdentity(ctx, "github", "42"); err != nil || got.UserID != alice.ID {
		t.Fatalf("identity after dup = %+v, %v; want user %s", got, err, alice.ID)
	}

	// A different provider may link the same user (schema allows it), but the
	// by-user lookup is stable while a user has one identity.
	byUser, err := s.GetExternalIdentityByUser(ctx, alice.ID)
	if err != nil || byUser != github {
		t.Fatalf("GetExternalIdentityByUser = %+v, %v; want %+v", byUser, err, github)
	}
	if _, err := s.GetExternalIdentityByUser(ctx, bob.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetExternalIdentityByUser(none) err = %v, want ErrNotFound", err)
	}

	gitlab := storage.ExternalIdentity{Provider: "gitlab", Subject: "7", UserID: bob.ID, CreateTime: baseTime}
	if err := s.CreateExternalIdentity(ctx, gitlab); err != nil {
		t.Fatalf("CreateExternalIdentity(gitlab): %v", err)
	}
	if got, err := s.GetExternalIdentityByUser(ctx, bob.ID); err != nil || got != gitlab {
		t.Fatalf("GetExternalIdentityByUser(bob) = %+v, %v; want %+v", got, err, gitlab)
	}

	// Linking an unknown user is rejected.
	if err := s.CreateExternalIdentity(ctx, storage.ExternalIdentity{
		Provider: "github", Subject: "77", UserID: "missing", CreateTime: baseTime}); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("CreateExternalIdentity(unknown user) err = %v, want ErrNotFound", err)
	}
}
