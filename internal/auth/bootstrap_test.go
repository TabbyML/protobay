package auth_test

import (
	"context"
	"testing"

	"github.com/icycodes/protobuf-registry/internal/auth"
)

func TestEnsureAdminIdempotentAndPromotesExisting(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()

	// 1. Creates default "admin" when username is empty.
	first, err := auth.EnsureAdmin(ctx, store, "")
	if err != nil {
		t.Fatalf("EnsureAdmin create: %v", err)
	}
	if first.Username != "admin" || !first.Admin || first.ID == "" {
		t.Fatalf("unexpected bootstrapped admin: %+v", first)
	}

	// 2. Idempotent second call returns the same user.
	second, err := auth.EnsureAdmin(ctx, store, "admin")
	if err != nil {
		t.Fatalf("EnsureAdmin idempotent: %v", err)
	}
	if second.ID != first.ID || !second.Admin {
		t.Fatalf("EnsureAdmin not idempotent: got %+v, want ID %s", second, first.ID)
	}

	// 3. Promotes an existing non-admin user of that name.
	regular, err := auth.CreateUser(ctx, store, "ops-admin", false)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if regular.Admin {
		t.Fatal("expected regular user to start non-admin")
	}

	promoted, err := auth.EnsureAdmin(ctx, store, "ops-admin")
	if err != nil {
		t.Fatalf("EnsureAdmin promote: %v", err)
	}
	if promoted.ID != regular.ID || !promoted.Admin {
		t.Fatalf("expected promotion of %s, got %+v", regular.ID, promoted)
	}

	// Verify persisted state in store.
	persisted, err := store.GetUserByID(ctx, regular.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if !persisted.Admin {
		t.Fatalf("persisted user Admin = false, want true")
	}
}
