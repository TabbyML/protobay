package storetest

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/TabbyML/protobay/internal/storage"
)

func testWebSessions(t *testing.T, s storage.MetadataStore) {
	ctx := context.Background()
	alice := mustCreateUser(t, s, "alice")
	bob := mustCreateUser(t, s, "bob")

	s1 := storage.WebSession{
		ID:        "sess-alice-1",
		UserID:    alice.ID,
		CreatedAt: baseTime,
		ExpiresAt: baseTime.Add(time.Hour),
	}
	s2 := storage.WebSession{
		ID:        "sess-alice-2",
		UserID:    alice.ID,
		CreatedAt: baseTime.Add(time.Minute),
		ExpiresAt: baseTime.Add(2 * time.Hour),
	}
	sb := storage.WebSession{
		ID:        "sess-bob-1",
		UserID:    bob.ID,
		CreatedAt: baseTime,
		ExpiresAt: baseTime.Add(30 * time.Minute),
	}

	for _, sess := range []storage.WebSession{s1, s2, sb} {
		if err := s.CreateWebSession(ctx, sess); err != nil {
			t.Fatalf("CreateWebSession(%s): %v", sess.ID, err)
		}
	}

	// Duplicate ID returns ErrAlreadyExists.
	if err := s.CreateWebSession(ctx, s1); !errors.Is(err, storage.ErrAlreadyExists) {
		t.Fatalf("duplicate CreateWebSession = %v, want ErrAlreadyExists", err)
	}
	// Unknown user returns ErrNotFound.
	if err := s.CreateWebSession(ctx, storage.WebSession{
		ID:        "sess-ghost",
		UserID:    storage.NewID(),
		CreatedAt: baseTime,
		ExpiresAt: baseTime.Add(time.Hour),
	}); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("CreateWebSession(unknown user) = %v, want ErrNotFound", err)
	}

	// GetWebSession round-trip and missing lookup.
	got, err := s.GetWebSession(ctx, s1.ID)
	if err != nil || !reflect.DeepEqual(got, s1) {
		t.Fatalf("GetWebSession(s1) = %+v, %v; want %+v", got, err, s1)
	}
	if _, err := s.GetWebSession(ctx, "missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetWebSession(missing) = %v, want ErrNotFound", err)
	}

	// DeleteWebSession deletes only the target session and is idempotent on missing IDs.
	if err := s.DeleteWebSession(ctx, s1.ID); err != nil {
		t.Fatalf("DeleteWebSession(s1): %v", err)
	}
	if err := s.DeleteWebSession(ctx, s1.ID); err != nil {
		t.Fatalf("DeleteWebSession(s1) again: %v", err)
	}
	if _, err := s.GetWebSession(ctx, s1.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetWebSession(deleted s1) = %v, want ErrNotFound", err)
	}
	if _, err := s.GetWebSession(ctx, s2.ID); err != nil {
		t.Fatalf("GetWebSession(s2) after deleting s1: %v", err)
	}

	// DeleteExpiredWebSessions deletes strictly before cutoff (boundary is not expired).
	n, err := s.DeleteExpiredWebSessions(ctx, sb.ExpiresAt)
	if err != nil || n != 0 {
		t.Fatalf("DeleteExpiredWebSessions(at expiry) = %d, %v; want 0", n, err)
	}
	n, err = s.DeleteExpiredWebSessions(ctx, sb.ExpiresAt.Add(time.Microsecond))
	if err != nil || n != 1 {
		t.Fatalf("DeleteExpiredWebSessions(after sb) = %d, %v; want 1", n, err)
	}
	if _, err := s.GetWebSession(ctx, sb.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expired bob session still present: %v", err)
	}
	if _, err := s.GetWebSession(ctx, s2.ID); err != nil {
		t.Fatalf("unexpired alice session deleted: %v", err)
	}

	// Re-create sessions for alice and bob to test DeleteUserWebSessions.
	s3 := storage.WebSession{
		ID:        "sess-alice-3",
		UserID:    alice.ID,
		CreatedAt: baseTime,
		ExpiresAt: baseTime.Add(3 * time.Hour),
	}
	sb2 := storage.WebSession{
		ID:        "sess-bob-2",
		UserID:    bob.ID,
		CreatedAt: baseTime,
		ExpiresAt: baseTime.Add(3 * time.Hour),
	}
	for _, sess := range []storage.WebSession{s3, sb2} {
		if err := s.CreateWebSession(ctx, sess); err != nil {
			t.Fatalf("CreateWebSession(%s): %v", sess.ID, err)
		}
	}
	if err := s.DeleteUserWebSessions(ctx, alice.ID); err != nil {
		t.Fatalf("DeleteUserWebSessions(alice): %v", err)
	}
	for _, id := range []string{s2.ID, s3.ID} {
		if _, err := s.GetWebSession(ctx, id); !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("alice session %s still present after DeleteUserWebSessions: %v", id, err)
		}
	}
	// Bob's session is unaffected.
	if _, err := s.GetWebSession(ctx, sb2.ID); err != nil {
		t.Fatalf("bob session affected by alice DeleteUserWebSessions: %v", err)
	}
	// DeleteUserWebSessions is a no-op when user has no sessions.
	if err := s.DeleteUserWebSessions(ctx, alice.ID); err != nil {
		t.Fatalf("DeleteUserWebSessions(alice, empty): %v", err)
	}

	// SetUserPasswordHash revokes all web sessions for that user without affecting others.
	s4 := storage.WebSession{
		ID:        "sess-alice-4",
		UserID:    alice.ID,
		CreatedAt: baseTime,
		ExpiresAt: baseTime.Add(4 * time.Hour),
	}
	if err := s.CreateWebSession(ctx, s4); err != nil {
		t.Fatalf("CreateWebSession(s4): %v", err)
	}
	if err := s.SetUserPasswordHash(ctx, alice.ID, "pbkdf2-sha256$1$salt$hash", baseTime.Add(time.Minute)); err != nil {
		t.Fatalf("SetUserPasswordHash: %v", err)
	}
	if _, err := s.GetWebSession(ctx, s4.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("alice session still present after SetUserPasswordHash: %v", err)
	}
	if _, err := s.GetWebSession(ctx, sb2.ID); err != nil {
		t.Fatalf("bob session affected by alice SetUserPasswordHash: %v", err)
	}

	// DeleteUser cascades and deletes all web sessions for the deleted user.
	s5 := storage.WebSession{
		ID:        "sess-alice-5",
		UserID:    alice.ID,
		CreatedAt: baseTime,
		ExpiresAt: baseTime.Add(5 * time.Hour),
	}
	if err := s.CreateWebSession(ctx, s5); err != nil {
		t.Fatalf("CreateWebSession(s5): %v", err)
	}
	if err := s.DeleteUser(ctx, alice.ID); err != nil {
		t.Fatalf("DeleteUser(alice): %v", err)
	}
	if _, err := s.GetWebSession(ctx, s5.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("alice session still present after DeleteUser cascade: %v", err)
	}
	if _, err := s.GetWebSession(ctx, sb2.ID); err != nil {
		t.Fatalf("bob session affected by alice DeleteUser: %v", err)
	}
}
