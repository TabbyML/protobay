package sqlite

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/icycodes/protobay/internal/storage"
)

func tokenHash(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

func TestTokenCRUD(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t)
	u := mustCreateUser(t, s, "alice")
	other := mustCreateUser(t, s, "bob")

	expire := baseTime.Add(24 * time.Hour)
	t1 := storage.Token{ID: storage.NewID(), UserID: u.ID, Hash: tokenHash("one"), Note: "ci",
		Scope: storage.TokenScopeWrite, CreateTime: baseTime, ExpireTime: &expire}
	t2 := storage.Token{ID: storage.NewID(), UserID: u.ID, Hash: tokenHash("two"),
		CreateTime: baseTime.Add(time.Second)}
	t3 := storage.Token{ID: storage.NewID(), UserID: other.ID, Hash: tokenHash("three"), CreateTime: baseTime}
	for _, tok := range []storage.Token{t1, t2, t3} {
		if err := s.CreateToken(ctx, tok); err != nil {
			t.Fatalf("CreateToken: %v", err)
		}
	}

	got, err := s.GetTokenByHash(ctx, tokenHash("one"))
	if err != nil {
		t.Fatalf("GetTokenByHash: %v", err)
	}
	if !reflect.DeepEqual(got, t1) {
		t.Fatalf("GetTokenByHash = %+v, want %+v", got, t1)
	}
	if _, err := s.GetTokenByHash(ctx, tokenHash("nope")); !errors.Is(err, storage.ErrNotFound) {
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
	got, err = s.GetTokenByHash(ctx, tokenHash("two"))
	if err != nil {
		t.Fatal(err)
	}
	if got.LastUsedTime == nil || !got.LastUsedTime.Equal(used) || got.ExpireTime != nil {
		t.Fatalf("after TouchToken = %+v", got)
	}
	if err := s.TouchToken(ctx, "missing", used); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("TouchToken missing err = %v, want ErrNotFound", err)
	}

	list, err := s.ListTokensForUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("ListTokensForUser: %v", err)
	}
	if len(list) != 2 || list[0].ID != t1.ID || list[1].ID != t2.ID {
		t.Fatalf("ListTokensForUser = %+v", list)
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
