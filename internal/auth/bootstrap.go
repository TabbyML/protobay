package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/icycodes/protobuf-registry/internal/storage"
)

const defaultAdminUsername = "admin"

// EnsureAdmin ensures a user with the given username exists and has Admin=true.
// It is idempotent: if the user already exists as a non-admin, it promotes them;
// if the user is already an admin, it returns them unchanged. An empty username
// defaults to "admin".
func EnsureAdmin(ctx context.Context, meta storage.MetadataStore, username string) (storage.User, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		username = defaultAdminUsername
	}

	u, err := meta.GetUserByUsername(ctx, username)
	if err == nil {
		return promoteIfNeeded(ctx, meta, u)
	}
	if !errors.Is(err, storage.ErrNotFound) {
		return storage.User{}, fmt.Errorf("auth: ensure admin lookup %q: %w", username, err)
	}

	now := time.Now().UTC()
	u = storage.User{
		ID:         storage.NewID(),
		Username:   username,
		Admin:      true,
		CreateTime: now,
		UpdateTime: now,
	}
	if err := meta.CreateUser(ctx, u); err != nil {
		if errors.Is(err, storage.ErrAlreadyExists) {
			existing, getErr := meta.GetUserByUsername(ctx, username)
			if getErr != nil {
				return storage.User{}, fmt.Errorf("auth: ensure admin reload %q: %w", username, getErr)
			}
			return promoteIfNeeded(ctx, meta, existing)
		}
		return storage.User{}, fmt.Errorf("auth: ensure admin create %q: %w", username, err)
	}
	return u, nil
}

func promoteIfNeeded(ctx context.Context, meta storage.MetadataStore, u storage.User) (storage.User, error) {
	if u.Admin {
		return u, nil
	}
	u.Admin = true
	u.UpdateTime = time.Now().UTC()
	if err := meta.UpdateUser(ctx, u); err != nil {
		return storage.User{}, fmt.Errorf("auth: promote admin %q: %w", u.Username, err)
	}
	return u, nil
}
