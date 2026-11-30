package connectapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"buf.build/gen/go/bufbuild/buf/connectrpc/go/buf/alpha/registry/v1alpha1/registryv1alpha1connect"
	registryv1alpha1 "buf.build/gen/go/bufbuild/buf/protocolbuffers/go/buf/alpha/registry/v1alpha1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/auth"
	"github.com/icycodes/protobuf-registry/internal/registry"
	"github.com/icycodes/protobuf-registry/internal/storage"
)

type fakeMetaStore struct {
	storage.MetadataStore

	mu           sync.Mutex
	users        map[string]storage.User
	usersByName  map[string]string
	tokens       map[string]storage.Token
	tokensByHash map[string]string
}

func newFakeMetaStore() *fakeMetaStore {
	return &fakeMetaStore{
		users:        make(map[string]storage.User),
		usersByName:  make(map[string]string),
		tokens:       make(map[string]storage.Token),
		tokensByHash: make(map[string]string),
	}
}

func (f *fakeMetaStore) CreateUser(_ context.Context, u storage.User) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := strings.ToLower(u.Username)
	if _, ok := f.usersByName[key]; ok {
		return storage.ErrAlreadyExists
	}
	f.users[u.ID] = u
	f.usersByName[key] = u.ID
	return nil
}

func (f *fakeMetaStore) GetUserByID(_ context.Context, id string) (storage.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u, ok := f.users[id]
	if !ok {
		return storage.User{}, storage.ErrNotFound
	}
	return u, nil
}

func (f *fakeMetaStore) GetUserByUsername(_ context.Context, username string) (storage.User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, ok := f.usersByName[strings.ToLower(username)]
	if !ok {
		return storage.User{}, storage.ErrNotFound
	}
	return f.users[id], nil
}

func (f *fakeMetaStore) UpdateUser(_ context.Context, u storage.User) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	existing, ok := f.users[u.ID]
	if !ok {
		return storage.ErrNotFound
	}
	existing.Admin = u.Admin
	existing.Deactivated = u.Deactivated
	existing.UpdateTime = u.UpdateTime
	f.users[u.ID] = existing
	return nil
}

func (f *fakeMetaStore) CreateToken(_ context.Context, t storage.Token) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokens[t.ID] = t
	f.tokensByHash[string(t.Hash)] = t.ID
	return nil
}

func (f *fakeMetaStore) GetTokenByHash(_ context.Context, hash []byte) (storage.Token, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, ok := f.tokensByHash[string(hash)]
	if !ok {
		return storage.Token{}, storage.ErrNotFound
	}
	return f.tokens[id], nil
}

func (f *fakeMetaStore) TouchToken(_ context.Context, id string, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	tok, ok := f.tokens[id]
	if !ok {
		return storage.ErrNotFound
	}
	ts := at.UTC()
	tok.LastUsedTime = &ts
	f.tokens[id] = tok
	return nil
}

func TestAuthnServiceEndpoints(t *testing.T) {
	ctx := context.Background()
	store := newFakeMetaStore()

	createdAt := time.Date(2026, 6, 7, 10, 0, 0, 0, time.UTC)
	alice := storage.User{
		ID:         storage.NewID(),
		Username:   "alice",
		Admin:      false,
		CreateTime: createdAt,
		UpdateTime: createdAt,
	}
	if err := store.CreateUser(ctx, alice); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	aliceToken, _, err := auth.CreateToken(ctx, store, "alice", "test", 0)
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	const adminToken = "bootstrap-admin-secret"
	adminUser, err := auth.EnsureAdmin(ctx, store, "admin")
	if err != nil {
		t.Fatalf("EnsureAdmin: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	interceptor := auth.NewInterceptor(store, auth.Config{
		AdminToken:    adminToken,
		AdminUsername: "admin",
		Logger:        logger,
	})

	mux := http.NewServeMux()
	Register(mux, Dependencies{Meta: store, Logger: logger}, connect.WithInterceptors(interceptor))

	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := registryv1alpha1connect.NewAuthnServiceClient(srv.Client(), srv.URL)

	t.Run("GetCurrentUser with valid token", func(t *testing.T) {
		req := connect.NewRequest(&registryv1alpha1.GetCurrentUserRequest{})
		req.Header().Set("Authorization", "Bearer "+aliceToken)

		resp, err := client.GetCurrentUser(ctx, req)
		if err != nil {
			t.Fatalf("GetCurrentUser: %v", err)
		}
		got := resp.Msg.GetUser()
		if got == nil {
			t.Fatal("expected non-nil User")
		}
		if got.GetId() != alice.ID {
			t.Fatalf("id = %q, want %q", got.GetId(), alice.ID)
		}
		if got.GetUsername() != "alice" {
			t.Fatalf("username = %q, want alice", got.GetUsername())
		}
		if got.GetDeactivated() {
			t.Fatal("expected Deactivated == false")
		}
		if !got.GetCreateTime().AsTime().Equal(createdAt) {
			t.Fatalf("create_time = %v, want %v", got.GetCreateTime().AsTime(), createdAt)
		}
		if !got.GetUpdateTime().AsTime().Equal(createdAt) {
			t.Fatalf("update_time = %v, want %v", got.GetUpdateTime().AsTime(), createdAt)
		}
		if got.GetUserType() != registryv1alpha1.UserType_USER_TYPE_PERSONAL {
			t.Fatalf("user_type = %v, want USER_TYPE_PERSONAL", got.GetUserType())
		}
		if got.GetVerificationStatus() != registryv1alpha1.VerificationStatus_VERIFICATION_STATUS_VERIFIED_PUBLISHER {
			t.Fatalf("verification_status = %v, want VERIFICATION_STATUS_VERIFIED_PUBLISHER", got.GetVerificationStatus())
		}
	})

	t.Run("GetCurrentUser with admin token", func(t *testing.T) {
		req := connect.NewRequest(&registryv1alpha1.GetCurrentUserRequest{})
		req.Header().Set("Authorization", "Bearer "+adminToken)

		resp, err := client.GetCurrentUser(ctx, req)
		if err != nil {
			t.Fatalf("GetCurrentUser admin: %v", err)
		}
		if resp.Msg.GetUser().GetId() != adminUser.ID || resp.Msg.GetUser().GetUsername() != "admin" {
			t.Fatalf("unexpected admin user: %+v", resp.Msg.GetUser())
		}
	})

	t.Run("GetCurrentUser anonymous returns Unauthenticated", func(t *testing.T) {
		_, err := client.GetCurrentUser(ctx, connect.NewRequest(&registryv1alpha1.GetCurrentUserRequest{}))
		if err == nil {
			t.Fatal("expected error for anonymous GetCurrentUser")
		}
		if got := connect.CodeOf(err); got != connect.CodeUnauthenticated {
			t.Fatalf("code = %v, want CodeUnauthenticated", got)
		}
	})

	t.Run("GetCurrentUserSubject with valid token", func(t *testing.T) {
		req := connect.NewRequest(&registryv1alpha1.GetCurrentUserSubjectRequest{})
		req.Header().Set("Authorization", "Bearer "+aliceToken)

		resp, err := client.GetCurrentUserSubject(ctx, req)
		if err != nil {
			t.Fatalf("GetCurrentUserSubject: %v", err)
		}
		if resp.Msg.GetSubject() != alice.ID {
			t.Fatalf("subject = %q, want %q", resp.Msg.GetSubject(), alice.ID)
		}
	})

	t.Run("GetCurrentUserSubject anonymous returns Unauthenticated", func(t *testing.T) {
		_, err := client.GetCurrentUserSubject(ctx, connect.NewRequest(&registryv1alpha1.GetCurrentUserSubjectRequest{}))
		if err == nil {
			t.Fatal("expected error for anonymous GetCurrentUserSubject")
		}
		if got := connect.CodeOf(err); got != connect.CodeUnauthenticated {
			t.Fatalf("code = %v, want CodeUnauthenticated", got)
		}
	})
}

func TestToConnectError(t *testing.T) {
	ctx := context.Background()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	if err := toConnectError(ctx, logger, nil); err != nil {
		t.Fatalf("expected nil, got %v", err)
	}

	existing := connect.NewError(connect.CodeInvalidArgument, errors.New("bad input"))
	if got := toConnectError(ctx, logger, existing); got != existing {
		t.Fatalf("expected existing *connect.Error to pass through, got %v", got)
	}

	cases := []struct {
		name string
		err  error
		want connect.Code
	}{
		{"not found", fmt.Errorf("wrap: %w", storage.ErrNotFound), connect.CodeNotFound},
		{"already exists", fmt.Errorf("wrap: %w", storage.ErrAlreadyExists), connect.CodeAlreadyExists},
		{"in use", fmt.Errorf("wrap: %w", storage.ErrInUse), connect.CodeFailedPrecondition},
		{"registry failed precondition", fmt.Errorf("wrap: %w", registry.ErrFailedPrecondition), connect.CodeFailedPrecondition},
		{"registry invalid argument", fmt.Errorf("wrap: %w", registry.ErrInvalidArgument), connect.CodeInvalidArgument},
		{"registry permission denied", fmt.Errorf("wrap: %w", registry.ErrPermissionDenied), connect.CodePermissionDenied},
		{"registry unauthenticated", fmt.Errorf("wrap: %w", registry.ErrUnauthenticated), connect.CodeUnauthenticated},
		{"permission denied", fmt.Errorf("wrap: %w", auth.ErrPermissionDenied), connect.CodePermissionDenied},
		{"unauthenticated", fmt.Errorf("wrap: %w", auth.ErrUnauthenticated), connect.CodeUnauthenticated},
		{"canceled", context.Canceled, connect.CodeCanceled},
		{"deadline exceeded", context.DeadlineExceeded, connect.CodeDeadlineExceeded},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := toConnectError(ctx, logger, tc.err)
			if code := connect.CodeOf(got); code != tc.want {
				t.Fatalf("code = %v, want %v (err=%v)", code, tc.want, got)
			}
		})
	}

	// Unknown errors must map to CodeInternal, log the cause, and never leak it.
	secretCause := errors.New("sqlite: secret schema detail")
	got := toConnectError(ctx, logger, secretCause)
	if code := connect.CodeOf(got); code != connect.CodeInternal {
		t.Fatalf("unknown error code = %v, want CodeInternal", code)
	}
	if strings.Contains(got.Error(), "secret schema detail") {
		t.Fatalf("internal error leaked cause: %q", got.Error())
	}
	if !strings.Contains(logBuf.String(), "secret schema detail") {
		t.Fatalf("expected internal cause to be logged, log output = %q", logBuf.String())
	}
}
