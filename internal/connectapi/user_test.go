package connectapi

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/owner/v1/ownerv1connect"
	ownerv1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/owner/v1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/auth"
	"github.com/icycodes/protobuf-registry/internal/storage"
)

func TestUserServiceGetCurrentUser(t *testing.T) {
	ctx := context.Background()
	store := newFakeMetaStore()

	createdAt := time.Date(2026, 6, 7, 10, 0, 0, 0, time.UTC)
	alice := storage.User{ID: storage.NewID(), Username: "alice", CreateTime: createdAt, UpdateTime: createdAt}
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
	interceptor := auth.NewInterceptor(store, auth.Config{AdminToken: adminToken, AdminUsername: "admin", Logger: logger})
	mux := http.NewServeMux()
	Register(mux, Dependencies{Meta: store, Logger: logger}, connect.WithInterceptors(interceptor))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client := ownerv1connect.NewUserServiceClient(srv.Client(), srv.URL)

	call := func(token string) (*ownerv1.User, error) {
		req := connect.NewRequest(&ownerv1.GetCurrentUserRequest{})
		if token != "" {
			req.Header().Set("Authorization", "Bearer "+token)
		}
		resp, err := client.GetCurrentUser(ctx, req)
		if err != nil {
			return nil, err
		}
		return resp.Msg.GetUser(), nil
	}

	got, err := call(aliceToken)
	if err != nil {
		t.Fatalf("GetCurrentUser: %v", err)
	}
	if got.GetId() != alice.ID || got.GetName() != "alice" {
		t.Fatalf("user = %+v, want alice", got)
	}
	if !got.GetCreateTime().AsTime().Equal(createdAt) {
		t.Fatalf("create_time = %v, want %v", got.GetCreateTime().AsTime(), createdAt)
	}
	if got.GetType() != ownerv1.UserType_USER_TYPE_STANDARD || got.GetState() != ownerv1.UserState_USER_STATE_ACTIVE {
		t.Fatalf("type/state = %v/%v", got.GetType(), got.GetState())
	}
	if got.GetUserInstanceRole() != ownerv1.UserInstanceRole_USER_INSTANCE_ROLE_MEMBER {
		t.Fatalf("role = %v, want MEMBER", got.GetUserInstanceRole())
	}

	got, err = call(adminToken)
	if err != nil {
		t.Fatalf("GetCurrentUser admin: %v", err)
	}
	if got.GetId() != adminUser.ID || got.GetName() != "admin" || got.GetUserInstanceRole() != ownerv1.UserInstanceRole_USER_INSTANCE_ROLE_ADMIN {
		t.Fatalf("admin user = %+v", got)
	}

	if _, err := call(""); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("anonymous: err = %v, want Unauthenticated", err)
	}
}
