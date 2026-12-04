package auth_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"buf.build/gen/go/bufbuild/buf/connectrpc/go/buf/alpha/registry/v1alpha1/registryv1alpha1connect"
	registryv1alpha1 "buf.build/gen/go/bufbuild/buf/protocolbuffers/go/buf/alpha/registry/v1alpha1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/storage"
)

// probeAuthnHandler echoes the Principal from context so interceptor tests can
// observe both anonymous and authenticated principals passing through Connect.
type probeAuthnHandler struct {
	registryv1alpha1connect.UnimplementedAuthnServiceHandler
}

func (probeAuthnHandler) GetCurrentUser(
	ctx context.Context,
	_ *connect.Request[registryv1alpha1.GetCurrentUserRequest],
) (*connect.Response[registryv1alpha1.GetCurrentUserResponse], error) {
	p := auth.FromContext(ctx)
	return connect.NewResponse(&registryv1alpha1.GetCurrentUserResponse{
		User: &registryv1alpha1.User{
			Id:       p.UserID,
			Username: p.Username,
		},
	}), nil
}

func (probeAuthnHandler) GetCurrentUserSubject(
	ctx context.Context,
	_ *connect.Request[registryv1alpha1.GetCurrentUserSubjectRequest],
) (*connect.Response[registryv1alpha1.GetCurrentUserSubjectResponse], error) {
	p := auth.FromContext(ctx)
	subject := "anonymous"
	if p.Authenticated() {
		if p.Admin {
			subject = "admin:" + p.UserID
		} else {
			subject = "user:" + p.UserID
		}
	}
	return connect.NewResponse(&registryv1alpha1.GetCurrentUserSubjectResponse{
		Subject: subject,
	}), nil
}

func TestInterceptorUnaryTable(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()

	baseNow := time.Date(2026, 6, 7, 12, 0, 0, 0, time.UTC)
	now := baseNow

	adminUser, err := auth.EnsureAdmin(ctx, store, "root")
	if err != nil {
		t.Fatalf("EnsureAdmin: %v", err)
	}
	alice, err := auth.CreateUser(ctx, store, "alice", false)
	if err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}
	deactivatedUser, err := auth.CreateUser(ctx, store, "bob", false)
	if err != nil {
		t.Fatalf("CreateUser bob: %v", err)
	}
	deactivatedUser.Deactivated = true
	if err := store.UpdateUser(ctx, deactivatedUser); err != nil {
		t.Fatalf("UpdateUser bob: %v", err)
	}

	validToken, validTokRecord, err := auth.CreateToken(ctx, store, "alice", "valid", 0)
	if err != nil {
		t.Fatalf("CreateToken valid: %v", err)
	}

	// Token that expires at baseNow (already expired when now == baseNow).
	expiredPlaintext, expiredHash, err := auth.MintToken()
	if err != nil {
		t.Fatalf("MintToken expired: %v", err)
	}
	expAt := baseNow
	if err := store.CreateToken(ctx, storage.Token{
		ID:         storage.NewID(),
		UserID:     alice.ID,
		Hash:       expiredHash,
		CreateTime: baseNow.Add(-time.Hour),
		ExpireTime: &expAt,
	}); err != nil {
		t.Fatalf("CreateToken expired: %v", err)
	}

	deactivatedToken, _, err := auth.CreateToken(ctx, store, "bob", "deactivated", 0)
	if err != nil {
		t.Fatalf("CreateToken bob: %v", err)
	}

	revokedToken, revokedTokRecord, err := auth.CreateToken(ctx, store, "alice", "revoked", 0)
	if err != nil {
		t.Fatalf("CreateToken revoked: %v", err)
	}
	if err := store.DeleteToken(ctx, revokedTokRecord.ID); err != nil {
		t.Fatalf("DeleteToken: %v", err)
	}

	const bootstrapAdminToken = "bootstrap-super-secret-token"

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	interceptor := auth.NewInterceptor(store, auth.Config{
		AdminToken:    bootstrapAdminToken,
		AdminUsername: "root",
		Logger:        logger,
		Now:           func() time.Time { return now },
	})

	mux := http.NewServeMux()
	mux.Handle(registryv1alpha1connect.NewAuthnServiceHandler(
		probeAuthnHandler{},
		connect.WithInterceptors(interceptor),
	))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := registryv1alpha1connect.NewAuthnServiceClient(srv.Client(), srv.URL)

	tests := []struct {
		name        string
		headers     []string // nil means omit Authorization header entirely
		wantCode    connect.Code
		wantSubject string
		wantUserID  string
		wantUser    string
	}{
		{
			name:        "no header yields anonymous principal",
			headers:     nil,
			wantSubject: "anonymous",
		},
		{
			name:        "valid bearer token",
			headers:     []string{"Bearer " + validToken},
			wantSubject: "user:" + alice.ID,
			wantUserID:  alice.ID,
			wantUser:    "alice",
		},
		{
			name:        "case-insensitive bearer scheme",
			headers:     []string{"bearer " + validToken},
			wantSubject: "user:" + alice.ID,
			wantUserID:  alice.ID,
			wantUser:    "alice",
		},
		{
			name:        "bootstrap admin token yields admin principal",
			headers:     []string{"Bearer " + bootstrapAdminToken},
			wantSubject: "admin:" + adminUser.ID,
			wantUserID:  adminUser.ID,
			wantUser:    "root",
		},
		{
			name:     "Basic scheme rejected",
			headers:  []string{"Basic dXNlcjpwYXNz"},
			wantCode: connect.CodeUnauthenticated,
		},
		{
			name:     "Bearer without token rejected",
			headers:  []string{"Bearer"},
			wantCode: connect.CodeUnauthenticated,
		},
		{
			name:     "Bearer with empty token rejected",
			headers:  []string{"Bearer "},
			wantCode: connect.CodeUnauthenticated,
		},
		{
			name:     "Bearer with whitespace in token rejected",
			headers:  []string{"Bearer " + validToken + " extra"},
			wantCode: connect.CodeUnauthenticated,
		},
		{
			name:     "empty Authorization header rejected",
			headers:  []string{""},
			wantCode: connect.CodeUnauthenticated,
		},
		{
			name:     "multiple Authorization headers rejected",
			headers:  []string{"Bearer " + validToken, "Bearer " + validToken},
			wantCode: connect.CodeUnauthenticated,
		},
		{
			name:     "unknown token rejected",
			headers:  []string{"Bearer protobay_unknown_token_value"},
			wantCode: connect.CodeUnauthenticated,
		},
		{
			name:     "expired token rejected",
			headers:  []string{"Bearer " + expiredPlaintext},
			wantCode: connect.CodeUnauthenticated,
		},
		{
			name:     "deactivated user token rejected",
			headers:  []string{"Bearer " + deactivatedToken},
			wantCode: connect.CodeUnauthenticated,
		},
		{
			name:     "revoked token rejected",
			headers:  []string{"Bearer " + revokedToken},
			wantCode: connect.CodeUnauthenticated,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := connect.NewRequest(&registryv1alpha1.GetCurrentUserSubjectRequest{})
			for _, h := range tc.headers {
				req.Header().Add("Authorization", h)
			}
			resp, err := client.GetCurrentUserSubject(ctx, req)
			if tc.wantCode != 0 {
				if err == nil {
					t.Fatalf("expected error code %v, got response %+v", tc.wantCode, resp.Msg)
				}
				if got := connect.CodeOf(err); got != tc.wantCode {
					t.Fatalf("error code = %v, want %v (err=%v)", got, tc.wantCode, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if resp.Msg.GetSubject() != tc.wantSubject {
				t.Fatalf("subject = %q, want %q", resp.Msg.GetSubject(), tc.wantSubject)
			}

			userReq := connect.NewRequest(&registryv1alpha1.GetCurrentUserRequest{})
			for _, h := range tc.headers {
				userReq.Header().Add("Authorization", h)
			}
			userResp, err := client.GetCurrentUser(ctx, userReq)
			if err != nil {
				t.Fatalf("GetCurrentUser unexpected error: %v", err)
			}
			if userResp.Msg.GetUser().GetId() != tc.wantUserID || userResp.Msg.GetUser().GetUsername() != tc.wantUser {
				t.Fatalf("user = (%q, %q), want (%q, %q)",
					userResp.Msg.GetUser().GetId(), userResp.Msg.GetUser().GetUsername(),
					tc.wantUserID, tc.wantUser)
			}
		})
	}

	// Verify TouchToken updated last_used_time on valid token.
	storedTok, err := store.GetTokenByHash(ctx, validTokRecord.Hash)
	if err != nil {
		t.Fatalf("GetTokenByHash: %v", err)
	}
	if storedTok.LastUsedTime == nil || !storedTok.LastUsedTime.Equal(baseNow) {
		t.Fatalf("LastUsedTime = %v, want %v", storedTok.LastUsedTime, baseNow)
	}
}

func TestInterceptorTouchTokenBestEffortAndBackendErrors(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()

	alice, err := auth.CreateUser(ctx, store, "alice", false)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	validToken, _, err := auth.CreateToken(ctx, store, "alice", "touch-test", 0)
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	interceptor := auth.NewInterceptor(store, auth.Config{Logger: logger})

	mux := http.NewServeMux()
	mux.Handle(registryv1alpha1connect.NewAuthnServiceHandler(
		probeAuthnHandler{},
		connect.WithInterceptors(interceptor),
	))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := registryv1alpha1connect.NewAuthnServiceClient(srv.Client(), srv.URL)

	// TouchToken failure must not fail authentication.
	store.touchErr = errors.New("disk busy")
	req := connect.NewRequest(&registryv1alpha1.GetCurrentUserSubjectRequest{})
	req.Header().Set("Authorization", "Bearer "+validToken)
	resp, err := client.GetCurrentUserSubject(ctx, req)
	if err != nil {
		t.Fatalf("expected auth to succeed despite TouchToken error, got %v", err)
	}
	if resp.Msg.GetSubject() != "user:"+alice.ID {
		t.Fatalf("subject = %q, want user:%s", resp.Msg.GetSubject(), alice.ID)
	}
	store.touchErr = nil

	// Storage failure on lookup returns CodeInternal without leaking cause.
	store.getTokenErr = errors.New("sqlite locked: secret details")
	req2 := connect.NewRequest(&registryv1alpha1.GetCurrentUserSubjectRequest{})
	req2.Header().Set("Authorization", "Bearer "+validToken)
	_, err = client.GetCurrentUserSubject(ctx, req2)
	if err == nil {
		t.Fatal("expected internal error on storage failure")
	}
	if got := connect.CodeOf(err); got != connect.CodeInternal {
		t.Fatalf("code = %v, want CodeInternal", got)
	}
	if err.Error() == "internal: sqlite locked: secret details" {
		t.Fatalf("internal error leaked cause: %v", err)
	}
}

type fakeStreamConn struct {
	connect.StreamingHandlerConn
	headers http.Header
}

func (f fakeStreamConn) RequestHeader() http.Header { return f.headers }

func TestInterceptorStreamingHandler(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()

	alice, err := auth.CreateUser(ctx, store, "alice", false)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	validToken, _, err := auth.CreateToken(ctx, store, "alice", "stream", 0)
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	interceptor := auth.NewInterceptor(store, auth.Config{Logger: logger})

	var observed auth.Principal
	wrapped := interceptor.WrapStreamingHandler(func(ctx context.Context, _ connect.StreamingHandlerConn) error {
		observed = auth.FromContext(ctx)
		return nil
	})

	// 1. No header => anonymous.
	if err := wrapped(ctx, fakeStreamConn{headers: http.Header{}}); err != nil {
		t.Fatalf("anonymous stream failed: %v", err)
	}
	if observed.Authenticated() {
		t.Fatalf("expected anonymous principal, got %+v", observed)
	}

	// 2. Valid bearer token => authenticated principal.
	h := http.Header{}
	h.Set("Authorization", "Bearer "+validToken)
	if err := wrapped(ctx, fakeStreamConn{headers: h}); err != nil {
		t.Fatalf("authenticated stream failed: %v", err)
	}
	if observed.UserID != alice.ID || observed.Username != "alice" {
		t.Fatalf("observed principal = %+v, want alice (%s)", observed, alice.ID)
	}

	// 3. Invalid token => CodeUnauthenticated.
	bad := http.Header{}
	bad.Set("Authorization", "Bearer invalid")
	err = wrapped(ctx, fakeStreamConn{headers: bad})
	if got := connect.CodeOf(err); got != connect.CodeUnauthenticated {
		t.Fatalf("invalid stream code = %v, want CodeUnauthenticated", got)
	}
}

func TestAuthenticatePopulatesTokenScopeAndOwnerID(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()

	if _, err := auth.EnsureAdmin(ctx, store, "root"); err != nil {
		t.Fatalf("EnsureAdmin: %v", err)
	}
	if _, err := auth.CreateUser(ctx, store, "alice", false); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	readTok, _, err := auth.CreateTokenWithOptions(ctx, store, "alice", auth.TokenOptions{
		Note:    "ci-read",
		Scope:   storage.TokenScopeRead,
		OwnerID: "org-acme",
	})
	if err != nil {
		t.Fatalf("CreateTokenWithOptions read: %v", err)
	}
	writeTok, _, err := auth.CreateToken(ctx, store, "alice", "default-write", 0)
	if err != nil {
		t.Fatalf("CreateToken write: %v", err)
	}

	const bootstrapSecret = "bootstrap-secret"
	authn := auth.NewAuthenticator(store, auth.Config{
		AdminToken:    bootstrapSecret,
		AdminUsername: "root",
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	})

	pRead, err := authn.Authenticate(ctx, readTok)
	if err != nil {
		t.Fatalf("Authenticate(readTok): %v", err)
	}
	if pRead.TokenScope != storage.TokenScopeRead || pRead.TokenOwnerID != "org-acme" {
		t.Fatalf("readTok principal = %+v, want TokenScope=read TokenOwnerID=org-acme", pRead)
	}

	pWrite, err := authn.Authenticate(ctx, writeTok)
	if err != nil {
		t.Fatalf("Authenticate(writeTok): %v", err)
	}
	if pWrite.TokenScope != storage.TokenScopeWrite || pWrite.TokenOwnerID != "" {
		t.Fatalf("writeTok principal = %+v, want TokenScope=write TokenOwnerID=''", pWrite)
	}

	// Bootstrap admin token has full user scope (empty TokenScope and TokenOwnerID).
	pAdmin, err := authn.Authenticate(ctx, bootstrapSecret)
	if err != nil {
		t.Fatalf("Authenticate(bootstrap): %v", err)
	}
	if !pAdmin.Admin || pAdmin.TokenScope != "" || pAdmin.TokenOwnerID != "" {
		t.Fatalf("bootstrap principal = %+v, want Admin=true and empty scope/owner", pAdmin)
	}
}
