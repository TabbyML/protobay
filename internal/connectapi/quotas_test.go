package connectapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/registry"
	"github.com/icycodes/protobay/internal/storage/blobfs"
	"github.com/icycodes/protobay/internal/storage/sqlite"
)

func TestToConnectErrorQuotaExceeded(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		wantSubs []string
	}{
		{
			name:     "module quota error",
			err:      &registry.QuotaExceededError{Resource: "modules", Current: 5, Delta: 1, Limit: 5},
			wantSubs: []string{"module quota exceeded", "5"},
		},
		{
			name:     "wrapped stored bytes quota error",
			err:      fmt.Errorf("upload: %w", &registry.QuotaExceededError{Resource: "stored_bytes", Current: 100, Delta: 50, Limit: 120}),
			wantSubs: []string{"storage quota exceeded", "100", "50", "120"},
		},
		{
			name:     "bare sentinel",
			err:      registry.ErrQuotaExceeded,
			wantSubs: []string{"quota exceeded"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mapped := toConnectError(context.Background(), nil, tc.err)
			var ce *connect.Error
			if !errors.As(mapped, &ce) {
				t.Fatalf("err = %T, want *connect.Error", mapped)
			}
			if ce.Code() != connect.CodeResourceExhausted {
				t.Fatalf("code = %v, want CodeResourceExhausted", ce.Code())
			}
			if got := ce.Meta().Get("Retry-After"); got != "" {
				t.Fatalf("Retry-After = %q, want empty for quota errors", got)
			}
			for _, sub := range tc.wantSubs {
				if !strings.Contains(ce.Message(), sub) {
					t.Errorf("message %q missing %q", ce.Message(), sub)
				}
			}
		})
	}
}

func TestQuotasConnectRPC(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	meta, err := sqlite.Open(ctx, filepath.Join(dir, "protobay.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = meta.Close() })
	blobs, err := blobfs.New(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatalf("blobfs.New: %v", err)
	}
	if _, err := auth.CreateUser(ctx, meta, "alice", false); err != nil {
		t.Fatal(err)
	}
	aliceToken, _, err := auth.CreateToken(ctx, meta, "alice", "test", 0)
	if err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	interceptor := auth.NewInterceptor(meta, auth.Config{AdminToken: testAdminToken, AdminUsername: "admin", Logger: logger})
	reg := registry.New(meta, blobs, registry.Options{
		PublicHost:         "bsr.example.com",
		AllowAnonymousRead: true,
		Quotas: registry.Quotas{
			MaxModulesPerUser:     1,
			MaxStoredBytesPerUser: 64,
		},
	})
	mux := http.NewServeMux()
	Register(mux, Dependencies{Meta: meta, Registry: reg, Logger: logger}, connect.WithInterceptors(interceptor))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	modules := modulev1connect.NewModuleServiceClient(srv.Client(), srv.URL)
	uploads := modulev1connect.NewUploadServiceClient(srv.Client(), srv.URL)

	// 1st module succeeds (1/1).
	if _, err := modules.CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef: ownerNameRef("alice"), Name: "weather", Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC,
	}}}, aliceToken)); err != nil {
		t.Fatalf("CreateModules #1: %v", err)
	}

	// 2nd module fails with CodeResourceExhausted and actionable message.
	_, err = modules.CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef: ownerNameRef("alice"), Name: "extra", Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC,
	}}}, aliceToken))
	wantCode(t, err, connect.CodeResourceExhausted)
	if !strings.Contains(err.Error(), "module quota exceeded") || !strings.Contains(err.Error(), "1") {
		t.Fatalf("unexpected module quota error: %v", err)
	}

	// Small upload (<= 64 bytes) succeeds.
	if _, err := uploads.Upload(ctx, withToken(&modulev1.UploadRequest{Contents: []*modulev1.UploadRequest_Content{{
		ModuleRef: moduleNameRef("alice", "weather"),
		Files:     []*modulev1.File{{Path: "a.proto", Content: []byte("syntax = \"proto3\";\n")}},
	}}}, aliceToken)); err != nil {
		t.Fatalf("small Upload: %v", err)
	}

	// Oversized upload (> 64 bytes total) fails with CodeResourceExhausted.
	_, err = uploads.Upload(ctx, withToken(&modulev1.UploadRequest{Contents: []*modulev1.UploadRequest_Content{{
		ModuleRef: moduleNameRef("alice", "weather"),
		Files:     []*modulev1.File{{Path: "big.proto", Content: []byte("syntax = \"proto3\";\npackage big.v1;\nmessage Big { string very_long_field_name = 1; }\n")}},
	}}}, aliceToken))
	wantCode(t, err, connect.CodeResourceExhausted)
	if !strings.Contains(err.Error(), "storage quota exceeded") || !strings.Contains(err.Error(), "64") {
		t.Fatalf("unexpected storage quota error: %v", err)
	}
}
