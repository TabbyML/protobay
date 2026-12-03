package connectapi

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/owner/v1/ownerv1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	ownerv1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/owner/v1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/registry"
	"github.com/icycodes/protobay/internal/storage/blobfs"
	"github.com/icycodes/protobay/internal/storage/sqlite"
	"github.com/icycodes/protobay/internal/writethrottle"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newThrottledRegistryServer(t *testing.T, th *writethrottle.Throttle) *registryServer {
	t.Helper()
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
	for _, name := range []string{"alice", "bob"} {
		if _, err := auth.CreateUser(ctx, meta, name, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := auth.EnsureAdmin(ctx, meta, "admin"); err != nil {
		t.Fatal(err)
	}
	aliceToken, _, err := auth.CreateToken(ctx, meta, "alice", "test", 0)
	if err != nil {
		t.Fatal(err)
	}
	bobToken, _, err := auth.CreateToken(ctx, meta, "bob", "test", 0)
	if err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	interceptor := auth.NewInterceptor(meta, auth.Config{AdminToken: testAdminToken, AdminUsername: "admin", Logger: logger})
	reg := registry.New(meta, blobs, registry.Options{
		PublicHost:         "bsr.example.com",
		AllowAnonymousRead: true,
		WriteThrottle:      th,
	})
	mux := http.NewServeMux()
	Register(mux, Dependencies{Meta: meta, Registry: reg, Logger: logger}, connect.WithInterceptors(interceptor))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &registryServer{url: srv.URL, client: srv.Client(), alice: aliceToken, bob: bobToken, admin: testAdminToken, meta: meta}
}

func TestToConnectErrorRateLimit(t *testing.T) {
	err := toConnectError(context.Background(), nil, &registry.RateLimitError{RetryAfter: 12500 * time.Millisecond})
	var ce *connect.Error
	if !errors.As(err, &ce) {
		t.Fatalf("err = %T, want *connect.Error", err)
	}
	if ce.Code() != connect.CodeResourceExhausted {
		t.Fatalf("code = %v, want CodeResourceExhausted", ce.Code())
	}
	if got := ce.Meta().Get("Retry-After"); got != "13" {
		t.Fatalf("Retry-After = %q, want %q", got, "13")
	}

	// Bare sentinel also maps to CodeResourceExhausted + Retry-After: 1.
	bare := toConnectError(context.Background(), nil, registry.ErrRateLimited)
	var bareCE *connect.Error
	if !errors.As(bare, &bareCE) || bareCE.Code() != connect.CodeResourceExhausted || bareCE.Meta().Get("Retry-After") != "1" {
		t.Fatalf("bare sentinel mapped to %v (meta=%v)", bare, bareCE.Meta())
	}
}

func TestWriteRateLimitConnectAndHTTP429(t *testing.T) {
	ctx := context.Background()
	clock := &testClock{now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
	th := writethrottle.New(writethrottle.Config{
		Requests: 2,
		Window:   time.Minute,
		Now:      clock.Now,
	})
	s := newThrottledRegistryServer(t, th)
	modules := modulev1connect.NewModuleServiceClient(s.client, s.url)
	uploads := modulev1connect.NewUploadServiceClient(s.client, s.url)
	orgs := ownerv1connect.NewOrganizationServiceClient(s.client, s.url)

	// Write 1 (Alice): CreateModules succeeds.
	if _, err := modules.CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef: ownerNameRef("alice"), Name: "weather", Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC,
	}}}, s.alice)); err != nil {
		t.Fatalf("CreateModules #1: %v", err)
	}

	// Write 2 (Alice): Upload succeeds.
	if _, err := uploads.Upload(ctx, withToken(&modulev1.UploadRequest{Contents: []*modulev1.UploadRequest_Content{{
		ModuleRef: moduleNameRef("alice", "weather"),
		Files:     []*modulev1.File{{Path: "weather/v1/weather.proto", Content: []byte("syntax = \"proto3\";\npackage weather.v1;\n")}},
	}}}, s.alice)); err != nil {
		t.Fatalf("Upload #2: %v", err)
	}

	clock.advance(15 * time.Second)

	// Write 3 (Alice): Connect client receives CodeResourceExhausted + Retry-After: 45.
	_, err := orgs.CreateOrganizations(ctx, withToken(&ownerv1.CreateOrganizationsRequest{
		Values: []*ownerv1.CreateOrganizationsRequest_Value{{Name: "acme"}},
	}, s.alice))
	wantCode(t, err, connect.CodeResourceExhausted)
	var ce *connect.Error
	if !errors.As(err, &ce) {
		t.Fatalf("err = %T, want *connect.Error", err)
	}
	if got := ce.Meta().Get("Retry-After"); got != "45" {
		t.Fatalf("connect Retry-After = %q, want %q", got, "45")
	}

	// Verify wire-level HTTP 429 Too Many Requests + Retry-After header for Connect protocol.
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url+ownerv1connect.OrganizationServiceCreateOrganizationsProcedure, bytes.NewReader([]byte(`{"values":[{"name":"acme"}]}`)))
	if err != nil {
		t.Fatal(err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+s.alice)
	resp, err := s.client.Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("HTTP status = %d, want 429", resp.StatusCode)
	}
	ra, err := strconv.Atoi(resp.Header.Get("Retry-After"))
	if err != nil || ra != 45 {
		t.Fatalf("HTTP Retry-After = %q, want 45", resp.Header.Get("Retry-After"))
	}

	// Reads by Alice are unaffected while throttled.
	if _, err := modules.GetModules(ctx, withToken(&modulev1.GetModulesRequest{
		ModuleRefs: []*modulev1.ModuleRef{moduleNameRef("alice", "weather")},
	}, s.alice)); err != nil {
		t.Fatalf("GetModules while throttled: %v", err)
	}

	// Writes by Bob are unaffected while Alice is throttled.
	if _, err := orgs.CreateOrganizations(ctx, withToken(&ownerv1.CreateOrganizationsRequest{
		Values: []*ownerv1.CreateOrganizationsRequest_Value{{Name: "bobcorp"}},
	}, s.bob)); err != nil {
		t.Fatalf("Bob CreateOrganizations while Alice throttled: %v", err)
	}

	// After the fixed window elapses, Alice's writes succeed again.
	clock.advance(45 * time.Second)
	if _, err := orgs.CreateOrganizations(ctx, withToken(&ownerv1.CreateOrganizationsRequest{
		Values: []*ownerv1.CreateOrganizationsRequest_Value{{Name: "acme"}},
	}, s.alice)); err != nil {
		t.Fatalf("Alice CreateOrganizations after window reset: %v", err)
	}
}
