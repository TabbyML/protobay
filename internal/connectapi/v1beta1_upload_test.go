package connectapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1beta1/modulev1beta1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	modulev1beta1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1beta1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/compiler"
	"github.com/icycodes/protobay/internal/config"
	"github.com/icycodes/protobay/internal/digest"
	"github.com/icycodes/protobay/internal/registry"
	"github.com/icycodes/protobay/internal/storage"
	"github.com/icycodes/protobay/internal/storage/blobfs"
	"github.com/icycodes/protobay/internal/storage/sqlite"
	"github.com/icycodes/protobay/internal/upstream"
)

func newTestUpstreamTLSServer(t *testing.T) (host string, upBase, upAPI *modulev1.Commit, hitCount *atomic.Int64, closeServer func()) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	meta, err := sqlite.Open(ctx, filepath.Join(dir, "upstream.db"))
	if err != nil {
		t.Fatalf("upstream sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = meta.Close() })
	blobs, err := blobfs.New(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatalf("upstream blobfs.New: %v", err)
	}
	if _, err := auth.CreateUser(ctx, meta, "upowner", false); err != nil {
		t.Fatal(err)
	}
	tok, _, err := auth.CreateToken(ctx, meta, "upowner", "test", 0)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	interceptor := auth.NewInterceptor(meta, auth.Config{Logger: logger})

	var hits atomic.Int64
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	host = u.Host

	reg := registry.New(meta, blobs, registry.Options{
		PublicHost:         host,
		AllowAnonymousRead: true,
		ValidateOnUpload:   true,
		Compiler:           compiler.New(),
	})
	Register(mux, Dependencies{Meta: meta, Registry: reg, Logger: logger}, connect.WithInterceptors(interceptor))

	client := srv.Client()
	modules := modulev1connect.NewModuleServiceClient(client, srv.URL)
	uploads := modulev1connect.NewUploadServiceClient(client, srv.URL)

	for _, name := range []string{"upbase", "upapi"} {
		if _, err := modules.CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{
			Values: []*modulev1.CreateModulesRequest_Value{{
				OwnerRef:   ownerNameRef("upowner"),
				Name:       name,
				Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC,
			}},
		}, tok)); err != nil {
			t.Fatalf("upstream CreateModules(%s): %v", name, err)
		}
	}

	baseResp, err := uploads.Upload(ctx, withToken(&modulev1.UploadRequest{
		Contents: []*modulev1.UploadRequest_Content{{
			ModuleRef: moduleNameRef("upowner", "upbase"),
			Files: []*modulev1.File{{
				Path:    "up/base/v1/base.proto",
				Content: []byte("syntax = \"proto3\";\npackage up.base.v1;\nmessage Base { string id = 1; }\n"),
			}},
		}},
	}, tok))
	if err != nil {
		t.Fatalf("upstream Upload(upbase): %v", err)
	}
	upBase = baseResp.Msg.GetCommits()[0]

	apiResp, err := uploads.Upload(ctx, withToken(&modulev1.UploadRequest{
		Contents: []*modulev1.UploadRequest_Content{{
			ModuleRef: moduleNameRef("upowner", "upapi"),
			Files: []*modulev1.File{{
				Path:    "up/api/v1/api.proto",
				Content: []byte("syntax = \"proto3\";\npackage up.api.v1;\nimport \"up/base/v1/base.proto\";\nmessage Api { up.base.v1.Base base = 1; }\n"),
			}},
		}},
		DepCommitIds: []string{upBase.GetId()},
	}, tok))
	if err != nil {
		t.Fatalf("upstream Upload(upapi): %v", err)
	}
	upAPI = apiResp.Msg.GetCommits()[0]

	hits.Store(0) // reset counter after seeding upstream
	return host, upBase, upAPI, &hits, srv.Close
}

func newCrossRegistryServer(t *testing.T, upstreamsCfg config.UpstreamsConfig) *registryServer {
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
	if _, err := auth.CreateUser(ctx, meta, "alice", false); err != nil {
		t.Fatal(err)
	}
	aliceToken, _, err := auth.CreateToken(ctx, meta, "alice", "test", 0)
	if err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	interceptor := auth.NewInterceptor(meta, auth.Config{Logger: logger})

	var extFetcher registry.ExternalFetcher
	if upstreamsCfg.Enabled {
		extFetcher = upstream.New(upstreamsCfg, meta, blobs, logger)
	}
	reg := registry.New(meta, blobs, registry.Options{
		PublicHost:         "bsr.example.com",
		AllowAnonymousRead: true,
		ValidateOnUpload:   true,
		Compiler:           compiler.New(),
		ExternalFetcher:    extFetcher,
	})
	mux := http.NewServeMux()
	Register(mux, Dependencies{Meta: meta, Registry: reg, Logger: logger}, connect.WithInterceptors(interceptor))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &registryServer{url: srv.URL, client: srv.Client(), alice: aliceToken, meta: meta}
}

func TestV1Beta1UploadCrossRegistryEndToEnd(t *testing.T) {
	ctx := context.Background()
	upstreamHost, upBase, upAPI, upstreamHits, closeUpstream := newTestUpstreamTLSServer(t)

	s := newCrossRegistryServer(t, config.UpstreamsConfig{
		Enabled:         true,
		AllowPrivateIPs: true,
		Registries: []config.UpstreamRegistry{{
			Host:               upstreamHost,
			Scheme:             "https",
			InsecureSkipVerify: true,
		}},
	})

	modules := modulev1connect.NewModuleServiceClient(s.client, s.url)
	v1beta1Uploads := modulev1beta1connect.NewUploadServiceClient(s.client, s.url)
	v1Graphs := modulev1connect.NewGraphServiceClient(s.client, s.url)
	v1beta1Graphs := modulev1beta1connect.NewGraphServiceClient(s.client, s.url)
	v1beta1Downloads := modulev1beta1connect.NewDownloadServiceClient(s.client, s.url)
	fdsClient := modulev1connect.NewFileDescriptorSetServiceClient(s.client, s.url)

	if _, err := modules.CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{
		Values: []*modulev1.CreateModulesRequest_Value{{
			OwnerRef:   ownerNameRef("alice"),
			Name:       "app",
			Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC,
		}},
	}, s.alice)); err != nil {
		t.Fatalf("CreateModules: %v", err)
	}

	appProto := []byte("syntax = \"proto3\";\npackage acme.app.v1;\nimport \"up/api/v1/api.proto\";\nmessage App { up.api.v1.Api api = 1; }\n")
	upResp, err := v1beta1Uploads.Upload(ctx, withToken(&modulev1beta1.UploadRequest{
		Contents: []*modulev1beta1.UploadRequest_Content{{
			ModuleRef: v1beta1ModuleNameRef("alice", "app"),
			Files:     []*modulev1beta1.File{{Path: "acme/app/v1/app.proto", Content: appProto}},
		}},
		DepRefs: []*modulev1beta1.UploadRequest_DepRef{{
			CommitId: upAPI.GetId(),
			Registry: upstreamHost,
		}},
	}, s.alice))
	if err != nil {
		t.Fatalf("v1beta1 Upload: %v", err)
	}
	if len(upResp.Msg.GetCommits()) != 1 {
		t.Fatalf("Upload returned %d commits, want 1", len(upResp.Msg.GetCommits()))
	}
	appCommit := upResp.Msg.GetCommits()[0]

	// 1. Verify B5 digest includes both direct (upAPI) and transitive (upBase) external deps.
	wantB5, err := digest.B5(
		[]digest.File{{Path: "acme/app/v1/app.proto", Content: appProto}},
		[][]byte{upAPI.GetDigest().GetValue(), upBase.GetDigest().GetValue()},
	)
	if err != nil {
		t.Fatalf("digest.B5: %v", err)
	}
	if appCommit.GetDigest().GetType() != modulev1beta1.DigestType_DIGEST_TYPE_B5 ||
		!slices.Equal(appCommit.GetDigest().GetValue(), wantB5) {
		t.Fatalf("app B5 mismatch:\ngot  %x\nwant %x", appCommit.GetDigest().GetValue(), wantB5)
	}

	// 2. Verify commit_external_deps persistence in SQLite.
	storedExtDeps, err := s.meta.ListCommitExternalDeps(ctx, appCommit.GetId())
	if err != nil {
		t.Fatalf("ListCommitExternalDeps: %v", err)
	}
	wantExtDeps := []storage.ExternalDep{
		{Registry: upstreamHost, CommitID: upAPI.GetId(), Direct: true},
		{Registry: upstreamHost, CommitID: upBase.GetId(), Direct: false},
	}
	slices.SortFunc(wantExtDeps, func(a, b storage.ExternalDep) int {
		if a.Registry != b.Registry {
			return strings.Compare(a.Registry, b.Registry)
		}
		return strings.Compare(a.CommitID, b.CommitID)
	})
	if !slices.Equal(storedExtDeps, wantExtDeps) {
		t.Fatalf("commit_external_deps = %+v, want %+v", storedExtDeps, wantExtDeps)
	}

	// 3. Shut down the upstream server completely to prove 0 network calls on all reads!
	if upstreamHits.Load() == 0 {
		t.Fatal("expected upstream server to be hit during upload")
	}
	hitsAfterUpload := upstreamHits.Load()
	closeUpstream()

	// 4. Verify v1.GraphService/GetGraph returns RegistryCommitIds + edges.
	v1GraphResp, err := v1Graphs.GetGraph(ctx, withToken(&modulev1.GetGraphRequest{
		ResourceRefs: []*modulev1.ResourceRef{resourceNameRef("alice", "app", "", false)},
	}, ""))
	if err != nil {
		t.Fatalf("v1 GetGraph: %v", err)
	}
	v1g := v1GraphResp.Msg.GetGraph()
	gotV1Commits := make(map[string]*modulev1.Commit, len(v1g.GetCommits()))
	for _, c := range v1g.GetCommits() {
		gotV1Commits[c.GetId()] = c
	}
	if len(gotV1Commits) != 3 ||
		gotV1Commits[appCommit.GetId()] == nil ||
		gotV1Commits[upAPI.GetId()] == nil ||
		gotV1Commits[upBase.GetId()] == nil {
		t.Fatalf("v1 graph commits = %v, want app + upAPI + upBase", v1g.GetCommits())
	}
	if got := gotV1Commits[upAPI.GetId()]; got.GetOwnerId() != upAPI.GetOwnerId() || got.GetModuleId() != upAPI.GetModuleId() {
		t.Fatalf("v1 graph external commit upAPI owner/module ids = (%q, %q), want (%q, %q)",
			got.GetOwnerId(), got.GetModuleId(), upAPI.GetOwnerId(), upAPI.GetModuleId())
	}
	gotRegCommits := make(map[string]string)
	for _, rc := range v1g.GetRegistryCommitIds() {
		gotRegCommits[rc.GetCommitId()] = rc.GetRegistry()
	}
	if len(gotRegCommits) != 2 || gotRegCommits[upAPI.GetId()] != upstreamHost || gotRegCommits[upBase.GetId()] != upstreamHost {
		t.Fatalf("v1 graph registry_commit_ids = %v, want {%s: %s, %s: %s}",
			gotRegCommits, upAPI.GetId(), upstreamHost, upBase.GetId(), upstreamHost)
	}
	type edgePair struct{ from, to string }
	var v1Edges []edgePair
	for _, e := range v1g.GetEdges() {
		v1Edges = append(v1Edges, edgePair{e.GetFromNode().GetCommitId(), e.GetToNode().GetCommitId()})
	}
	for _, want := range []edgePair{
		{appCommit.GetId(), upAPI.GetId()},
		{upAPI.GetId(), upBase.GetId()},
	} {
		if !slices.Contains(v1Edges, want) {
			t.Fatalf("v1 graph edges %v missing %v", v1Edges, want)
		}
	}

	// 5. Verify v1beta1.GraphService/GetGraph returns local & external commits with accurate registries.
	v1beta1GraphResp, err := v1beta1Graphs.GetGraph(ctx, withToken(&modulev1beta1.GetGraphRequest{
		ResourceRefs: []*modulev1beta1.GetGraphRequest_ResourceRef{{
			ResourceRef: v1beta1ResourceNameRef("alice", "app", "", false),
			Registry:    "bsr.example.com",
		}},
	}, ""))
	if err != nil {
		t.Fatalf("v1beta1 GetGraph: %v", err)
	}
	bg := v1beta1GraphResp.Msg.GetGraph()
	gotBetaCommits := make(map[string]string)
	for _, gc := range bg.GetCommits() {
		gotBetaCommits[gc.GetCommit().GetId()] = gc.GetRegistry()
	}
	if len(gotBetaCommits) != 3 ||
		gotBetaCommits[appCommit.GetId()] != "bsr.example.com" ||
		gotBetaCommits[upAPI.GetId()] != upstreamHost ||
		gotBetaCommits[upBase.GetId()] != upstreamHost {
		t.Fatalf("v1beta1 graph commits = %v", gotBetaCommits)
	}
	type betaEdge struct{ fromReg, fromID, toReg, toID string }
	var betaEdges []betaEdge
	for _, e := range bg.GetEdges() {
		betaEdges = append(betaEdges, betaEdge{
			fromReg: e.GetFromNode().GetRegistry(),
			fromID:  e.GetFromNode().GetCommitId(),
			toReg:   e.GetToNode().GetRegistry(),
			toID:    e.GetToNode().GetCommitId(),
		})
	}
	for _, want := range []betaEdge{
		{"bsr.example.com", appCommit.GetId(), upstreamHost, upAPI.GetId()},
		{upstreamHost, upAPI.GetId(), upstreamHost, upBase.GetId()},
	} {
		if !slices.Contains(betaEdges, want) {
			t.Fatalf("v1beta1 graph edges %v missing %v", betaEdges, want)
		}
	}

	// 6. Verify v1beta1 Download returns synthesized buf.lock with external dep info & B5 digest.
	dlResp, err := v1beta1Downloads.Download(ctx, withToken(&modulev1beta1.DownloadRequest{
		Values: []*modulev1beta1.DownloadRequest_Value{{
			ResourceRef: v1beta1ResourceNameRef("alice", "app", "", false),
		}},
	}, ""))
	if err != nil {
		t.Fatalf("v1beta1 Download: %v", err)
	}
	lockText := string(dlResp.Msg.GetContents()[0].GetV1BufLockFile().GetContent())
	for _, substr := range []string{
		"remote: " + upstreamHost,
		"owner: upowner",
		"repository: upapi",
		"repository: upbase",
		"commit: " + upAPI.GetId(),
		"commit: " + upBase.GetId(),
		"digest: " + digest.String(digest.TypeB5, upAPI.GetDigest().GetValue()),
		"digest: " + digest.String(digest.TypeB5, upBase.GetDigest().GetValue()),
	} {
		if !strings.Contains(lockText, substr) {
			t.Fatalf("synthesized buf.lock missing %q:\n%s", substr, lockText)
		}
	}

	// 7. Verify GetFileDescriptorSet succeeds with 0 network calls!
	fdsResp, err := fdsClient.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{
		ResourceRef: resourceNameRef("alice", "app", "", false),
	}, ""))
	if err != nil {
		t.Fatalf("GetFileDescriptorSet: %v", err)
	}
	var fdsFiles []string
	for _, fd := range fdsResp.Msg.GetFileDescriptorSet().GetFile() {
		fdsFiles = append(fdsFiles, fd.GetName())
	}
	for _, want := range []string{"acme/app/v1/app.proto", "up/api/v1/api.proto", "up/base/v1/base.proto"} {
		if !slices.Contains(fdsFiles, want) {
			t.Fatalf("FDS files %v missing %q", fdsFiles, want)
		}
	}
	if upstreamHits.Load() != hitsAfterUpload {
		t.Fatalf("upstream hit count changed from %d to %d during read operations", hitsAfterUpload, upstreamHits.Load())
	}
}

func TestV1Beta1UploadUpstreamErrorMapping(t *testing.T) {
	ctx := context.Background()
	extID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	appReq := func(reg string) *modulev1beta1.UploadRequest {
		return &modulev1beta1.UploadRequest{
			Contents: []*modulev1beta1.UploadRequest_Content{{
				ModuleRef: v1beta1ModuleNameRef("alice", "app"),
				Files: []*modulev1beta1.File{{
					Path:    "acme/app/v1/app.proto",
					Content: []byte("syntax = \"proto3\";\npackage acme.app.v1;\nmessage App {}\n"),
				}},
			}},
			DepRefs: []*modulev1beta1.UploadRequest_DepRef{{
				CommitId: extID,
				Registry: reg,
			}},
		}
	}

	// 1. Upstreams disabled => CodeFailedPrecondition.
	disabledSrv := newCrossRegistryServer(t, config.UpstreamsConfig{Enabled: false})
	if _, err := modulev1connect.NewModuleServiceClient(disabledSrv.client, disabledSrv.url).CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{
		Values: []*modulev1.CreateModulesRequest_Value{{
			OwnerRef: ownerNameRef("alice"), Name: "app", Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC,
		}},
	}, disabledSrv.alice)); err != nil {
		t.Fatal(err)
	}
	_, err := modulev1beta1connect.NewUploadServiceClient(disabledSrv.client, disabledSrv.url).Upload(ctx, withToken(appReq("buf.build"), disabledSrv.alice))
	wantCode(t, err, connect.CodeFailedPrecondition)

	// 2. Registry not in allowlist => CodePermissionDenied.
	allowlistSrv := newCrossRegistryServer(t, config.UpstreamsConfig{
		Enabled:    true,
		Registries: []config.UpstreamRegistry{{Host: "buf.build"}},
	})
	if _, err := modulev1connect.NewModuleServiceClient(allowlistSrv.client, allowlistSrv.url).CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{
		Values: []*modulev1.CreateModulesRequest_Value{{
			OwnerRef: ownerNameRef("alice"), Name: "app", Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC,
		}},
	}, allowlistSrv.alice)); err != nil {
		t.Fatal(err)
	}
	_, err = modulev1beta1connect.NewUploadServiceClient(allowlistSrv.client, allowlistSrv.url).Upload(ctx, withToken(appReq("evil.example.com"), allowlistSrv.alice))
	wantCode(t, err, connect.CodePermissionDenied)
}

func TestToConnectErrorUpstreamSentinels(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	cases := []struct {
		name string
		err  error
		want connect.Code
	}{
		{"upstreams disabled", fmt.Errorf("wrap: %w", upstream.ErrUpstreamsDisabled), connect.CodeFailedPrecondition},
		{"registry not allowed", fmt.Errorf("wrap: %w", upstream.ErrRegistryNotAllowed), connect.CodePermissionDenied},
		{"offline cache miss", fmt.Errorf("wrap: %w", upstream.ErrOfflineCacheMiss), connect.CodeFailedPrecondition},
		{"digest mismatch", fmt.Errorf("wrap: %w", upstream.ErrDigestMismatch), connect.CodeFailedPrecondition},
		{"ssrf blocked", fmt.Errorf("wrap: %w: 10.0.0.1:443", upstream.ErrSSRFBlocked), connect.CodeFailedPrecondition},
		{"max commit bytes", fmt.Errorf("wrap: %w", upstream.ErrMaxCommitBytes), connect.CodeResourceExhausted},
		{"max dep depth", fmt.Errorf("wrap: %w", upstream.ErrMaxDepDepth), connect.CodeInvalidArgument},
		{"dep cycle", fmt.Errorf("wrap: %w", upstream.ErrDepCycle), connect.CodeInvalidArgument},
		{"invalid commit", fmt.Errorf("wrap: %w", upstream.ErrInvalidCommit), connect.CodeInvalidArgument},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := toConnectError(ctx, logger, tc.err)
			wantCode(t, got, tc.want)
			if errors.Is(tc.err, upstream.ErrSSRFBlocked) && strings.Contains(got.Error(), "10.0.0.1") {
				t.Fatalf("ErrSSRFBlocked leaked internal IP in error message: %v", got)
			}
		})
	}
}
