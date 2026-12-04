package upstream_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/owner/v1/ownerv1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	ownerv1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/owner/v1"
	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/icycodes/protobay/internal/config"
	"github.com/icycodes/protobay/internal/digest"
	"github.com/icycodes/protobay/internal/storage"
	"github.com/icycodes/protobay/internal/storage/blobfs"
	"github.com/icycodes/protobay/internal/storage/sqlite"
	"github.com/icycodes/protobay/internal/upstream"
)

type mockDep struct {
	registry string // empty => same registry as parent
	commitID string
}

type mockCommit struct {
	id         string
	ownerID    string
	ownerName  string
	isOrg      bool
	moduleID   string
	moduleName string
	createTime time.Time
	files      []digest.File
	// downloadFiles overrides files returned by DownloadService (e.g. to simulate tampering).
	downloadFiles []digest.File
	// directDeps are the direct dependency edges emitted by GetGraph.
	directDeps []mockDep
	// b5Override lets tests specify a custom B5 digest (otherwise computed from files + depB5).
	b5 []byte
}

type mockBSR struct {
	modulev1connect.UnimplementedCommitServiceHandler
	modulev1connect.UnimplementedGraphServiceHandler
	modulev1connect.UnimplementedDownloadServiceHandler
	modulev1connect.UnimplementedModuleServiceHandler
	ownerv1connect.UnimplementedOwnerServiceHandler

	mu          sync.RWMutex
	commits     map[string]*mockCommit
	owners      map[string]*ownerv1.Owner
	modules     map[string]*modulev1.Module
	denyNames   bool
	requireAuth string // expected "Bearer <token>"
	delay       time.Duration

	// Optional hook invoked inside GetCommits before returning (for concurrency tests).
	onGetCommits func()

	getCommitsCalls atomic.Int64
	getGraphCalls   atomic.Int64
	downloadCalls   atomic.Int64
	totalHTTPReqs   atomic.Int64
	lastAuthHeader  atomic.Value // string
}

func newMockBSR() *mockBSR {
	return &mockBSR{
		commits: make(map[string]*mockCommit),
		owners:  make(map[string]*ownerv1.Owner),
		modules: make(map[string]*modulev1.Module),
	}
}

func (m *mockBSR) addCommit(c *mockCommit) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := strings.ToLower(c.id)
	m.commits[id] = c
	if c.ownerID != "" && c.ownerName != "" {
		if c.isOrg {
			m.owners[c.ownerID] = &ownerv1.Owner{
				Value: &ownerv1.Owner_Organization{
					Organization: &ownerv1.Organization{Id: c.ownerID, Name: c.ownerName},
				},
			}
		} else {
			m.owners[c.ownerID] = &ownerv1.Owner{
				Value: &ownerv1.Owner_User{
					User: &ownerv1.User{Id: c.ownerID, Name: c.ownerName},
				},
			}
		}
	}
	if c.moduleID != "" && c.moduleName != "" {
		m.modules[c.moduleID] = &modulev1.Module{
			Id:      c.moduleID,
			OwnerId: c.ownerID,
			Name:    c.moduleName,
		}
	}
}

func (m *mockBSR) startTLS(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewTLSServer(m.handler())
	t.Cleanup(srv.Close)
	return srv, strings.TrimPrefix(srv.URL, "https://")
}

func (m *mockBSR) startHTTP(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewServer(m.handler())
	t.Cleanup(srv.Close)
	return srv, strings.TrimPrefix(srv.URL, "http://")
}

func (m *mockBSR) handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle(modulev1connect.NewCommitServiceHandler(m))
	mux.Handle(modulev1connect.NewGraphServiceHandler(m))
	mux.Handle(modulev1connect.NewDownloadServiceHandler(m))
	mux.Handle(modulev1connect.NewModuleServiceHandler(m))
	mux.Handle(ownerv1connect.NewOwnerServiceHandler(m))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.totalHTTPReqs.Add(1)
		if auth := r.Header.Get("Authorization"); auth != "" {
			m.lastAuthHeader.Store(auth)
		}
		if m.requireAuth != "" && r.Header.Get("Authorization") != m.requireAuth {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (m *mockBSR) sleep(ctx context.Context) error {
	if m.delay <= 0 {
		return nil
	}
	t := time.NewTimer(m.delay)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *mockBSR) GetCommits(ctx context.Context, req *connect.Request[modulev1.GetCommitsRequest]) (*connect.Response[modulev1.GetCommitsResponse], error) {
	m.getCommitsCalls.Add(1)
	if m.onGetCommits != nil {
		m.onGetCommits()
	}
	if err := m.sleep(ctx); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*modulev1.Commit, 0, len(req.Msg.GetResourceRefs()))
	for _, ref := range req.Msg.GetResourceRefs() {
		id := strings.ToLower(ref.GetId())
		c, ok := m.commits[id]
		if !ok {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("commit not found"))
		}
		out = append(out, c.toProto())
	}
	return connect.NewResponse(&modulev1.GetCommitsResponse{Commits: out}), nil
}

func (m *mockBSR) GetGraph(ctx context.Context, req *connect.Request[modulev1.GetGraphRequest]) (*connect.Response[modulev1.GetGraphResponse], error) {
	m.getGraphCalls.Add(1)
	if err := m.sleep(ctx); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	g := &modulev1.Graph{}
	seenCommits := make(map[string]bool)
	seenRegCommit := make(map[string]bool)

	var walk func(id string) error
	walk = func(id string) error {
		id = strings.ToLower(id)
		if seenCommits[id] {
			return nil
		}
		c, ok := m.commits[id]
		if !ok {
			return connect.NewError(connect.CodeNotFound, errors.New("commit not found"))
		}
		seenCommits[id] = true
		g.Commits = append(g.Commits, c.toProto())
		for _, dep := range c.directDeps {
			depID := strings.ToLower(dep.commitID)
			g.Edges = append(g.Edges, &modulev1.Graph_Edge{
				FromNode: &modulev1.Graph_Node{CommitId: c.id},
				ToNode:   &modulev1.Graph_Node{CommitId: depID},
			})
			if dep.registry != "" {
				if !seenRegCommit[depID] {
					seenRegCommit[depID] = true
					g.RegistryCommitIds = append(g.RegistryCommitIds, &modulev1.Graph_RegistryCommitID{
						CommitId: depID,
						Registry: dep.registry,
					})
				}
			} else if _, local := m.commits[depID]; local {
				if err := walk(depID); err != nil {
					return err
				}
			}
		}
		return nil
	}

	for _, ref := range req.Msg.GetResourceRefs() {
		if err := walk(ref.GetId()); err != nil {
			return nil, err
		}
	}
	return connect.NewResponse(&modulev1.GetGraphResponse{Graph: g}), nil
}

func (m *mockBSR) Download(ctx context.Context, req *connect.Request[modulev1.DownloadRequest]) (*connect.Response[modulev1.DownloadResponse], error) {
	m.downloadCalls.Add(1)
	if err := m.sleep(ctx); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	contents := make([]*modulev1.DownloadResponse_Content, 0, len(req.Msg.GetValues()))
	for _, v := range req.Msg.GetValues() {
		id := strings.ToLower(v.GetResourceRef().GetId())
		c, ok := m.commits[id]
		if !ok {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("commit not found"))
		}
		src := c.files
		if c.downloadFiles != nil {
			src = c.downloadFiles
		}
		files := make([]*modulev1.File, len(src))
		for i, f := range src {
			files[i] = &modulev1.File{Path: f.Path, Content: f.Content}
		}
		contents = append(contents, &modulev1.DownloadResponse_Content{
			Commit: c.toProto(),
			Files:  files,
		})
	}
	return connect.NewResponse(&modulev1.DownloadResponse{Contents: contents}), nil
}

func (m *mockBSR) GetOwners(ctx context.Context, req *connect.Request[ownerv1.GetOwnersRequest]) (*connect.Response[ownerv1.GetOwnersResponse], error) {
	if m.denyNames {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("owner lookup denied"))
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*ownerv1.Owner, 0, len(req.Msg.GetOwnerRefs()))
	for _, ref := range req.Msg.GetOwnerRefs() {
		o, ok := m.owners[ref.GetId()]
		if !ok {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("owner not found"))
		}
		out = append(out, o)
	}
	return connect.NewResponse(&ownerv1.GetOwnersResponse{Owners: out}), nil
}

func (m *mockBSR) GetModules(ctx context.Context, req *connect.Request[modulev1.GetModulesRequest]) (*connect.Response[modulev1.GetModulesResponse], error) {
	if m.denyNames {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("module lookup denied"))
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*modulev1.Module, 0, len(req.Msg.GetModuleRefs()))
	for _, ref := range req.Msg.GetModuleRefs() {
		mod, ok := m.modules[ref.GetId()]
		if !ok {
			return nil, connect.NewError(connect.CodeNotFound, errors.New("module not found"))
		}
		out = append(out, mod)
	}
	return connect.NewResponse(&modulev1.GetModulesResponse{Modules: out}), nil
}

func (c *mockCommit) toProto() *modulev1.Commit {
	var ts *timestamppb.Timestamp
	if !c.createTime.IsZero() {
		ts = timestamppb.New(c.createTime)
	}
	return &modulev1.Commit{
		Id:         c.id,
		CreateTime: ts,
		OwnerId:    c.ownerID,
		ModuleId:   c.moduleID,
		Digest: &modulev1.Digest{
			Type:  modulev1.DigestType_DIGEST_TYPE_B5,
			Value: c.b5,
		},
	}
}

func mustB5(t *testing.T, files []digest.File, depB5 ...[]byte) []byte {
	t.Helper()
	b5, err := digest.B5(files, depB5)
	if err != nil {
		t.Fatalf("digest.B5: %v", err)
	}
	return b5
}

func newTestStores(t *testing.T) (storage.MetadataStore, storage.BlobStore) {
	t.Helper()
	dir := t.TempDir()
	meta, err := sqlite.Open(context.Background(), filepath.Join(dir, "protobay.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = meta.Close() })
	blobs, err := blobfs.New(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatalf("blobfs.New: %v", err)
	}
	return meta, blobs
}

func TestFetchCommitHappyPathAndCacheHit(t *testing.T) {
	ctx := context.Background()
	meta, blobs := newTestStores(t)

	files := []digest.File{
		{Path: "acme/v1/foo.proto", Content: []byte("syntax = \"proto3\";\npackage acme.v1;\nmessage Foo {}\n")},
		{Path: "LICENSE", Content: []byte("Apache-2.0\n")},
		{Path: "README.md", Content: []byte("# acme\n")},
	}
	created := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	b5 := mustB5(t, files)

	bsr := newMockBSR()
	bsr.addCommit(&mockCommit{
		id:         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		ownerID:    "owner-1",
		ownerName:  "acme",
		isOrg:      true,
		moduleID:   "mod-1",
		moduleName: "widgets",
		createTime: created,
		files:      files,
		b5:         b5,
	})
	_, host := bsr.startTLS(t)

	fetcher := upstream.New(config.UpstreamsConfig{
		Enabled:         true,
		AllowPrivateIPs: true,
		FetchTimeout:    config.Duration(10 * time.Second),
		MaxCommitBytes:  1 << 20,
		MaxDepDepth:     16,
		Registries: []config.UpstreamRegistry{
			{Host: strings.ToUpper(host), Scheme: "https", InsecureSkipVerify: true},
		},
	}, meta, blobs, nil)

	// ResolveRegistry is case-insensitive.
	reg, ok := fetcher.ResolveRegistry(strings.ToUpper(host))
	if !ok || reg.Host != host {
		t.Fatalf("ResolveRegistry = (%+v, %v), want host=%q ok=true", reg, ok, host)
	}

	// Fetch using uppercase registry & commit ID to verify normalization.
	gotCommit, gotFiles, gotDeps, err := fetcher.FetchCommit(ctx, " "+strings.ToUpper(host)+" ", " AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ")
	if err != nil {
		t.Fatalf("FetchCommit: %v", err)
	}
	if gotCommit.Registry != host || gotCommit.CommitID != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("unexpected commit identity: %+v", gotCommit)
	}
	if gotCommit.OwnerName != "acme" || gotCommit.ModuleName != "widgets" {
		t.Fatalf("unexpected names: owner=%q module=%q", gotCommit.OwnerName, gotCommit.ModuleName)
	}
	if !bytes.Equal(gotCommit.B5Digest, b5) {
		t.Fatalf("B5 mismatch: got %x want %x", gotCommit.B5Digest, b5)
	}
	if !gotCommit.CreateTime.Equal(created) {
		t.Fatalf("CreateTime = %v, want %v", gotCommit.CreateTime, created)
	}
	if len(gotFiles) != 3 {
		t.Fatalf("len(files) = %d, want 3", len(gotFiles))
	}
	if gotFiles[0].Path != "LICENSE" || gotFiles[0].Type != storage.FileTypeLicense ||
		gotFiles[1].Path != "README.md" || gotFiles[1].Type != storage.FileTypeDoc ||
		gotFiles[2].Path != "acme/v1/foo.proto" || gotFiles[2].Type != storage.FileTypeProto {
		t.Fatalf("unexpected files: %+v", gotFiles)
	}
	if len(gotDeps) != 0 {
		t.Fatalf("len(deps) = %d, want 0", len(gotDeps))
	}

	// Verify file blobs were persisted in BlobStore.
	for _, f := range gotFiles {
		raw, err := blobs.Get(ctx, hex.EncodeToString(f.Digest))
		if err != nil {
			t.Fatalf("blobs.Get(%s): %v", f.Path, err)
		}
		if int64(len(raw)) != f.Size {
			t.Fatalf("blob size for %s = %d, want %d", f.Path, len(raw), f.Size)
		}
	}

	// Second call must hit cache and make ZERO upstream RPCs.
	reqsBefore := bsr.totalHTTPReqs.Load()
	cachedCommit, cachedFiles, cachedDeps, err := fetcher.FetchCommit(ctx, host, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatalf("second FetchCommit (cache hit): %v", err)
	}
	if bsr.totalHTTPReqs.Load() != reqsBefore {
		t.Fatalf("cache hit made %d HTTP requests, want 0", bsr.totalHTTPReqs.Load()-reqsBefore)
	}
	if !reflect.DeepEqual(cachedCommit, gotCommit) || !reflect.DeepEqual(cachedFiles, gotFiles) || !reflect.DeepEqual(cachedDeps, gotDeps) {
		t.Fatalf("cached result differs from fetched result")
	}
}

func TestFetchCommitBestEffortNamesWhenDenied(t *testing.T) {
	ctx := context.Background()
	meta, blobs := newTestStores(t)

	files := []digest.File{{Path: "a.proto", Content: []byte("syntax = \"proto3\";\n")}}
	bsr := newMockBSR()
	bsr.denyNames = true
	bsr.addCommit(&mockCommit{
		id:       "11111111111111111111111111111111",
		ownerID:  "o1",
		moduleID: "m1",
		files:    files,
		b5:       mustB5(t, files),
	})
	_, host := bsr.startTLS(t)

	fetcher := upstream.New(config.UpstreamsConfig{
		Enabled:         true,
		AllowPrivateIPs: true,
		Registries:      []config.UpstreamRegistry{{Host: host, Scheme: "https", InsecureSkipVerify: true}},
	}, meta, blobs, nil)

	c, _, _, err := fetcher.FetchCommit(ctx, host, "11111111111111111111111111111111")
	if err != nil {
		t.Fatalf("FetchCommit with denied owner/module names: %v", err)
	}
	if c.OwnerName != "" || c.ModuleName != "" {
		t.Fatalf("expected empty owner/module names, got %q/%q", c.OwnerName, c.ModuleName)
	}
}

func TestFetchCommitTransitiveSameUpstream(t *testing.T) {
	ctx := context.Background()
	meta, blobs := newTestStores(t)

	// Chain: A -> B -> C, plus A -> C? No, keep pure chain A -> B -> C to test direct vs transitive flags.
	filesC := []digest.File{{Path: "c/v1/c.proto", Content: []byte("syntax = \"proto3\";\npackage c.v1;\n")}}
	b5C := mustB5(t, filesC)

	filesB := []digest.File{{Path: "b/v1/b.proto", Content: []byte("syntax = \"proto3\";\npackage b.v1;\nimport \"c/v1/c.proto\";\n")}}
	b5B := mustB5(t, filesB, b5C)

	filesA := []digest.File{{Path: "a/v1/a.proto", Content: []byte("syntax = \"proto3\";\npackage a.v1;\nimport \"b/v1/b.proto\";\n")}}
	b5A := mustB5(t, filesA, b5B, b5C)

	bsr := newMockBSR()
	bsr.addCommit(&mockCommit{id: "cccccccccccccccccccccccccccccccc", files: filesC, b5: b5C})
	bsr.addCommit(&mockCommit{
		id:         "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		files:      filesB,
		b5:         b5B,
		directDeps: []mockDep{{commitID: "cccccccccccccccccccccccccccccccc"}},
	})
	bsr.addCommit(&mockCommit{
		id:         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		files:      filesA,
		b5:         b5A,
		directDeps: []mockDep{{commitID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}},
	})
	_, host := bsr.startTLS(t)

	fetcher := upstream.New(config.UpstreamsConfig{
		Enabled:         true,
		AllowPrivateIPs: true,
		Registries:      []config.UpstreamRegistry{{Host: host, Scheme: "https", InsecureSkipVerify: true}},
	}, meta, blobs, nil)

	cA, _, depsA, err := fetcher.FetchCommit(ctx, host, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatalf("FetchCommit(A): %v", err)
	}
	if !bytes.Equal(cA.B5Digest, b5A) {
		t.Fatal("A B5 mismatch")
	}
	wantDepsA := []storage.ExternalDep{
		{Registry: host, CommitID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Direct: true},
		{Registry: host, CommitID: "cccccccccccccccccccccccccccccccc", Direct: false},
	}
	if !reflect.DeepEqual(depsA, wantDepsA) {
		t.Fatalf("depsA = %+v, want %+v", depsA, wantDepsA)
	}

	// B and C should both be cached now.
	if _, _, depsB, err := meta.GetExternalCommit(ctx, host, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"); err != nil {
		t.Fatalf("B not cached: %v", err)
	} else if !reflect.DeepEqual(depsB, []storage.ExternalDep{{Registry: host, CommitID: "cccccccccccccccccccccccccccccccc", Direct: true}}) {
		t.Fatalf("depsB = %+v", depsB)
	}
	if _, _, depsC, err := meta.GetExternalCommit(ctx, host, "cccccccccccccccccccccccccccccccc"); err != nil {
		t.Fatalf("C not cached: %v", err)
	} else if len(depsC) != 0 {
		t.Fatalf("depsC = %+v, want empty", depsC)
	}
}

func TestFetchCommitDiamondDepsPreservesDirectFlags(t *testing.T) {
	ctx := context.Background()
	meta, blobs := newTestStores(t)

	// Diamond + shared direct/transitive edge:
	//   A -> B (direct), A -> C (direct)
	//   B -> C (direct), B -> D (direct)
	//   C -> D (direct)
	filesD := []digest.File{{Path: "d.proto", Content: []byte("syntax = \"proto3\";\npackage d;\n")}}
	b5D := mustB5(t, filesD)

	filesC := []digest.File{{Path: "c.proto", Content: []byte("syntax = \"proto3\";\npackage c;\n")}}
	b5C := mustB5(t, filesC, b5D)

	filesB := []digest.File{{Path: "b.proto", Content: []byte("syntax = \"proto3\";\npackage b;\n")}}
	b5B := mustB5(t, filesB, b5C, b5D)

	filesA := []digest.File{{Path: "a.proto", Content: []byte("syntax = \"proto3\";\npackage a;\n")}}
	b5A := mustB5(t, filesA, b5B, b5C, b5D)

	bsr := newMockBSR()
	bsr.addCommit(&mockCommit{id: "dddddddddddddddddddddddddddddddd", files: filesD, b5: b5D})
	bsr.addCommit(&mockCommit{
		id:         "cccccccccccccccccccccccccccccccc",
		files:      filesC,
		b5:         b5C,
		directDeps: []mockDep{{commitID: "dddddddddddddddddddddddddddddddd"}},
	})
	bsr.addCommit(&mockCommit{
		id:    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		files: filesB,
		b5:    b5B,
		directDeps: []mockDep{
			{commitID: "cccccccccccccccccccccccccccccccc"},
			{commitID: "dddddddddddddddddddddddddddddddd"},
		},
	})
	bsr.addCommit(&mockCommit{
		id:    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		files: filesA,
		b5:    b5A,
		directDeps: []mockDep{
			{commitID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
			{commitID: "cccccccccccccccccccccccccccccccc"},
		},
	})
	_, host := bsr.startTLS(t)

	fetcher := upstream.New(config.UpstreamsConfig{
		Enabled:         true,
		AllowPrivateIPs: true,
		Registries:      []config.UpstreamRegistry{{Host: host, Scheme: "https", InsecureSkipVerify: true}},
	}, meta, blobs, nil)

	cA, _, depsA, err := fetcher.FetchCommit(ctx, host, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatalf("FetchCommit(A): %v", err)
	}
	if !bytes.Equal(cA.B5Digest, b5A) {
		t.Fatal("A B5 mismatch")
	}
	wantDeps := []storage.ExternalDep{
		{Registry: host, CommitID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Direct: true},
		{Registry: host, CommitID: "cccccccccccccccccccccccccccccccc", Direct: true},
		{Registry: host, CommitID: "dddddddddddddddddddddddddddddddd", Direct: false},
	}
	if !reflect.DeepEqual(depsA, wantDeps) {
		t.Fatalf("depsA = %+v, want %+v", depsA, wantDeps)
	}
	// Each of the 4 commits should have been downloaded exactly once (D and C hit cache on subsequent refs).
	if got := bsr.downloadCalls.Load(); got != 4 {
		t.Fatalf("Download called %d times, want 4", got)
	}
}

func TestFetchCommitCrossUpstream(t *testing.T) {
	ctx := context.Background()
	meta, blobs := newTestStores(t)

	// regB hosts B (with no deps); regA hosts A which depends on regB/B.
	filesB := []digest.File{{Path: "common/v1/types.proto", Content: []byte("syntax = \"proto3\";\npackage common.v1;\n")}}
	b5B := mustB5(t, filesB)
	bsrB := newMockBSR()
	bsrB.addCommit(&mockCommit{
		id:         "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		ownerID:    "ob",
		ownerName:  "commonorg",
		moduleID:   "mb",
		moduleName: "common",
		files:      filesB,
		b5:         b5B,
	})
	_, hostB := bsrB.startTLS(t)

	filesA := []digest.File{{Path: "app/v1/app.proto", Content: []byte("syntax = \"proto3\";\npackage app.v1;\nimport \"common/v1/types.proto\";\n")}}
	b5A := mustB5(t, filesA, b5B)
	bsrA := newMockBSR()
	bsrA.addCommit(&mockCommit{
		id:         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		ownerID:    "oa",
		ownerName:  "apporg",
		moduleID:   "ma",
		moduleName: "app",
		files:      filesA,
		b5:         b5A,
		directDeps: []mockDep{{registry: hostB, commitID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}},
	})
	_, hostA := bsrA.startTLS(t)

	fetcher := upstream.New(config.UpstreamsConfig{
		Enabled:         true,
		AllowPrivateIPs: true,
		Registries: []config.UpstreamRegistry{
			{Host: hostA, Scheme: "https", InsecureSkipVerify: true},
			{Host: hostB, Scheme: "https", InsecureSkipVerify: true},
		},
	}, meta, blobs, nil)

	cA, _, depsA, err := fetcher.FetchCommit(ctx, hostA, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatalf("FetchCommit cross-upstream: %v", err)
	}
	if !bytes.Equal(cA.B5Digest, b5A) {
		t.Fatal("A B5 mismatch")
	}
	wantDeps := []storage.ExternalDep{
		{Registry: hostB, CommitID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Direct: true},
	}
	if !reflect.DeepEqual(depsA, wantDeps) {
		t.Fatalf("depsA = %+v, want %+v", depsA, wantDeps)
	}

	// Verify B was fetched from hostB and cached under hostB.
	cB, _, _, err := meta.GetExternalCommit(ctx, hostB, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	if err != nil {
		t.Fatalf("GetExternalCommit(hostB, B): %v", err)
	}
	if cB.OwnerName != "commonorg" || cB.ModuleName != "common" {
		t.Fatalf("unexpected B metadata: %+v", cB)
	}

	// Cross-upstream dep pointing to an UNLISTED registry must be rejected.
	meta2, blobs2 := newTestStores(t)
	fetcherOnlyA := upstream.New(config.UpstreamsConfig{
		Enabled:         true,
		AllowPrivateIPs: true,
		Registries:      []config.UpstreamRegistry{{Host: hostA, Scheme: "https", InsecureSkipVerify: true}},
	}, meta2, blobs2, nil)
	if _, _, _, err := fetcherOnlyA.FetchCommit(ctx, hostA, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); !errors.Is(err, upstream.ErrRegistryNotAllowed) {
		t.Fatalf("cross-upstream dep to unlisted registry = %v, want ErrRegistryNotAllowed", err)
	}
}

func TestFetchCommitB5DigestMismatchNotPersisted(t *testing.T) {
	ctx := context.Background()
	meta, blobs := newTestStores(t)

	legitFiles := []digest.File{{Path: "a.proto", Content: []byte("syntax = \"proto3\";\nmessage Good {}\n")}}
	tamperedFiles := []digest.File{{Path: "a.proto", Content: []byte("syntax = \"proto3\";\nmessage Evil {}\n")}}

	bsr := newMockBSR()
	bsr.addCommit(&mockCommit{
		id:            "deadbeefdeadbeefdeadbeefdeadbeef",
		files:         legitFiles,
		downloadFiles: tamperedFiles, // Upstream serves tampered bytes!
		b5:            mustB5(t, legitFiles),
	})
	_, host := bsr.startTLS(t)

	fetcher := upstream.New(config.UpstreamsConfig{
		Enabled:         true,
		AllowPrivateIPs: true,
		Registries:      []config.UpstreamRegistry{{Host: host, Scheme: "https", InsecureSkipVerify: true}},
	}, meta, blobs, nil)

	_, _, _, err := fetcher.FetchCommit(ctx, host, "deadbeefdeadbeefdeadbeefdeadbeef")
	if !errors.Is(err, upstream.ErrDigestMismatch) {
		t.Fatalf("FetchCommit tampered = %v, want ErrDigestMismatch", err)
	}

	// Nothing must be persisted in metadata or blob store.
	if _, _, _, err := meta.GetExternalCommit(ctx, host, "deadbeefdeadbeefdeadbeefdeadbeef"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("tampered commit persisted in metadata: err=%v", err)
	}
	storedBlobs, err := blobs.List(ctx)
	if err != nil {
		t.Fatalf("blobs.List: %v", err)
	}
	if len(storedBlobs) != 0 {
		t.Fatalf("tampered commit wrote %d blobs, want 0", len(storedBlobs))
	}
}

func TestFetchCommitAllowlistAndDisabled(t *testing.T) {
	ctx := context.Background()
	meta, blobs := newTestStores(t)

	// Disabled upstreams must reject both ResolveRegistry and FetchCommit.
	disabled := upstream.New(config.UpstreamsConfig{
		Enabled:    false,
		Registries: []config.UpstreamRegistry{{Host: "buf.build"}},
	}, meta, blobs, nil)
	if _, ok := disabled.ResolveRegistry("buf.build"); ok {
		t.Fatal("ResolveRegistry returned ok=true when Enabled=false")
	}
	if _, _, _, err := disabled.FetchCommit(ctx, "buf.build", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); !errors.Is(err, upstream.ErrUpstreamsDisabled) {
		t.Fatalf("FetchCommit when disabled = %v, want ErrUpstreamsDisabled", err)
	}

	// Enabled upstreams must reject unlisted hosts.
	enabled := upstream.New(config.UpstreamsConfig{
		Enabled:    true,
		Registries: []config.UpstreamRegistry{{Host: "buf.build"}},
	}, meta, blobs, nil)
	if _, ok := enabled.ResolveRegistry("evil.example.com"); ok {
		t.Fatal("ResolveRegistry returned ok=true for unlisted host")
	}
	if _, _, _, err := enabled.FetchCommit(ctx, "evil.example.com", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); !errors.Is(err, upstream.ErrRegistryNotAllowed) {
		t.Fatalf("FetchCommit unlisted = %v, want ErrRegistryNotAllowed", err)
	}
}

func TestFetchCommitSSRFBlocked(t *testing.T) {
	ctx := context.Background()
	meta, blobs := newTestStores(t)

	files := []digest.File{{Path: "a.proto", Content: []byte("syntax = \"proto3\";\n")}}
	bsr := newMockBSR()
	bsr.addCommit(&mockCommit{
		id:    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		files: files,
		b5:    mustB5(t, files),
	})
	_, host := bsr.startTLS(t) // 127.0.0.1:<port>

	fetcher := upstream.New(config.UpstreamsConfig{
		Enabled:         true,
		AllowPrivateIPs: false, // SSRF guard active!
		Registries:      []config.UpstreamRegistry{{Host: host, Scheme: "https", InsecureSkipVerify: true}},
	}, meta, blobs, nil)

	_, _, _, err := fetcher.FetchCommit(ctx, host, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if !errors.Is(err, upstream.ErrSSRFBlocked) {
		t.Fatalf("FetchCommit against 127.0.0.1 with AllowPrivateIPs=false = %v, want ErrSSRFBlocked", err)
	}
	if bsr.totalHTTPReqs.Load() != 0 {
		t.Fatalf("server received %d requests despite SSRF guard", bsr.totalHTTPReqs.Load())
	}
}

func TestFetchCommitOfflineMode(t *testing.T) {
	ctx := context.Background()
	meta, blobs := newTestStores(t)

	files := []digest.File{{Path: "a.proto", Content: []byte("syntax = \"proto3\";\n")}}
	b5 := mustB5(t, files)

	bsr := newMockBSR()
	const (
		cachedID   = "cached00000000000000000000000001"
		uncachedID = "uncached000000000000000000000002"
	)
	bsr.addCommit(&mockCommit{id: cachedID, files: files, b5: b5})
	bsr.addCommit(&mockCommit{id: uncachedID, files: files, b5: b5})
	_, host := bsr.startTLS(t)

	// Pre-populate cache via online fetcher.
	online := upstream.New(config.UpstreamsConfig{
		Enabled:         true,
		AllowPrivateIPs: true,
		Offline:         false,
		Registries:      []config.UpstreamRegistry{{Host: host, Scheme: "https", InsecureSkipVerify: true}},
	}, meta, blobs, nil)
	if _, _, _, err := online.FetchCommit(ctx, host, cachedID); err != nil {
		t.Fatalf("pre-populate cache: %v", err)
	}

	reqsBefore := bsr.totalHTTPReqs.Load()

	// Offline fetcher serves cached commit with 0 HTTP requests and rejects uncached commit with 0 HTTP requests.
	offline := upstream.New(config.UpstreamsConfig{
		Enabled:         true,
		AllowPrivateIPs: true,
		Offline:         true,
		Registries:      []config.UpstreamRegistry{{Host: host, Scheme: "https", InsecureSkipVerify: true}},
	}, meta, blobs, nil)

	c, _, _, err := offline.FetchCommit(ctx, host, cachedID)
	if err != nil {
		t.Fatalf("offline cached FetchCommit: %v", err)
	}
	if !bytes.Equal(c.B5Digest, b5) {
		t.Fatal("cached B5 mismatch")
	}

	if _, _, _, err := offline.FetchCommit(ctx, host, uncachedID); !errors.Is(err, upstream.ErrOfflineCacheMiss) {
		t.Fatalf("offline uncached FetchCommit = %v, want ErrOfflineCacheMiss", err)
	}

	if bsr.totalHTTPReqs.Load() != reqsBefore {
		t.Fatalf("offline mode made %d HTTP requests, want 0", bsr.totalHTTPReqs.Load()-reqsBefore)
	}
}

func TestFetchCommitMaxCommitBytes(t *testing.T) {
	ctx := context.Background()
	meta, blobs := newTestStores(t)

	bigContent := bytes.Repeat([]byte("a"), 200)
	files := []digest.File{{Path: "big.proto", Content: bigContent}}

	bsr := newMockBSR()
	bsr.addCommit(&mockCommit{
		id:    "bigcommit00000000000000000000001",
		files: files,
		b5:    mustB5(t, files),
	})
	_, host := bsr.startTLS(t)

	fetcher := upstream.New(config.UpstreamsConfig{
		Enabled:         true,
		AllowPrivateIPs: true,
		MaxCommitBytes:  100,
		Registries:      []config.UpstreamRegistry{{Host: host, Scheme: "https", InsecureSkipVerify: true}},
	}, meta, blobs, nil)

	_, _, _, err := fetcher.FetchCommit(ctx, host, "bigcommit00000000000000000000001")
	if !errors.Is(err, upstream.ErrMaxCommitBytes) {
		t.Fatalf("FetchCommit oversized = %v, want ErrMaxCommitBytes", err)
	}
	if _, _, _, err := meta.GetExternalCommit(ctx, host, "bigcommit00000000000000000000001"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("oversized commit persisted: err=%v", err)
	}
}

func TestFetchCommitMaxDepDepthAndCycle(t *testing.T) {
	ctx := context.Background()
	meta, blobs := newTestStores(t)

	// Chain of depth 2: A (0) -> B (1) -> C (2).
	filesC := []digest.File{{Path: "c.proto", Content: []byte("syntax = \"proto3\";\n")}}
	b5C := mustB5(t, filesC)
	filesB := []digest.File{{Path: "b.proto", Content: []byte("syntax = \"proto3\";\n")}}
	b5B := mustB5(t, filesB, b5C)
	filesA := []digest.File{{Path: "a.proto", Content: []byte("syntax = \"proto3\";\n")}}
	b5A := mustB5(t, filesA, b5B, b5C)

	bsr := newMockBSR()
	bsr.addCommit(&mockCommit{id: "cccccccccccccccccccccccccccccccc", files: filesC, b5: b5C})
	bsr.addCommit(&mockCommit{
		id:         "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		files:      filesB,
		b5:         b5B,
		directDeps: []mockDep{{commitID: "cccccccccccccccccccccccccccccccc"}},
	})
	bsr.addCommit(&mockCommit{
		id:         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		files:      filesA,
		b5:         b5A,
		directDeps: []mockDep{{commitID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}},
	})
	_, host := bsr.startTLS(t)

	// MaxDepDepth=1 rejects A -> B -> C (depth 2).
	shallow := upstream.New(config.UpstreamsConfig{
		Enabled:         true,
		AllowPrivateIPs: true,
		MaxDepDepth:     1,
		Registries:      []config.UpstreamRegistry{{Host: host, Scheme: "https", InsecureSkipVerify: true}},
	}, meta, blobs, nil)
	if _, _, _, err := shallow.FetchCommit(ctx, host, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); !errors.Is(err, upstream.ErrMaxDepDepth) {
		t.Fatalf("FetchCommit exceeding MaxDepDepth = %v, want ErrMaxDepDepth", err)
	}

	// Cycle: X -> Y -> X.
	bsrCycle := newMockBSR()
	bsrCycle.addCommit(&mockCommit{
		id:         "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
		files:      filesA,
		b5:         b5C,
		directDeps: []mockDep{{commitID: "yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy"}},
	})
	bsrCycle.addCommit(&mockCommit{
		id:         "yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy",
		files:      filesB,
		b5:         b5C,
		directDeps: []mockDep{{commitID: "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}},
	})
	_, cycleHost := bsrCycle.startTLS(t)
	meta2, blobs2 := newTestStores(t)
	cycleFetcher := upstream.New(config.UpstreamsConfig{
		Enabled:         true,
		AllowPrivateIPs: true,
		MaxDepDepth:     16,
		Registries:      []config.UpstreamRegistry{{Host: cycleHost, Scheme: "https", InsecureSkipVerify: true}},
	}, meta2, blobs2, nil)
	if _, _, _, err := cycleFetcher.FetchCommit(ctx, cycleHost, "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"); !errors.Is(err, upstream.ErrDepCycle) {
		t.Fatalf("FetchCommit cycle = %v, want ErrDepCycle", err)
	}
}

func TestFetchCommitSingleflightDeduplication(t *testing.T) {
	ctx := context.Background()
	meta, blobs := newTestStores(t)

	files := []digest.File{{Path: "sf.proto", Content: []byte("syntax = \"proto3\";\n")}}
	b5 := mustB5(t, files)

	started := make(chan struct{}, 1)
	release := make(chan struct{})

	bsr := newMockBSR()
	bsr.onGetCommits = func() {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
	}
	bsr.addCommit(&mockCommit{
		id:    "5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f",
		files: files,
		b5:    b5,
	})
	_, host := bsr.startTLS(t)

	fetcher := upstream.New(config.UpstreamsConfig{
		Enabled:         true,
		AllowPrivateIPs: true,
		FetchTimeout:    config.Duration(10 * time.Second),
		Registries:      []config.UpstreamRegistry{{Host: host, Scheme: "https", InsecureSkipVerify: true}},
	}, meta, blobs, nil)

	const concurrency = 8
	var wg sync.WaitGroup
	errs := make([]error, concurrency)
	results := make([]storage.ExternalCommit, concurrency)

	// Start first goroutine and wait until it enters GetCommits so all subsequent
	// goroutines are guaranteed to collide in-flight.
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, _, _, err := fetcher.FetchCommit(ctx, host, "5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f")
		results[0] = c
		errs[0] = err
	}()
	<-started

	for i := 1; i < concurrency; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, _, _, err := fetcher.FetchCommit(ctx, host, "5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f")
			results[idx] = c
			errs[idx] = err
		}(i)
	}

	// Give concurrent callers a moment to join the in-flight singleflight call.
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()

	for i := range concurrency {
		if errs[i] != nil {
			t.Fatalf("goroutine %d error: %v", i, errs[i])
		}
		if !bytes.Equal(results[i].B5Digest, b5) {
			t.Fatalf("goroutine %d B5 mismatch", i)
		}
	}
	if got := bsr.getCommitsCalls.Load(); got != 1 {
		t.Fatalf("GetCommits called %d times, want 1", got)
	}
	if got := bsr.getGraphCalls.Load(); got != 1 {
		t.Fatalf("GetGraph called %d times, want 1", got)
	}
	if got := bsr.downloadCalls.Load(); got != 1 {
		t.Fatalf("Download called %d times, want 1", got)
	}
}

func TestFetchCommitAuthTokenAndSchemeHTTP(t *testing.T) {
	ctx := context.Background()

	files := []digest.File{{Path: "auth.proto", Content: []byte("syntax = \"proto3\";\n")}}
	b5 := mustB5(t, files)

	// Test 1: literal Token over plain HTTP scheme.
	t.Run("literal token and http scheme", func(t *testing.T) {
		meta, blobs := newTestStores(t)
		bsr := newMockBSR()
		bsr.requireAuth = "Bearer secret-literal-token"
		bsr.addCommit(&mockCommit{id: "a1111111111111111111111111111111", files: files, b5: b5})
		_, host := bsr.startHTTP(t)

		fetcher := upstream.New(config.UpstreamsConfig{
			Enabled:         true,
			AllowPrivateIPs: true,
			Registries: []config.UpstreamRegistry{
				{Host: host, Scheme: "http", Token: "secret-literal-token"},
			},
		}, meta, blobs, nil)

		if _, _, _, err := fetcher.FetchCommit(ctx, host, "a1111111111111111111111111111111"); err != nil {
			t.Fatalf("FetchCommit with literal token over HTTP: %v", err)
		}
		if got, _ := bsr.lastAuthHeader.Load().(string); got != "Bearer secret-literal-token" {
			t.Fatalf("Authorization header = %q, want %q", got, "Bearer secret-literal-token")
		}
	})

	// Test 2: TokenEnv over HTTPS.
	t.Run("token_env over https", func(t *testing.T) {
		t.Setenv("TEST_UPSTREAM_BSR_TOKEN", "secret-env-token")
		meta, blobs := newTestStores(t)
		bsr := newMockBSR()
		bsr.requireAuth = "Bearer secret-env-token"
		bsr.addCommit(&mockCommit{id: "a2222222222222222222222222222222", files: files, b5: b5})
		_, host := bsr.startTLS(t)

		fetcher := upstream.New(config.UpstreamsConfig{
			Enabled:         true,
			AllowPrivateIPs: true,
			Registries: []config.UpstreamRegistry{
				{Host: host, Scheme: "https", TokenEnv: "TEST_UPSTREAM_BSR_TOKEN", InsecureSkipVerify: true},
			},
		}, meta, blobs, nil)

		if _, _, _, err := fetcher.FetchCommit(ctx, host, "a2222222222222222222222222222222"); err != nil {
			t.Fatalf("FetchCommit with TokenEnv over HTTPS: %v", err)
		}
		if got, _ := bsr.lastAuthHeader.Load().(string); got != "Bearer secret-env-token" {
			t.Fatalf("Authorization header = %q, want %q", got, "Bearer secret-env-token")
		}
	})
}

func TestFetchCommitTimeout(t *testing.T) {
	ctx := context.Background()
	meta, blobs := newTestStores(t)

	files := []digest.File{{Path: "slow.proto", Content: []byte("syntax = \"proto3\";\n")}}
	bsr := newMockBSR()
	bsr.delay = 500 * time.Millisecond
	bsr.addCommit(&mockCommit{id: "51000000000000000000000000000001", files: files, b5: mustB5(t, files)})
	_, host := bsr.startTLS(t)

	fetcher := upstream.New(config.UpstreamsConfig{
		Enabled:         true,
		AllowPrivateIPs: true,
		FetchTimeout:    config.Duration(50 * time.Millisecond),
		Registries:      []config.UpstreamRegistry{{Host: host, Scheme: "https", InsecureSkipVerify: true}},
	}, meta, blobs, nil)

	_, _, _, err := fetcher.FetchCommit(ctx, host, "51000000000000000000000000000001")
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if !errors.Is(err, context.DeadlineExceeded) && connect.CodeOf(err) != connect.CodeDeadlineExceeded {
		t.Fatalf("FetchCommit timeout = %v, want DeadlineExceeded", err)
	}
}
