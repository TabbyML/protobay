package registry

import (
	"context"
	"encoding/hex"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/icycodes/protobay/internal/compiler"
	"github.com/icycodes/protobay/internal/digest"
	"github.com/icycodes/protobay/internal/storage"
	"github.com/icycodes/protobay/internal/upstream"
)

type fakeExternalEntry struct {
	commit storage.ExternalCommit
	files  []digest.File
	deps   []storage.ExternalDep
}

// fakeExternalFetcher simulates upstream.Fetcher by persisting commits and
// blobs into the local stores on FetchCommit, while counting calls.
type fakeExternalFetcher struct {
	meta    storage.MetadataStore
	blobs   storage.BlobStore
	entries map[externalCommitKey]fakeExternalEntry
	errFor  map[string]error // keyed by registry
	calls   atomic.Int64
}

func (f *fakeExternalFetcher) seed(e fakeExternalEntry) {
	if f.entries == nil {
		f.entries = make(map[externalCommitKey]fakeExternalEntry)
	}
	k := externalCommitKey{registry: normalizeRegistry(e.commit.Registry), commitID: strings.ToLower(e.commit.CommitID)}
	f.entries[k] = e
}

func (f *fakeExternalFetcher) persist(ctx context.Context, k externalCommitKey) (storage.ExternalCommit, []storage.ExternalCommitFile, []storage.ExternalDep, error) {
	e, ok := f.entries[k]
	if !ok {
		return storage.ExternalCommit{}, nil, nil, storage.ErrNotFound
	}
	for _, td := range e.deps {
		tk := externalCommitKey{registry: normalizeRegistry(td.Registry), commitID: strings.ToLower(td.CommitID)}
		if _, _, _, err := f.persist(ctx, tk); err != nil {
			return storage.ExternalCommit{}, nil, nil, err
		}
	}
	extFiles := make([]storage.ExternalCommitFile, len(e.files))
	for i, df := range e.files {
		ft, _ := digest.FileTypeForPath(df.Path)
		d := digest.Shake256(df.Content)
		if err := f.blobs.Put(ctx, hex.EncodeToString(d), df.Content); err != nil {
			return storage.ExternalCommit{}, nil, nil, err
		}
		extFiles[i] = storage.ExternalCommitFile{
			Path:   df.Path,
			Type:   storage.FileType(ft),
			Digest: d,
			Size:   int64(len(df.Content)),
		}
	}
	if err := f.meta.PutExternalCommit(ctx, e.commit, extFiles, e.deps); err != nil {
		return storage.ExternalCommit{}, nil, nil, err
	}
	return e.commit, extFiles, e.deps, nil
}

func (f *fakeExternalFetcher) FetchCommit(
	ctx context.Context,
	registry, commitID string,
) (storage.ExternalCommit, []storage.ExternalCommitFile, []storage.ExternalDep, error) {
	f.calls.Add(1)
	reg := normalizeRegistry(registry)
	if err, ok := f.errFor[reg]; ok {
		return storage.ExternalCommit{}, nil, nil, err
	}
	return f.persist(ctx, externalCommitKey{registry: reg, commitID: strings.ToLower(commitID)})
}

func TestUploadWithExternalDepsTransitiveGraphAndFDS(t *testing.T) {
	f := newFixtureWithOptions(t, Options{
		PublicHost:         testPublicHost,
		AllowAnonymousRead: true,
		ValidateOnUpload:   true,
		Compiler:           compiler.New(),
	})
	fetcher := &fakeExternalFetcher{meta: f.meta, blobs: f.blobs}
	f.svc.opts.ExternalFetcher = fetcher

	// External chain on buf.build: E1 (googleapis/api) -> E2 (googleapis/common).
	e2Files := []digest.File{
		file("google/type/date.proto", "syntax = \"proto3\";\npackage google.type;\nmessage Date { int32 year = 1; }\n"),
	}
	e2B5 := mustB5(t, e2Files)
	e2ID := "22222222222222222222222222222222"
	e2Commit := storage.ExternalCommit{
		Registry:   "buf.build",
		CommitID:   e2ID,
		OwnerName:  "googleapis",
		ModuleName: "common",
		B5Digest:   e2B5,
		CreateTime: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		FetchedAt:  time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC),
	}
	fetcher.seed(fakeExternalEntry{commit: e2Commit, files: e2Files})

	e1Files := []digest.File{
		file("google/api/event.proto", "syntax = \"proto3\";\npackage google.api;\nimport \"google/type/date.proto\";\nmessage Event { google.type.Date date = 1; }\n"),
		file("LICENSE", "Apache-2.0\n"),
	}
	e1B5 := mustB5(t, e1Files, e2B5)
	e1ID := "11111111111111111111111111111111"
	e1Commit := storage.ExternalCommit{
		Registry:   "buf.build",
		CommitID:   e1ID,
		OwnerName:  "googleapis",
		ModuleName: "api",
		B5Digest:   e1B5,
		CreateTime: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC),
		FetchedAt:  time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC),
	}
	fetcher.seed(fakeExternalEntry{
		commit: e1Commit,
		files:  e1Files,
		deps:   []storage.ExternalDep{{Registry: "buf.build", CommitID: e2ID, Direct: true}},
	})

	f.createModule(t, f.alice, "alice", "app", storage.VisibilityPublic)
	f.createModule(t, f.alice, "alice", "service", storage.VisibilityPublic)

	// Upload alice/app passing only E1 in DepRefs; E2 must be resolved transitively from meta.
	appFiles := []digest.File{
		file("acme/app/v1/app.proto", "syntax = \"proto3\";\npackage acme.app.v1;\nimport \"google/api/event.proto\";\nmessage App { google.api.Event event = 1; }\n"),
	}
	appCommit := f.upload(t, f.alice, UploadInput{
		Contents: []UploadContent{content("alice", "app", appFiles...)},
		DepRefs:  []DepRefInput{{Registry: "buf.build", CommitID: e1ID}},
	})[0]

	if want := mustB5(t, appFiles, e1B5, e2B5); !slices.Equal(appCommit.B5Digest, want) {
		t.Fatalf("app B5 mismatch:\ngot  %x\nwant %x", appCommit.B5Digest, want)
	}
	extDeps, err := f.meta.ListCommitExternalDeps(context.Background(), appCommit.ID)
	if err != nil {
		t.Fatalf("ListCommitExternalDeps(app): %v", err)
	}
	wantAppExt := []storage.ExternalDep{
		{Registry: "buf.build", CommitID: e1ID, Direct: true},
		{Registry: "buf.build", CommitID: e2ID, Direct: false},
	}
	if !slices.Equal(extDeps, wantAppExt) {
		t.Fatalf("app external deps = %+v, want %+v", extDeps, wantAppExt)
	}

	// Verify synthesized v1 buf.yaml and buf.lock emit external dep fields and B5 digests.
	appStored, err := f.meta.GetCommit(context.Background(), appCommit.ID)
	if err != nil {
		t.Fatal(err)
	}
	wantYAML := "version: v1\nname: bsr.example.com/alice/app\ndeps:\n  - buf.build/googleapis/api\n"
	if got := f.blob(t, appStored.V1BufYAMLDigest); got != wantYAML {
		t.Fatalf("app buf.yaml =\n%s\nwant:\n%s", got, wantYAML)
	}
	wantLock := "# Generated by buf. DO NOT EDIT.\n" +
		"version: v1\n" +
		"deps:\n" +
		"  - remote: buf.build\n" +
		"    owner: googleapis\n" +
		"    repository: api\n" +
		"    commit: " + e1ID + "\n" +
		"    digest: " + digest.String(digest.TypeB5, e1B5) + "\n" +
		"  - remote: buf.build\n" +
		"    owner: googleapis\n" +
		"    repository: common\n" +
		"    commit: " + e2ID + "\n" +
		"    digest: " + digest.String(digest.TypeB5, e2B5) + "\n"
	if got := f.blob(t, appStored.V1BufLockDigest); got != wantLock {
		t.Fatalf("app buf.lock =\n%s\nwant:\n%s", got, wantLock)
	}

	// Re-upload alice/app is idempotent and reuses the same commit.
	again := f.upload(t, f.alice, UploadInput{
		Contents: []UploadContent{content("alice", "app", appFiles...)},
		DepRefs:  []DepRefInput{{Registry: "buf.build", CommitID: e1ID}},
	})[0]
	if again.ID != appCommit.ID {
		t.Fatalf("re-upload created new commit %s, want %s", again.ID, appCommit.ID)
	}

	// Upload alice/service depending on local alice/app (passed via DepRefs with PublicHost).
	// service must transitively inherit E1 and E2 in B5, commit_external_deps, and compiler validation.
	svcFiles := []digest.File{
		file("acme/service/v1/service.proto", "syntax = \"proto3\";\npackage acme.service.v1;\nimport \"acme/app/v1/app.proto\";\nmessage Svc { acme.app.v1.App app = 1; }\n"),
	}
	svcCommit := f.upload(t, f.alice, UploadInput{
		Contents: []UploadContent{content("alice", "service", svcFiles...)},
		DepRefs:  []DepRefInput{{Registry: "BSR.EXAMPLE.COM", CommitID: appCommit.ID}},
	})[0]
	if want := mustB5(t, svcFiles, appCommit.B5Digest, e1B5, e2B5); !slices.Equal(svcCommit.B5Digest, want) {
		t.Fatalf("service B5 mismatch:\ngot  %x\nwant %x", svcCommit.B5Digest, want)
	}
	svcExtDeps, err := f.meta.ListCommitExternalDeps(context.Background(), svcCommit.ID)
	if err != nil {
		t.Fatalf("ListCommitExternalDeps(service): %v", err)
	}
	wantSvcExt := []storage.ExternalDep{
		{Registry: "buf.build", CommitID: e1ID, Direct: false},
		{Registry: "buf.build", CommitID: e2ID, Direct: false},
	}
	if !slices.Equal(svcExtDeps, wantSvcExt) {
		t.Fatalf("service external deps = %+v, want %+v", svcExtDeps, wantSvcExt)
	}

	// Reads (GetGraph and GetFileDescriptorSet) must make 0 calls to ExternalFetcher.
	callsBeforeReads := fetcher.calls.Load()

	g, err := f.svc.GetGraph(anonCtx(), []ResourceRefInput{{Owner: "alice", Module: "service"}})
	if err != nil {
		t.Fatalf("GetGraph: %v", err)
	}
	if got := graphIDs(g); !slices.Equal(got, []string{svcCommit.ID, appCommit.ID}) {
		t.Fatalf("graph local commits = %v, want [%s %s]", got, svcCommit.ID, appCommit.ID)
	}
	if len(g.ExternalCommits) != 2 || g.ExternalCommits[0].CommitID != e1ID || g.ExternalCommits[1].CommitID != e2ID {
		t.Fatalf("graph external commits = %+v", g.ExternalCommits)
	}
	wantEdges := []GraphEdge{
		{FromCommitID: svcCommit.ID, ToCommitID: appCommit.ID},
		{FromCommitID: appCommit.ID, ToCommitID: e1ID, ToRegistry: "buf.build"},
		{FromRegistry: "buf.build", FromCommitID: e1ID, ToRegistry: "buf.build", ToCommitID: e2ID},
	}
	if len(g.Edges) != len(wantEdges) {
		t.Fatalf("graph edges = %+v, want %+v", g.Edges, wantEdges)
	}
	for _, we := range wantEdges {
		if !slices.Contains(g.Edges, we) {
			t.Fatalf("graph edges %+v missing %+v", g.Edges, we)
		}
	}

	fds, resolved, err := f.svc.GetFileDescriptorSet(anonCtx(), FDSResourceRef{Owner: "alice", Module: "service"}, compiler.FDSOptions{})
	if err != nil {
		t.Fatalf("GetFileDescriptorSet: %v", err)
	}
	if resolved.ID != svcCommit.ID {
		t.Fatalf("FDS commit = %s, want %s", resolved.ID, svcCommit.ID)
	}
	var names []string
	for _, fd := range fds.GetFile() {
		names = append(names, fd.GetName())
	}
	for _, wantName := range []string{"acme/service/v1/service.proto", "acme/app/v1/app.proto", "google/api/event.proto", "google/type/date.proto"} {
		if !slices.Contains(names, wantName) {
			t.Fatalf("FDS files %v missing %q", names, wantName)
		}
	}
	if got := fetcher.calls.Load(); got != callsBeforeReads {
		t.Fatalf("ExternalFetcher calls increased from %d to %d during read operations", callsBeforeReads, got)
	}

	// Reads still succeed with ExternalFetcher == nil (offline/disabled after caching).
	readOnlySvc := New(f.meta, f.blobs, Options{PublicHost: testPublicHost, AllowAnonymousRead: true, Compiler: compiler.New()})
	if _, err := readOnlySvc.GetGraph(anonCtx(), []ResourceRefInput{{Owner: "alice", Module: "service"}}); err != nil {
		t.Fatalf("readOnly GetGraph: %v", err)
	}
	if _, _, err := readOnlySvc.GetFileDescriptorSet(anonCtx(), FDSResourceRef{Owner: "alice", Module: "service"}, compiler.FDSOptions{}); err != nil {
		t.Fatalf("readOnly GetFileDescriptorSet: %v", err)
	}
}

func TestUploadWithExternalDepIntraBatch(t *testing.T) {
	f := newFixtureWithOptions(t, Options{
		PublicHost:         testPublicHost,
		AllowAnonymousRead: true,
		ValidateOnUpload:   true,
		Compiler:           compiler.New(),
	})
	fetcher := &fakeExternalFetcher{meta: f.meta, blobs: f.blobs}
	f.svc.opts.ExternalFetcher = fetcher

	extFiles := []digest.File{
		file("ext/v1/ext.proto", "syntax = \"proto3\";\npackage ext.v1;\nmessage Ext {}\n"),
	}
	extB5 := mustB5(t, extFiles)
	extID := "33333333333333333333333333333333"
	fetcher.seed(fakeExternalEntry{
		commit: storage.ExternalCommit{
			Registry:   "buf.build",
			CommitID:   extID,
			OwnerName:  "extorg",
			ModuleName: "extmod",
			B5Digest:   extB5,
			CreateTime: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			FetchedAt:  time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC),
		},
		files: extFiles,
	})

	f.createModule(t, f.alice, "alice", "mid", storage.VisibilityPublic)
	f.createModule(t, f.alice, "alice", "top", storage.VisibilityPublic)

	midFiles := []digest.File{
		file("mid/v1/mid.proto", "syntax = \"proto3\";\npackage mid.v1;\nimport \"ext/v1/ext.proto\";\nmessage Mid { ext.v1.Ext e = 1; }\n"),
	}
	topFiles := []digest.File{
		file("top/v1/top.proto", "syntax = \"proto3\";\npackage top.v1;\nimport \"mid/v1/mid.proto\";\nmessage Top { mid.v1.Mid m = 1; }\n"),
	}

	// Upload top before mid in a single batch; top must inherit ext transitively.
	commits := f.upload(t, f.alice, UploadInput{
		Contents: []UploadContent{
			content("alice", "top", topFiles...),
			content("alice", "mid", midFiles...),
		},
		DepRefs: []DepRefInput{{Registry: "buf.build", CommitID: extID}},
	})
	topCommit, midCommit := commits[0], commits[1]
	if want := mustB5(t, midFiles, extB5); !slices.Equal(midCommit.B5Digest, want) {
		t.Fatal("mid B5 mismatch")
	}
	if want := mustB5(t, topFiles, midCommit.B5Digest, extB5); !slices.Equal(topCommit.B5Digest, want) {
		t.Fatal("top B5 does not include intra-batch transitive external dep")
	}
	topExt, err := f.meta.ListCommitExternalDeps(context.Background(), topCommit.ID)
	if err != nil {
		t.Fatal(err)
	}
	wantTopExt := []storage.ExternalDep{{Registry: "buf.build", CommitID: extID, Direct: false}}
	if !slices.Equal(topExt, wantTopExt) {
		t.Fatalf("top external deps = %+v, want %+v", topExt, wantTopExt)
	}
}

func TestUploadExternalDepErrors(t *testing.T) {
	f := newFixture(t)
	f.createModule(t, f.alice, "alice", "app", storage.VisibilityPublic)

	appContent := content("alice", "app", file("app/v1/app.proto", "syntax = \"proto3\";\npackage app.v1;\nimport \"ext/v1/ext.proto\";\n"))
	extID := "44444444444444444444444444444444"

	// 1. No ExternalFetcher configured => ErrUpstreamsDisabled.
	_, err := f.svc.Upload(ctxFor(f.alice), UploadInput{
		Contents: []UploadContent{appContent},
		DepRefs:  []DepRefInput{{Registry: "buf.build", CommitID: extID}},
	})
	assertErrIs(t, err, upstream.ErrUpstreamsDisabled)

	// 2. Fetcher sentinel errors propagate unchanged via errors.Is.
	fetcher := &fakeExternalFetcher{
		meta:  f.meta,
		blobs: f.blobs,
		errFor: map[string]error{
			"evil.example.com": upstream.ErrRegistryNotAllowed,
			"offline.example":  upstream.ErrOfflineCacheMiss,
			"corrupt.example":  upstream.ErrDigestMismatch,
			"ssrf.example":     upstream.ErrSSRFBlocked,
		},
	}
	f.svc.opts.ExternalFetcher = fetcher

	for reg, want := range fetcher.errFor {
		_, err := f.svc.Upload(ctxFor(f.alice), UploadInput{
			Contents: []UploadContent{appContent},
			DepRefs:  []DepRefInput{{Registry: reg, CommitID: extID}},
		})
		assertErrIs(t, err, want)
	}

	// 3. Conflicting .proto path between local content and external dep => ErrInvalidArgument.
	extFiles := []digest.File{file("app/v1/app.proto", "syntax = \"proto3\";\npackage app.v1;\n")}
	fetcher.seed(fakeExternalEntry{
		commit: storage.ExternalCommit{
			Registry:   "buf.build",
			CommitID:   extID,
			OwnerName:  "extorg",
			ModuleName: "extmod",
			B5Digest:   mustB5(t, extFiles),
		},
		files: extFiles,
	})
	_, err = f.svc.Upload(ctxFor(f.alice), UploadInput{
		Contents: []UploadContent{content("alice", "app", file("app/v1/app.proto", "syntax = \"proto3\";\npackage app.v1;\n"))},
		DepRefs:  []DepRefInput{{Registry: "buf.build", CommitID: extID}},
	})
	assertErrIs(t, err, ErrInvalidArgument)

	// 4. Two different commits of the same external module => ErrInvalidArgument.
	extID2 := "55555555555555555555555555555555"
	extFiles2 := []digest.File{file("ext/v2/ext.proto", "syntax = \"proto3\";\npackage ext.v2;\n")}
	fetcher.seed(fakeExternalEntry{
		commit: storage.ExternalCommit{
			Registry:   "buf.build",
			CommitID:   extID2,
			OwnerName:  "extorg",
			ModuleName: "extmod",
			B5Digest:   mustB5(t, extFiles2),
		},
		files: extFiles2,
	})
	_, err = f.svc.Upload(ctxFor(f.alice), UploadInput{
		Contents: []UploadContent{content("alice", "app", file("other/v1/other.proto", "syntax = \"proto3\";\npackage other.v1;\n"))},
		DepRefs: []DepRefInput{
			{Registry: "buf.build", CommitID: extID},
			{Registry: "buf.build", CommitID: extID2},
		},
	})
	assertErrIs(t, err, ErrInvalidArgument)
}
