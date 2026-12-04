package webui

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/digest"
	"github.com/TabbyML/protobay/internal/registry"
	"github.com/TabbyML/protobay/internal/storage"
	"github.com/TabbyML/protobay/internal/storage/blobfs"
	"github.com/TabbyML/protobay/internal/storage/sqlite"
)

type stubExternalFetcher struct {
	meta storage.MetadataStore
}

func (f stubExternalFetcher) FetchCommit(
	ctx context.Context,
	reg, commitID string,
) (storage.ExternalCommit, []storage.ExternalCommitFile, []storage.ExternalDep, error) {
	return f.meta.GetExternalCommit(ctx, strings.ToLower(reg), strings.ToLower(commitID))
}

func TestDepsPageExternalDependencies(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	meta, err := sqlite.Open(ctx, filepath.Join(dir, "protobay.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = meta.Close() })
	blobs, err := blobfs.New(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}

	alice, err := auth.CreateUser(ctx, meta, "alice", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.AdminCreateOrganization(ctx, meta, "acme", "Acme Corp", "alice"); err != nil {
		t.Fatal(err)
	}

	putExt := func(ext storage.ExternalCommit, files []digest.File, deps []storage.ExternalDep) {
		t.Helper()
		extFiles := make([]storage.ExternalCommitFile, len(files))
		for i, f := range files {
			ft, _ := digest.FileTypeForPath(f.Path)
			d := digest.Shake256(f.Content)
			if err := blobs.Put(ctx, hex.EncodeToString(d), f.Content); err != nil {
				t.Fatal(err)
			}
			extFiles[i] = storage.ExternalCommitFile{
				Path:   f.Path,
				Type:   storage.FileType(ft),
				Digest: d,
				Size:   int64(len(f.Content)),
			}
		}
		if err := meta.PutExternalCommit(ctx, ext, extFiles, deps); err != nil {
			t.Fatal(err)
		}
	}

	// Transitive external dep without owner/module names (tests registry · commit_id fallback).
	extBaseFiles := []digest.File{{
		Path:    "google/type/date.proto",
		Content: []byte("syntax = \"proto3\";\npackage google.type;\nmessage Date { int32 year = 1; }\n"),
	}}
	extBaseB5, err := digest.B5(extBaseFiles, nil)
	if err != nil {
		t.Fatal(err)
	}
	const extBaseID = "22222222222222222222222222222222"
	putExt(storage.ExternalCommit{
		Registry:   "buf.build",
		CommitID:   extBaseID,
		B5Digest:   extBaseB5,
		CreateTime: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		FetchedAt:  time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC),
	}, extBaseFiles, nil)

	// Direct external dep with owner/module names (tests registry/owner/module display).
	extAPIFiles := []digest.File{{
		Path:    "google/api/event.proto",
		Content: []byte("syntax = \"proto3\";\npackage google.api;\nimport \"google/type/date.proto\";\nmessage Event { google.type.Date date = 1; }\n"),
	}}
	extAPIB5, err := digest.B5(extAPIFiles, [][]byte{extBaseB5})
	if err != nil {
		t.Fatal(err)
	}
	const extAPIID = "11111111111111111111111111111111"
	putExt(storage.ExternalCommit{
		Registry:   "buf.build",
		CommitID:   extAPIID,
		OwnerName:  "googleapis",
		ModuleName: "api",
		B5Digest:   extAPIB5,
		CreateTime: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC),
		FetchedAt:  time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC),
	}, extAPIFiles, []storage.ExternalDep{{Registry: "buf.build", CommitID: extBaseID, Direct: true}})

	reg := registry.New(meta, blobs, registry.Options{
		PublicHost:         testHost,
		AllowAnonymousRead: true,
		ExternalFetcher:    stubExternalFetcher{meta: meta},
	})
	actx := auth.WithPrincipal(ctx, auth.Principal{UserID: alice.ID, Username: alice.Username})
	if _, err := reg.CreateModules(actx, []registry.CreateModuleInput{{
		Owner:      registry.OwnerRefInput{Name: "acme"},
		Name:       "app",
		Visibility: storage.VisibilityPublic,
	}}); err != nil {
		t.Fatal(err)
	}
	appProto := "syntax = \"proto3\";\npackage acme.app.v1;\nimport \"google/api/event.proto\";\nmessage App { google.api.Event event = 1; }\n"
	commits, err := reg.Upload(actx, registry.UploadInput{
		Contents: []registry.UploadContent{{
			Module: registry.ModuleRefInput{Owner: "acme", Module: "app"},
			Files:  []digest.File{{Path: "acme/app/v1/app.proto", Content: []byte(appProto)}},
		}},
		DepRefs: []registry.DepRefInput{
			{Registry: "buf.build", CommitID: extAPIID},
			{Registry: "buf.build", CommitID: extBaseID},
		},
	})
	if err != nil {
		t.Fatalf("Upload with external deps: %v", err)
	}
	appCommit := commits[0]

	h := New(reg, meta, Options{PublicHost: testHost})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	r := do(t, srv.URL, http.MethodGet, "/acme/app/deps/main")
	wantPage(t, r, "/acme/app/deps/main", http.StatusOK,
		"1 direct, 2 total",
		"buf.build/googleapis/api",
		shortID(extAPIID),
		"buf.build",
		shortID(extBaseID),
		`class="badge external"`,
		`class="node external"`,
	)

	// Verify SVG has 3 nodes (root + 2 external) and 2 edges (app -> api -> base).
	start := strings.Index(r.body, `<svg id="dep-graph"`)
	if start < 0 {
		t.Fatal("missing inline dep-graph svg")
	}
	endRel := strings.Index(r.body[start:], "</svg>")
	if endRel < 0 {
		t.Fatal("unterminated dep-graph svg")
	}
	svg := r.body[start : start+endRel]
	if n := strings.Count(svg, `<g class="node`); n != 3 {
		t.Errorf("svg nodes = %d, want 3:\n%s", n, svg)
	}
	if n := strings.Count(svg, `<g class="node external"`); n != 2 {
		t.Errorf("svg external nodes = %d, want 2:\n%s", n, svg)
	}
	if n := strings.Count(svg, `<line class="edge"`); n != 2 {
		t.Errorf("svg edges = %d, want 2:\n%s", n, svg)
	}
	if !strings.Contains(svg, shortID(appCommit.ID)) {
		t.Errorf("svg missing root commit %s", appCommit.ID)
	}
	// External nodes must not render broken local /docs/ links.
	if strings.Contains(svg, "/googleapis/api/docs/") {
		t.Errorf("external node should not link to local docs:\n%s", svg)
	}

	// Verify dependency tree nests base under api under app.
	treeIdx := strings.Index(r.body, `id="dep-tree"`)
	listIdx := strings.Index(r.body, `id="dep-list"`)
	if treeIdx < 0 || listIdx < treeIdx {
		t.Fatalf("missing dep-tree or dep-list")
	}
	tree := r.body[treeIdx:listIdx]
	iApp := strings.Index(tree, "acme/app")
	iAPI := strings.Index(tree, "buf.build/googleapis/api")
	iBase := strings.Index(tree, shortID(extBaseID))
	if iApp < 0 || iAPI < iApp || iBase < iAPI {
		t.Errorf("dep-tree order app=%d api=%d base=%d:\n%s", iApp, iAPI, iBase, tree)
	}

	// Verify dep-list shows both named and unnamed external deps without local links.
	list := r.body[listIdx:]
	if !strings.Contains(list, `<span class="ext-dep">buf.build/googleapis/api</span> · <code>`+shortID(extAPIID)+`</code> <span class="badge external">external</span>`) {
		t.Errorf("dep-list missing named external dep:\n%s", list)
	}
	if !strings.Contains(list, `<span class="ext-dep">buf.build</span> · <code>`+shortID(extBaseID)+`</code> <span class="badge external">external</span>`) {
		t.Errorf("dep-list missing unnamed external dep fallback:\n%s", list)
	}
}
