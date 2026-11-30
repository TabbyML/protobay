package registry

import (
	"strings"
	"testing"

	"github.com/icycodes/protobuf-registry/internal/digest"
	"github.com/icycodes/protobuf-registry/internal/storage"
)

// protoFile returns a proto file in package pkg importing imports.
func protoFile(path, pkg string, imports ...string) digest.File {
	var b strings.Builder
	b.WriteString("syntax = \"proto3\";\n\npackage " + pkg + ";\n")
	for _, imp := range imports {
		b.WriteString("import \"" + imp + "\";\n")
	}
	return digest.File{Path: path, Content: []byte(b.String())}
}

// chainFixture uploads public modules alice/mod-a <- alice/mod-b <- alice/mod-c (c imports b imports a).
type chainFixture struct {
	*fixture
	modA, modB, modC storage.Module
	a, b, c          storage.Commit
}

func newChainFixture(t *testing.T) *chainFixture {
	t.Helper()
	f := &chainFixture{fixture: newFixture(t)}
	f.modA = f.createModule(t, f.alice, "alice", "mod-a", storage.VisibilityPublic)
	f.modB = f.createModule(t, f.alice, "alice", "mod-b", storage.VisibilityPublic)
	f.modC = f.createModule(t, f.alice, "alice", "mod-c", storage.VisibilityPublic)
	f.a = f.upload(t, f.alice, UploadInput{Contents: []UploadContent{
		content("alice", "mod-a", protoFile("a/v1/a.proto", "a.v1"), licenseFile, readmeFile),
	}})[0]
	f.b = f.upload(t, f.alice, UploadInput{
		Contents:     []UploadContent{content("alice", "mod-b", protoFile("b/v1/b.proto", "b.v1", "a/v1/a.proto"))},
		DepCommitIDs: []string{f.a.ID},
	})[0]
	f.c = f.upload(t, f.alice, UploadInput{
		Contents:     []UploadContent{content("alice", "mod-c", protoFile("c/v1/c.proto", "c.v1", "b/v1/b.proto"))},
		DepCommitIDs: []string{f.b.ID, f.a.ID},
	})[0]
	return f
}

func dashed(id string) string {
	return id[0:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
}

func TestResolveResourceByID(t *testing.T) {
	f := newChainFixture(t)
	main := labelCommit(t, f.fixture, f.modA.ID, "main")

	res, err := f.svc.ResolveResource(anonCtx(), ResourceRefInput{ID: f.a.ID})
	if err != nil || res.Kind != ResourceKindCommit || res.Commit.ID != f.a.ID || res.Module.ID != f.modA.ID || len(res.Commit.Files) != 3 {
		t.Fatalf("commit id: %+v, %v", res, err)
	}
	res, err = f.svc.ResolveResource(anonCtx(), ResourceRefInput{ID: strings.ToUpper(dashed(f.a.ID))})
	if err != nil || res.Kind != ResourceKindCommit || res.Commit.ID != f.a.ID {
		t.Fatalf("dashed uppercase commit id: %+v, %v", res, err)
	}
	res, err = f.svc.ResolveResource(anonCtx(), ResourceRefInput{ID: main.ID})
	if err != nil || res.Kind != ResourceKindLabel || res.Label.ID != main.ID || res.Module.ID != f.modA.ID {
		t.Fatalf("label id: %+v, %v", res, err)
	}
	res, err = f.svc.ResolveResource(anonCtx(), ResourceRefInput{ID: f.modA.ID})
	if err != nil || res.Kind != ResourceKindModule || res.Module.ID != f.modA.ID {
		t.Fatalf("module id: %+v, %v", res, err)
	}
	_, err = f.svc.ResolveResource(anonCtx(), ResourceRefInput{ID: storage.NewID()})
	assertErrIs(t, err, storage.ErrNotFound)
	_, err = f.svc.ResolveResource(anonCtx(), ResourceRefInput{ID: f.a.ID, Owner: "alice", Module: "mod-a"})
	assertErrIs(t, err, ErrInvalidArgument)
	_, err = f.svc.ResolveResource(anonCtx(), ResourceRefInput{})
	assertErrIs(t, err, ErrInvalidArgument)
	_, err = f.svc.ResolveResource(anonCtx(), ResourceRefInput{Owner: "alice", Module: "mod-a", LabelName: "main", Ref: "main"})
	assertErrIs(t, err, ErrInvalidArgument)
}

func TestResolveResourceByName(t *testing.T) {
	f := newChainFixture(t)
	ctx := anonCtx()

	res, err := f.svc.ResolveResource(ctx, ResourceRefInput{Owner: "alice", Module: "mod-a"})
	if err != nil || res.Kind != ResourceKindModule || res.Module.ID != f.modA.ID {
		t.Fatalf("module name: %+v, %v", res, err)
	}
	c, err := f.svc.ResolveCommit(ctx, ResourceRefInput{Owner: "alice", Module: "mod-a"})
	if err != nil || c.ID != f.a.ID {
		t.Fatalf("module => default label commit: %+v, %v", c, err)
	}
	res, err = f.svc.ResolveResource(ctx, ResourceRefInput{Owner: "alice", Module: "mod-a", LabelName: "main"})
	if err != nil || res.Kind != ResourceKindLabel || res.Label.CommitID != f.a.ID {
		t.Fatalf("label_name: %+v, %v", res, err)
	}
	for _, ref := range []string{f.a.ID, dashed(f.a.ID), strings.ToUpper(f.a.ID)} {
		res, err = f.svc.ResolveResource(ctx, ResourceRefInput{Owner: "alice", Module: "mod-a", Ref: ref})
		if err != nil || res.Kind != ResourceKindCommit || res.Commit.ID != f.a.ID {
			t.Fatalf("ref %q: %+v, %v", ref, res, err)
		}
	}
	res, err = f.svc.ResolveResource(ctx, ResourceRefInput{Owner: "alice", Module: "mod-a", Ref: "main"})
	if err != nil || res.Kind != ResourceKindLabel || res.Label.Name != "main" {
		t.Fatalf("ref label name: %+v, %v", res, err)
	}
	// A commit of another module via ref falls back to label lookup => NotFound.
	_, err = f.svc.ResolveResource(ctx, ResourceRefInput{Owner: "alice", Module: "mod-a", Ref: f.b.ID})
	assertErrIs(t, err, storage.ErrNotFound)
	_, err = f.svc.ResolveResource(ctx, ResourceRefInput{Owner: "alice", Module: "mod-a", LabelName: "missing"})
	assertErrIs(t, err, storage.ErrNotFound)
	_, err = f.svc.ResolveResource(ctx, ResourceRefInput{Owner: "alice", Module: "missing"})
	assertErrIs(t, err, storage.ErrNotFound)

	// Archived labels still resolve.
	if err := f.svc.ArchiveLabels(ctxFor(f.alice), []ModuleLabelRefInput{{Owner: "alice", Module: "mod-a", Label: "main"}}); err != nil {
		t.Fatal(err)
	}
	res, err = f.svc.ResolveResource(ctx, ResourceRefInput{Owner: "alice", Module: "mod-a", LabelName: "main"})
	if err != nil || res.Label.ArchiveTime == nil {
		t.Fatalf("archived label: %+v, %v", res, err)
	}
}

func TestResolveCommitModuleWithoutDefaultLabel(t *testing.T) {
	f := newFixture(t)
	f.createModule(t, f.alice, "alice", "empty", storage.VisibilityPublic)
	res, err := f.svc.ResolveResource(anonCtx(), ResourceRefInput{Owner: "alice", Module: "empty"})
	if err != nil || res.Kind != ResourceKindModule {
		t.Fatalf("empty module resolves as module: %+v, %v", res, err)
	}
	_, err = f.svc.ResolveCommit(anonCtx(), ResourceRefInput{Owner: "alice", Module: "empty"})
	assertErrIs(t, err, storage.ErrNotFound)
}

func TestResolvePrivateModuleAuthz(t *testing.T) {
	f := newFixture(t)
	f.createModule(t, f.alice, "alice", "secret", storage.VisibilityPrivate)
	c := f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "secret", weatherProto)}})[0]

	for _, ref := range []ResourceRefInput{
		{Owner: "alice", Module: "secret"},
		{Owner: "alice", Module: "secret", LabelName: "missing"},
		{ID: c.ID},
	} {
		_, err := f.svc.ResolveResource(anonCtx(), ref)
		assertErrIs(t, err, ErrUnauthenticated)
		_, err = f.svc.ResolveResource(ctxFor(f.bob), ref)
		assertErrIs(t, err, ErrPermissionDenied)
	}
	for _, u := range []storage.User{f.alice, f.admin} {
		if got, err := f.svc.ResolveCommit(ctxFor(u), ResourceRefInput{Owner: "alice", Module: "secret"}); err != nil || got.ID != c.ID {
			t.Fatalf("%s ResolveCommit: %+v, %v", u.Username, got, err)
		}
	}
}

func TestResolvePublicModuleAnonymousReadDisabled(t *testing.T) {
	f := newFixtureWithOptions(t, Options{PublicHost: testPublicHost, AllowAnonymousRead: false})
	f.createModule(t, f.alice, "alice", "weather", storage.VisibilityPublic)
	f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "weather", weatherProto)}})
	_, err := f.svc.GetCommits(anonCtx(), []ResourceRefInput{{Owner: "alice", Module: "weather"}})
	assertErrIs(t, err, ErrUnauthenticated)
	if _, err := f.svc.GetCommits(ctxFor(f.bob), []ResourceRefInput{{Owner: "alice", Module: "weather"}}); err != nil {
		t.Fatalf("bob read public: %v", err)
	}
}

func TestGetResourcesVariants(t *testing.T) {
	f := newChainFixture(t)
	res, err := f.svc.GetResources(anonCtx(), []ResourceRefInput{
		{Owner: "alice", Module: "mod-a"},
		{Owner: "alice", Module: "mod-a", LabelName: "main"},
		{Owner: "alice", Module: "mod-a", Ref: f.a.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res[0].Kind != ResourceKindModule || res[1].Kind != ResourceKindLabel || res[2].Kind != ResourceKindCommit {
		t.Fatalf("kinds = %d %d %d", res[0].Kind, res[1].Kind, res[2].Kind)
	}
	_, err = f.svc.GetResources(anonCtx(), nil)
	assertErrIs(t, err, ErrInvalidArgument)
}
