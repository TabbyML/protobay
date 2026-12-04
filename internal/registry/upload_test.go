package registry

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/icycodes/protobay/internal/digest"
	"github.com/icycodes/protobay/internal/storage"
)

var (
	weatherProto = file("acme/weather/v1/weather.proto", "syntax = \"proto3\";\n\npackage acme.weather.v1;\n\nmessage Forecast {}\n")
	licenseFile  = file("LICENSE", "MIT\n")
	readmeFile   = file("README.md", "# weather\n")
)

func labelCommit(t *testing.T, f *fixture, moduleID, name string) storage.Label {
	t.Helper()
	l, err := f.meta.GetLabelByName(context.Background(), moduleID, name)
	if err != nil {
		t.Fatalf("GetLabelByName(%s): %v", name, err)
	}
	return l
}

func labelHistoryLen(t *testing.T, f *fixture, labelID string) int {
	t.Helper()
	entries, _, err := f.meta.ListLabelHistory(context.Background(), labelID, storage.Page{Size: 250}, false)
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

func commitCount(t *testing.T, f *fixture, moduleID string) int {
	t.Helper()
	commits, _, err := f.meta.ListCommits(context.Background(), storage.ListCommitsQuery{ModuleID: moduleID, Page: storage.Page{Size: 250}})
	if err != nil {
		t.Fatal(err)
	}
	return len(commits)
}

func TestUploadSingleModule(t *testing.T) {
	f := newFixture(t)
	m := f.createModule(t, f.alice, "alice", "weather", storage.VisibilityPublic)
	files := []digest.File{weatherProto, licenseFile, readmeFile}

	in := content("alice", "weather", files...)
	in.SourceControlURL = "https://github.com/alice/weather/commit/abc"
	c := f.upload(t, f.alice, UploadInput{Contents: []UploadContent{in}})[0]

	if want := mustB5(t, files); !slices.Equal(c.B5Digest, want) {
		t.Fatalf("B5 = %x, want %x", c.B5Digest, want)
	}
	if c.ModuleID != m.ID || c.OwnerID != f.alice.ID || c.CreatedByUserID != f.alice.ID ||
		c.SourceControlURL != in.SourceControlURL || len(c.ID) != 32 {
		t.Fatalf("unexpected commit: %+v", c)
	}
	label := labelCommit(t, f, m.ID, "main")
	if label.CommitID != c.ID || label.UpdatedByUserID != f.alice.ID {
		t.Fatalf("main label = %+v, want commit %s", label, c.ID)
	}

	stored, err := f.meta.GetCommit(context.Background(), c.ID)
	if err != nil {
		t.Fatalf("GetCommit: %v", err)
	}
	wantTypes := map[string]storage.FileType{
		"LICENSE": storage.FileTypeLicense, "README.md": storage.FileTypeDoc, weatherProto.Path: storage.FileTypeProto,
	}
	if len(stored.Files) != 3 || stored.Files[0].Path != "LICENSE" || stored.Files[1].Path != "README.md" {
		t.Fatalf("stored files = %+v", stored.Files)
	}
	for _, sf := range stored.Files {
		if sf.Type != wantTypes[sf.Path] {
			t.Fatalf("file %s type %d", sf.Path, sf.Type)
		}
		var body string
		for _, in := range files {
			if in.Path == sf.Path {
				body = string(in.Content)
			}
		}
		if got := f.blob(t, sf.Digest); got != body {
			t.Fatalf("blob for %s = %q", sf.Path, got)
		}
	}
	if len(stored.Deps) != 0 || stored.V1BufLockDigest != nil {
		t.Fatalf("unexpected deps/lock: %+v %x", stored.Deps, stored.V1BufLockDigest)
	}
	wantYAML := "version: v1\nname: bsr.example.com/alice/weather\n"
	if got := f.blob(t, stored.V1BufYAMLDigest); got != wantYAML {
		t.Fatalf("buf.yaml = %q, want %q", got, wantYAML)
	}
	wantB4, err := digest.B4(files, &digest.File{Path: "buf.yaml", Content: []byte(wantYAML)}, nil)
	if err != nil || !slices.Equal(stored.B4Digest, wantB4) {
		t.Fatalf("B4 = %x, want %x (%v)", stored.B4Digest, wantB4, err)
	}
}

func TestUploadIdempotentAndChangedContent(t *testing.T) {
	f := newFixture(t)
	m := f.createModule(t, f.alice, "alice", "weather", storage.VisibilityPublic)
	up := UploadInput{Contents: []UploadContent{content("alice", "weather", weatherProto)}}

	first := f.upload(t, f.alice, up)[0]
	// Re-upload with files in a different order and by module ID.
	again := UploadInput{Contents: []UploadContent{{Module: ModuleRefInput{ID: m.ID}, Files: []digest.File{weatherProto}}}}
	second := f.upload(t, f.alice, again)[0]
	if second.ID != first.ID || !second.CreateTime.Equal(first.CreateTime) {
		t.Fatalf("re-upload created new commit %s (first %s)", second.ID, first.ID)
	}
	if n := commitCount(t, f, m.ID); n != 1 {
		t.Fatalf("commit count = %d, want 1", n)
	}
	label := labelCommit(t, f, m.ID, "main")
	if n := labelHistoryLen(t, f, label.ID); n != 1 {
		t.Fatalf("label history = %d, want 1", n)
	}

	changed := file(weatherProto.Path, string(weatherProto.Content)+"\nmessage Alert {}\n")
	third := f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "weather", changed)}})[0]
	if third.ID == first.ID {
		t.Fatal("changed content reused commit")
	}
	if n := commitCount(t, f, m.ID); n != 2 {
		t.Fatalf("commit count = %d, want 2", n)
	}
	label = labelCommit(t, f, m.ID, "main")
	if label.CommitID != third.ID {
		t.Fatalf("label not moved: %s", label.CommitID)
	}
	if n := labelHistoryLen(t, f, label.ID); n != 2 {
		t.Fatalf("label history = %d, want 2", n)
	}

	// Uploading the original content again reuses the first commit and moves the label back.
	back := f.upload(t, f.alice, up)[0]
	if back.ID != first.ID {
		t.Fatalf("reupload of old content = %s, want %s", back.ID, first.ID)
	}
	if labelCommit(t, f, m.ID, "main").CommitID != first.ID {
		t.Fatal("label did not move back")
	}
}

func TestUploadMultiContentIntraBatchDeps(t *testing.T) {
	f := newFixture(t)
	a := f.createModule(t, f.alice, "alice", "mod-a", storage.VisibilityPublic)
	b := f.createModule(t, f.alice, "alice", "mod-b", storage.VisibilityPublic)
	aFiles := []digest.File{file("a/v1/a.proto", "syntax = \"proto3\";\npackage a.v1;\nmessage A {}\n")}
	bFiles := []digest.File{file("b/v1/b.proto", "syntax = \"proto3\";\npackage b.v1;\nimport \"a/v1/a.proto\";\nimport \"google/protobuf/timestamp.proto\";\nmessage B { a.v1.A a = 1; }\n")}

	// B first in the request even though it depends on A.
	commits := f.upload(t, f.alice, UploadInput{Contents: []UploadContent{
		content("alice", "mod-b", bFiles...),
		content("alice", "mod-a", aFiles...),
	}})
	cb, ca := commits[0], commits[1]
	if cb.ModuleID != b.ID || ca.ModuleID != a.ID {
		t.Fatalf("response order does not match request order")
	}
	if want := mustB5(t, aFiles); !slices.Equal(ca.B5Digest, want) {
		t.Fatal("A B5 mismatch")
	}
	if want := mustB5(t, bFiles, ca.B5Digest); !slices.Equal(cb.B5Digest, want) {
		t.Fatal("B B5 does not include A's B5")
	}
	stored, err := f.meta.GetCommit(context.Background(), cb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored.Deps) != 1 || stored.Deps[0].CommitID != ca.ID || !stored.Deps[0].Direct {
		t.Fatalf("B deps = %+v, want direct dep on %s", stored.Deps, ca.ID)
	}
	wantYAML := "version: v1\nname: bsr.example.com/alice/mod-b\ndeps:\n  - bsr.example.com/alice/mod-a\n"
	if got := f.blob(t, stored.V1BufYAMLDigest); got != wantYAML {
		t.Fatalf("buf.yaml = %q", got)
	}

	// Re-uploading the same workspace is fully idempotent.
	again := f.upload(t, f.alice, UploadInput{Contents: []UploadContent{
		content("alice", "mod-a", aFiles...),
		content("alice", "mod-b", bFiles...),
	}})
	if again[0].ID != ca.ID || again[1].ID != cb.ID {
		t.Fatalf("workspace re-upload produced new commits")
	}
}

func TestUploadWithDepCommitIDsTransitive(t *testing.T) {
	f := newFixture(t)
	for _, name := range []string{"dmod", "cmod", "emod"} {
		f.createModule(t, f.alice, "alice", name, storage.VisibilityPublic)
	}
	dFiles := []digest.File{file("d/d.proto", "syntax = \"proto3\";\npackage d;\nmessage D {}\n")}
	cFiles := []digest.File{file("c/c.proto", "syntax = \"proto3\";\npackage c;\nimport \"d/d.proto\";\nmessage C { d.D d = 1; }\n")}
	eFiles := []digest.File{
		file("e/e.proto", "syntax = \"proto3\";\npackage e;\nimport \"c/c.proto\";\nmessage E { c.C c = 1; }\n"),
		licenseFile,
	}

	d := f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "dmod", dFiles...)}})[0]
	c := f.upload(t, f.alice, UploadInput{
		Contents:     []UploadContent{content("alice", "cmod", cFiles...)},
		DepCommitIDs: []string{d.ID},
	})[0]
	if want := mustB5(t, cFiles, d.B5Digest); !slices.Equal(c.B5Digest, want) {
		t.Fatal("C B5 mismatch")
	}
	// Dashed dep IDs are accepted; buf sends all transitive deps.
	dashed := c.ID[0:8] + "-" + c.ID[8:12] + "-" + c.ID[12:16] + "-" + c.ID[16:20] + "-" + c.ID[20:]
	e := f.upload(t, f.alice, UploadInput{
		Contents:     []UploadContent{content("alice", "emod", eFiles...)},
		DepCommitIDs: []string{dashed, d.ID},
	})[0]
	if want := mustB5(t, eFiles, c.B5Digest, d.B5Digest); !slices.Equal(e.B5Digest, want) {
		t.Fatal("E B5 does not include both transitive digests")
	}
	stored, err := f.meta.GetCommit(context.Background(), e.ID)
	if err != nil {
		t.Fatal(err)
	}
	gotDeps := map[string]bool{}
	for _, dep := range stored.Deps {
		gotDeps[dep.CommitID] = dep.Direct
	}
	if len(gotDeps) != 2 || gotDeps[c.ID] != true || gotDeps[d.ID] != false {
		t.Fatalf("E deps = %+v, want {C direct, D transitive}", stored.Deps)
	}

	// Synthesized v1 files (§4.4) and B4.
	wantYAML := "version: v1\nname: bsr.example.com/alice/emod\ndeps:\n  - bsr.example.com/alice/cmod\n"
	cStored, _ := f.meta.GetCommit(context.Background(), c.ID)
	dStored, _ := f.meta.GetCommit(context.Background(), d.ID)
	wantLock := "# Generated by buf. DO NOT EDIT.\n" +
		"version: v1\n" +
		"deps:\n" +
		"  - remote: bsr.example.com\n" +
		"    owner: alice\n" +
		"    repository: cmod\n" +
		"    commit: " + c.ID + "\n" +
		"    digest: " + digest.String(digest.TypeB4, cStored.B4Digest) + "\n" +
		"  - remote: bsr.example.com\n" +
		"    owner: alice\n" +
		"    repository: dmod\n" +
		"    commit: " + d.ID + "\n" +
		"    digest: " + digest.String(digest.TypeB4, dStored.B4Digest) + "\n"
	if got := f.blob(t, stored.V1BufYAMLDigest); got != wantYAML {
		t.Fatalf("buf.yaml = %q\nwant %q", got, wantYAML)
	}
	if got := f.blob(t, stored.V1BufLockDigest); got != wantLock {
		t.Fatalf("buf.lock = %q\nwant %q", got, wantLock)
	}
	wantB4, err := digest.B4(eFiles,
		&digest.File{Path: "buf.yaml", Content: []byte(wantYAML)},
		&digest.File{Path: "buf.lock", Content: []byte(wantLock)})
	if err != nil || !slices.Equal(stored.B4Digest, wantB4) {
		t.Fatalf("B4 mismatch: %v", err)
	}

	// Passing only the direct dep still loads the transitive closure from storage.
	e2Files := []digest.File{file("e/e.proto", "syntax = \"proto3\";\npackage e;\nimport \"c/c.proto\";\nmessage E2 { c.C c = 1; }\n")}
	e2 := f.upload(t, f.alice, UploadInput{
		Contents:     []UploadContent{content("alice", "emod", e2Files...)},
		DepCommitIDs: []string{c.ID},
	})[0]
	if want := mustB5(t, e2Files, c.B5Digest, d.B5Digest); !slices.Equal(e2.B5Digest, want) {
		t.Fatal("E2 B5 does not include transitive dep loaded from storage")
	}
}

func TestUploadErrors(t *testing.T) {
	f := newFixture(t)
	f.createModule(t, f.alice, "alice", "weather", storage.VisibilityPublic)
	f.createModule(t, f.alice, "alice", "other", storage.VisibilityPublic)
	f.createModule(t, f.bob, "bob", "secret", storage.VisibilityPrivate)
	bobCommit := f.upload(t, f.bob, UploadInput{Contents: []UploadContent{content("bob", "secret",
		file("secret/s.proto", "syntax = \"proto3\";\npackage secret;\n"))}})[0]
	ok := content("alice", "weather", weatherProto)

	cases := []struct {
		name string
		ctx  context.Context
		in   UploadInput
		want error
	}{
		{"anonymous", anonCtx(), UploadInput{Contents: []UploadContent{ok}}, ErrUnauthenticated},
		{"non-owner", ctxFor(f.bob), UploadInput{Contents: []UploadContent{ok}}, ErrPermissionDenied},
		{"module missing", ctxFor(f.alice), UploadInput{Contents: []UploadContent{content("alice", "missing", weatherProto)}}, storage.ErrNotFound},
		{"no contents", ctxFor(f.alice), UploadInput{}, ErrInvalidArgument},
		{"unresolved import", ctxFor(f.alice), UploadInput{Contents: []UploadContent{content("alice", "weather",
			file("w.proto", "syntax = \"proto3\";\nimport \"missing/x.proto\";\n"))}}, ErrInvalidArgument},
		{"disallowed txt", ctxFor(f.alice), UploadInput{Contents: []UploadContent{content("alice", "weather", weatherProto, file("foo.txt", "x"))}}, ErrInvalidArgument},
		{"nested LICENSE", ctxFor(f.alice), UploadInput{Contents: []UploadContent{content("alice", "weather", weatherProto, file("sub/LICENSE", "x"))}}, ErrInvalidArgument},
		{"buf.yaml", ctxFor(f.alice), UploadInput{Contents: []UploadContent{content("alice", "weather", weatherProto, file("buf.yaml", "version: v2\n"))}}, ErrInvalidArgument},
		{"bad path", ctxFor(f.alice), UploadInput{Contents: []UploadContent{content("alice", "weather", file("../x.proto", "syntax = \"proto3\";"))}}, ErrInvalidArgument},
		{"duplicate path", ctxFor(f.alice), UploadInput{Contents: []UploadContent{content("alice", "weather", weatherProto, weatherProto)}}, ErrInvalidArgument},
		{"no proto", ctxFor(f.alice), UploadInput{Contents: []UploadContent{content("alice", "weather", licenseFile)}}, ErrInvalidArgument},
		{"syntax error", ctxFor(f.alice), UploadInput{Contents: []UploadContent{content("alice", "weather", file("w.proto", "syntax = \"proto3\";\nmessage {"))}}, ErrInvalidArgument},
		{"duplicate module", ctxFor(f.alice), UploadInput{Contents: []UploadContent{ok, ok}}, ErrInvalidArgument},
		{"path conflict", ctxFor(f.alice), UploadInput{Contents: []UploadContent{ok, content("alice", "other", weatherProto)}}, ErrInvalidArgument},
		{"import cycle", ctxFor(f.alice), UploadInput{Contents: []UploadContent{
			content("alice", "weather", file("x/x.proto", "syntax = \"proto3\";\nimport \"y/y.proto\";\n")),
			content("alice", "other", file("y/y.proto", "syntax = \"proto3\";\nimport \"x/x.proto\";\n")),
		}}, ErrInvalidArgument},
		{"bad dep id", ctxFor(f.alice), UploadInput{Contents: []UploadContent{ok}, DepCommitIDs: []string{"nope"}}, ErrInvalidArgument},
		{"missing dep", ctxFor(f.alice), UploadInput{Contents: []UploadContent{ok}, DepCommitIDs: []string{storage.NewID()}}, storage.ErrNotFound},
		{"private dep", ctxFor(f.alice), UploadInput{Contents: []UploadContent{ok}, DepCommitIDs: []string{bobCommit.ID}}, ErrPermissionDenied},
		{"bad label ref", ctxFor(f.alice), UploadInput{Contents: []UploadContent{{Module: ok.Module, Files: ok.Files, Labels: []LabelRefInput{{}}}}}, ErrInvalidArgument},
		{"bad source url", ctxFor(f.alice), UploadInput{Contents: []UploadContent{{Module: ok.Module, Files: ok.Files, SourceControlURL: "not a url"}}}, ErrInvalidArgument},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := f.svc.Upload(tc.ctx, tc.in)
			assertErrIs(t, err, tc.want)
		})
	}
	m, _ := f.svc.ResolveModuleRef(context.Background(), ok.Module)
	if n := commitCount(t, f, m.ID); n != 0 {
		t.Fatalf("failed uploads created %d commits", n)
	}
}

func TestUploadDepConflicts(t *testing.T) {
	f := newFixture(t)
	f.createModule(t, f.alice, "alice", "base", storage.VisibilityPublic)
	f.createModule(t, f.alice, "alice", "app", storage.VisibilityPublic)
	v1 := f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "base", file("base/b.proto", "syntax = \"proto3\";\n"))}})[0]
	v2 := f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "base", file("base/b.proto", "syntax = \"proto3\";\n// v2\n"))}})[0]
	app := content("alice", "app", file("app/a.proto", "syntax = \"proto3\";\nimport \"base/b.proto\";\n"))

	// Two commits of the same module among deps.
	_, err := f.svc.Upload(ctxFor(f.alice), UploadInput{Contents: []UploadContent{app}, DepCommitIDs: []string{v1.ID, v2.ID}})
	assertErrIs(t, err, ErrInvalidArgument)
	// A dep commit of a module that is also being uploaded.
	_, err = f.svc.Upload(ctxFor(f.alice), UploadInput{
		Contents:     []UploadContent{app, content("alice", "base", file("base/b.proto", "syntax = \"proto3\";\n// v3\n"))},
		DepCommitIDs: []string{v1.ID},
	})
	assertErrIs(t, err, ErrInvalidArgument)
	// The same dep listed twice is fine.
	if _, err := f.svc.Upload(ctxFor(f.alice), UploadInput{Contents: []UploadContent{app}, DepCommitIDs: []string{v2.ID, v2.ID}}); err != nil {
		t.Fatalf("duplicate dep id: %v", err)
	}
}

// buf pushes a module whose LICENSE/README.md share paths with its deps' and
// with other contents in a workspace push; only .proto paths may conflict.
func TestUploadDocAndLicensePathsDoNotConflict(t *testing.T) {
	f := newFixture(t)
	f.createModule(t, f.alice, "alice", "base", storage.VisibilityPublic)
	f.createModule(t, f.alice, "alice", "app", storage.VisibilityPublic)
	f.createModule(t, f.alice, "alice", "tool", storage.VisibilityPublic)
	base := f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "base",
		file("base/b.proto", "syntax = \"proto3\";\npackage base;\nmessage B {}\n"), licenseFile, readmeFile)}})[0]

	commits, err := f.svc.Upload(ctxFor(f.alice), UploadInput{
		Contents: []UploadContent{
			content("alice", "app",
				file("app/a.proto", "syntax = \"proto3\";\npackage app;\nimport \"base/b.proto\";\nmessage A { base.B b = 1; }\n"),
				licenseFile, file("README.md", "# app\n")),
			content("alice", "tool",
				file("tool/t.proto", "syntax = \"proto3\";\npackage tool;\n"),
				licenseFile, file("README.md", "# tool\n")),
		},
		DepCommitIDs: []string{base.ID},
	})
	if err != nil {
		t.Fatalf("Upload with shared LICENSE/README.md paths: %v", err)
	}
	if len(commits) != 2 {
		t.Fatalf("got %d commits, want 2", len(commits))
	}
}

func TestUploadWellKnownImportAccepted(t *testing.T) {
	f := newFixture(t)
	f.createModule(t, f.alice, "alice", "weather", storage.VisibilityPublic)
	files := []digest.File{file("w/v1/w.proto", "syntax = \"proto3\";\npackage w.v1;\nimport \"google/protobuf/timestamp.proto\";\nimport public \"google/protobuf/duration.proto\";\nmessage W { google.protobuf.Timestamp t = 1; }\n")}
	c := f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "weather", files...)}})[0]
	stored, _ := f.meta.GetCommit(context.Background(), c.ID)
	if len(stored.Deps) != 0 || !slices.Equal(c.B5Digest, mustB5(t, files)) {
		t.Fatalf("WKT import produced deps: %+v", stored.Deps)
	}
}

func TestUploadScopedLabels(t *testing.T) {
	f := newFixture(t)
	m := f.createModule(t, f.alice, "alice", "weather", storage.VisibilityPublic)
	other := f.createModule(t, f.alice, "alice", "other", storage.VisibilityPublic)

	in := content("alice", "weather", weatherProto)
	in.Labels = []LabelRefInput{{Name: "v1"}, {Name: "dev"}}
	c1 := f.upload(t, f.alice, UploadInput{Contents: []UploadContent{in}})[0]
	for _, name := range []string{"v1", "dev"} {
		if l := labelCommit(t, f, m.ID, name); l.CommitID != c1.ID {
			t.Fatalf("label %s = %s", name, l.CommitID)
		}
	}
	if _, err := f.meta.GetLabelByName(context.Background(), m.ID, "main"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("default label created despite scoped labels: %v", err)
	}

	// Move "dev" by label ID to a new commit; "v1" stays.
	dev := labelCommit(t, f, m.ID, "dev")
	changed := content("alice", "weather", file(weatherProto.Path, string(weatherProto.Content)+"// v2\n"))
	changed.Labels = []LabelRefInput{{ID: dev.ID}}
	c2 := f.upload(t, f.alice, UploadInput{Contents: []UploadContent{changed}})[0]
	if labelCommit(t, f, m.ID, "dev").CommitID != c2.ID || labelCommit(t, f, m.ID, "v1").CommitID != c1.ID {
		t.Fatal("scoped label by id did not move only dev")
	}

	// An archived label is unarchived by an upload.
	if _, err := f.meta.SetLabelArchived(context.Background(), dev.ID, true, f.svc.timestamp()); err != nil {
		t.Fatal(err)
	}
	f.upload(t, f.alice, UploadInput{Contents: []UploadContent{changed}})
	if l := labelCommit(t, f, m.ID, "dev"); l.ArchiveTime != nil {
		t.Fatal("label still archived")
	}

	// Label IDs from another module are rejected; unknown label IDs are NotFound.
	otherC := f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "other", file("o/o.proto", "syntax = \"proto3\";\n"))}})[0]
	otherLabel := labelCommit(t, f, other.ID, "main")
	if otherLabel.CommitID != otherC.ID {
		t.Fatal("other main label wrong")
	}
	bad := content("alice", "weather", weatherProto)
	bad.Labels = []LabelRefInput{{ID: otherLabel.ID}}
	_, err := f.svc.Upload(ctxFor(f.alice), UploadInput{Contents: []UploadContent{bad}})
	assertErrIs(t, err, ErrInvalidArgument)
	bad.Labels = []LabelRefInput{{ID: storage.NewID()}}
	_, err = f.svc.Upload(ctxFor(f.alice), UploadInput{Contents: []UploadContent{bad}})
	assertErrIs(t, err, storage.ErrNotFound)

	// Custom default label name is used when no labels are given.
	name := "trunk"
	if _, err := f.svc.UpdateModules(ctxFor(f.alice), []UpdateModuleInput{{Module: ModuleRefInput{ID: m.ID}, DefaultLabelName: &name}}); err != nil {
		t.Fatal(err)
	}
	c3 := f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "weather", weatherProto)}})[0]
	if labelCommit(t, f, m.ID, "trunk").CommitID != c3.ID {
		t.Fatal("custom default label not used")
	}
}

func TestUploadAdminMayPushToOthers(t *testing.T) {
	f := newFixture(t)
	f.createModule(t, f.admin, "acme", "weather", storage.VisibilityPublic)
	c := f.upload(t, f.admin, UploadInput{Contents: []UploadContent{content("acme", "weather", weatherProto)}})[0]
	if c.CreatedByUserID != f.admin.ID {
		t.Fatalf("created_by = %s", c.CreatedByUserID)
	}
	_, err := f.svc.Upload(ctxFor(f.alice), UploadInput{Contents: []UploadContent{content("acme", "weather", weatherProto)}})
	assertErrIs(t, err, ErrPermissionDenied)
}

type recordingCompiler struct {
	mu    sync.Mutex
	calls [][2][]digest.File
	err   error
}

func (c *recordingCompiler) Validate(_ context.Context, files, deps []digest.File) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, [2][]digest.File{files, deps})
	return c.err
}

func TestUploadValidateOnUpload(t *testing.T) {
	comp := &recordingCompiler{}
	f := newFixtureWithOptions(t, Options{PublicHost: testPublicHost, AllowAnonymousRead: true, ValidateOnUpload: true, Compiler: comp})
	f.createModule(t, f.alice, "alice", "base", storage.VisibilityPublic)
	f.createModule(t, f.alice, "alice", "app", storage.VisibilityPublic)
	baseFile := file("base/b.proto", "syntax = \"proto3\";\npackage base;\n")
	base := f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "base", baseFile)}})[0]
	app := content("alice", "app", file("app/a.proto", "syntax = \"proto3\";\nimport \"base/b.proto\";\n"))
	f.upload(t, f.alice, UploadInput{Contents: []UploadContent{app}, DepCommitIDs: []string{base.ID}})

	if len(comp.calls) != 2 {
		t.Fatalf("compiler calls = %d", len(comp.calls))
	}
	deps := comp.calls[1][1]
	if len(deps) != 1 || deps[0].Path != baseFile.Path || string(deps[0].Content) != string(baseFile.Content) {
		t.Fatalf("compiler deps = %+v", deps)
	}

	comp.err = errors.New("app/a.proto:3:1: undefined type")
	_, err := f.svc.Upload(ctxFor(f.alice), UploadInput{Contents: []UploadContent{content("alice", "app", file("app/a.proto", "syntax = \"proto3\";\n"))}})
	assertErrIs(t, err, ErrInvalidArgument)
}

func TestSynthesizeV1Files(t *testing.T) {
	yaml := synthesizeV1BufYAML("h:8443", v1ModuleName{Owner: "o", Module: "m"}, []v1ModuleName{{Owner: "z", Module: "z"}, {Owner: "a", Module: "b"}})
	want := "version: v1\nname: h:8443/o/m\ndeps:\n  - h:8443/a/b\n  - h:8443/z/z\n"
	if string(yaml) != want {
		t.Fatalf("yaml = %q", yaml)
	}
	if synthesizeV1BufLock("h", nil) != nil {
		t.Fatal("lock without deps must be nil")
	}
	b4 := make([]byte, digest.Size)
	lock := synthesizeV1BufLock("h", []v1LockDep{
		{Name: v1ModuleName{Owner: "zz", Module: "a"}, CommitID: "c2", B4: b4},
		{Name: v1ModuleName{Owner: "aa", Module: "b"}, CommitID: "c1", B4: b4},
	})
	zero := "shake256:" + string(slices.Repeat([]byte("0"), 128))
	wantLock := "# Generated by buf. DO NOT EDIT.\nversion: v1\ndeps:\n" +
		"  - remote: h\n    owner: aa\n    repository: b\n    commit: c1\n    digest: " + zero + "\n" +
		"  - remote: h\n    owner: zz\n    repository: a\n    commit: c2\n    digest: " + zero + "\n"
	if string(lock) != wantLock {
		t.Fatalf("lock = %q", lock)
	}
}

func TestParseImports(t *testing.T) {
	imports, err := parseImports("x.proto", []byte("syntax = \"proto3\";\nimport \"a.proto\";\nimport public \"b/c.proto\";\nimport weak \"d.proto\";\n"))
	if err != nil || !slices.Equal(imports, []string{"a.proto", "b/c.proto", "d.proto"}) {
		t.Fatalf("imports = %v, %v", imports, err)
	}
	_, err = parseImports("x.proto", []byte("syntax = \"proto3\";\nmessage {"))
	assertErrIs(t, err, ErrInvalidArgument)
}
