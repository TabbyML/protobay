package registry

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/icycodes/protobuf-registry/internal/compiler"
	"github.com/icycodes/protobuf-registry/internal/storage"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/types/descriptorpb"
)

func fdsNames(fds *descriptorpb.FileDescriptorSet) []string {
	out := make([]string, len(fds.GetFile()))
	for i, f := range fds.GetFile() {
		out[i] = f.GetName()
	}
	return out
}

func TestGetFileDescriptorSetMultiModuleAndResolution(t *testing.T) {
	f := newFixtureWithOptions(t, Options{
		PublicHost:         testPublicHost,
		AllowAnonymousRead: true,
		Compiler:           compiler.New(),
	})

	modA := f.createModule(t, f.alice, "alice", "common", storage.VisibilityPublic)
	modB := f.createModule(t, f.alice, "alice", "weather", storage.VisibilityPublic)
	emptyMod := f.createModule(t, f.alice, "alice", "empty", storage.VisibilityPublic)

	fileA := file("acme/common/v1/location.proto", "syntax = \"proto3\";\npackage acme.common.v1;\n\n// Coordinate.\nmessage Location { double lat = 1; }\n")
	fileB := file("acme/weather/v1/weather.proto", "syntax = \"proto3\";\npackage acme.weather.v1;\nimport \"acme/common/v1/location.proto\";\nimport \"google/protobuf/timestamp.proto\";\n\n// Forecast.\nmessage Forecast {\n  acme.common.v1.Location loc = 1;\n  google.protobuf.Timestamp at = 2;\n}\n")

	commitA := f.upload(t, f.alice, UploadInput{
		Contents: []UploadContent{content("alice", "common", fileA, licenseFile)},
	})[0]
	inB := content("alice", "weather", fileB, readmeFile)
	inB.Labels = []LabelRefInput{{Name: "main"}, {Name: "v1"}}
	commitB := f.upload(t, f.alice, UploadInput{
		Contents:     []UploadContent{inB},
		DepCommitIDs: []string{commitA.ID},
	})[0]

	labelV1 := labelCommit(t, f, modB.ID, "v1")
	// Archive v1 label to verify archived labels still resolve (§7.1).
	if _, err := f.meta.SetLabelArchived(context.Background(), labelV1.ID, true, f.svc.timestamp()); err != nil {
		t.Fatal(err)
	}

	dashedUpperB := strings.ToUpper(commitB.ID[0:8] + "-" + commitB.ID[8:12] + "-" + commitB.ID[12:16] + "-" + commitB.ID[16:20] + "-" + commitB.ID[20:])

	refs := []struct {
		name string
		ref  FDSResourceRef
	}{
		{"module name", FDSResourceRef{Owner: "alice", Module: "weather"}},
		{"label_name", FDSResourceRef{Owner: "alice", Module: "weather", LabelName: "v1"}},
		{"ref as label", FDSResourceRef{Owner: "alice", Module: "weather", Ref: "main"}},
		{"ref as commit id", FDSResourceRef{Owner: "alice", Module: "weather", Ref: commitB.ID}},
		{"ref as dashed upper commit id", FDSResourceRef{Owner: "alice", Module: "weather", Ref: dashedUpperB}},
		{"id as commit", FDSResourceRef{ID: commitB.ID}},
		{"id as dashed commit", FDSResourceRef{ID: dashedUpperB}},
		{"id as label", FDSResourceRef{ID: labelV1.ID}},
		{"id as module", FDSResourceRef{ID: modB.ID}},
	}
	for _, tc := range refs {
		t.Run(tc.name, func(t *testing.T) {
			fds, commit, err := f.svc.GetFileDescriptorSet(anonCtx(), tc.ref, compiler.FDSOptions{})
			if err != nil {
				t.Fatalf("GetFileDescriptorSet(%s): %v", tc.name, err)
			}
			if commit.ID != commitB.ID {
				t.Fatalf("commit id = %s, want %s", commit.ID, commitB.ID)
			}
			names := fdsNames(fds)
			if len(names) != 3 {
				t.Fatalf("files = %v, want 3", names)
			}
			if names[2] != fileB.Path {
				t.Fatalf("expected %s last (after deps), got %v", fileB.Path, names)
			}
			if _, err := protodesc.NewFiles(fds); err != nil {
				t.Fatalf("protodesc.NewFiles: %v", err)
			}
		})
	}

	// ExcludeImports returns only module B's .proto file.
	fdsOnly, _, err := f.svc.GetFileDescriptorSet(anonCtx(), FDSResourceRef{Owner: "alice", Module: "weather"}, compiler.FDSOptions{ExcludeImports: true})
	if err != nil {
		t.Fatalf("ExcludeImports: %v", err)
	}
	if got := fdsNames(fdsOnly); !slices.Equal(got, []string{fileB.Path}) {
		t.Fatalf("ExcludeImports files = %v, want [%s]", got, fileB.Path)
	}

	// IncludeSourceCodeInfo toggles source_code_info.
	fdsInfo, _, err := f.svc.GetFileDescriptorSet(anonCtx(), FDSResourceRef{Owner: "alice", Module: "weather"}, compiler.FDSOptions{IncludeSourceCodeInfo: true})
	if err != nil {
		t.Fatalf("IncludeSourceCodeInfo: %v", err)
	}
	if fdsInfo.GetFile()[2].GetSourceCodeInfo() == nil {
		t.Fatal("expected source_code_info on module B file")
	}

	// Commit ID from another module via ref falls back to label lookup => NotFound.
	_, _, err = f.svc.GetFileDescriptorSet(anonCtx(), FDSResourceRef{Owner: "alice", Module: "weather", Ref: commitA.ID}, compiler.FDSOptions{})
	assertErrIs(t, err, storage.ErrNotFound)

	// Module with no commits => NotFound.
	_, _, err = f.svc.GetFileDescriptorSet(anonCtx(), FDSResourceRef{Owner: "alice", Module: emptyMod.Name}, compiler.FDSOptions{})
	assertErrIs(t, err, storage.ErrNotFound)
	_, _, err = f.svc.GetFileDescriptorSet(anonCtx(), FDSResourceRef{ID: emptyMod.ID}, compiler.FDSOptions{})
	assertErrIs(t, err, storage.ErrNotFound)
	_ = modA

	// Invalid refs => ErrInvalidArgument.
	for _, bad := range []FDSResourceRef{
		{},
		{Owner: "alice"},
		{Module: "weather"},
		{ID: commitB.ID, Owner: "alice", Module: "weather"},
		{Owner: "alice", Module: "weather", LabelName: "main", Ref: "main"},
	} {
		_, _, err = f.svc.GetFileDescriptorSet(anonCtx(), bad, compiler.FDSOptions{})
		assertErrIs(t, err, ErrInvalidArgument)
	}
}

func TestGetFileDescriptorSetPrivateModuleAuthz(t *testing.T) {
	f := newFixtureWithOptions(t, Options{
		PublicHost:         testPublicHost,
		AllowAnonymousRead: true,
		Compiler:           compiler.New(),
	})

	privMod := f.createModule(t, f.alice, "alice", "secret", storage.VisibilityPrivate)
	privProto := file("secret/v1/secret.proto", "syntax = \"proto3\";\npackage secret.v1;\nmessage Secret { string val = 1; }\n")
	privCommit := f.upload(t, f.alice, UploadInput{
		Contents: []UploadContent{content("alice", "secret", privProto)},
	})[0]
	privLabel := labelCommit(t, f, privMod.ID, "main")

	// Also create a public module that imports the private module.
	pubMod := f.createModule(t, f.alice, "alice", "wrapper", storage.VisibilityPublic)
	wrapProto := file("wrap/v1/wrap.proto", "syntax = \"proto3\";\npackage wrap.v1;\nimport \"secret/v1/secret.proto\";\nmessage Wrap { secret.v1.Secret s = 1; }\n")
	f.upload(t, f.alice, UploadInput{
		Contents:     []UploadContent{content("alice", "wrapper", wrapProto)},
		DepCommitIDs: []string{privCommit.ID},
	})

	for _, ref := range []FDSResourceRef{
		{Owner: "alice", Module: "secret"},
		{ID: privCommit.ID},
		{ID: privLabel.ID},
		{ID: privMod.ID},
		{Owner: "alice", Module: pubMod.Name},
	} {
		_, _, err := f.svc.GetFileDescriptorSet(anonCtx(), ref, compiler.FDSOptions{})
		assertErrIs(t, err, ErrUnauthenticated)

		_, _, err = f.svc.GetFileDescriptorSet(ctxFor(f.bob), ref, compiler.FDSOptions{})
		assertErrIs(t, err, ErrPermissionDenied)

		if _, _, err := f.svc.GetFileDescriptorSet(ctxFor(f.alice), ref, compiler.FDSOptions{}); err != nil {
			t.Fatalf("alice GetFileDescriptorSet(%+v): %v", ref, err)
		}
		if _, _, err := f.svc.GetFileDescriptorSet(ctxFor(f.admin), ref, compiler.FDSOptions{}); err != nil {
			t.Fatalf("admin GetFileDescriptorSet(%+v): %v", ref, err)
		}
	}
}

func TestUploadValidateOnUploadWithRealCompiler(t *testing.T) {
	badProto := file("acme/bad/v1/bad.proto", "syntax = \"proto3\";\npackage acme.bad.v1;\n\nmessage Broken {\n  UnknownType nope = 1;\n}\n")

	// With ValidateOnUpload: true, type error is rejected with ErrInvalidArgument + diagnostics.
	fStrict := newFixtureWithOptions(t, Options{
		PublicHost:         testPublicHost,
		AllowAnonymousRead: true,
		ValidateOnUpload:   true,
		Compiler:           compiler.New(),
	})
	fStrict.createModule(t, fStrict.alice, "alice", "bad", storage.VisibilityPublic)
	_, err := fStrict.svc.Upload(ctxFor(fStrict.alice), UploadInput{
		Contents: []UploadContent{content("alice", "bad", badProto)},
	})
	assertErrIs(t, err, ErrInvalidArgument)
	if !strings.Contains(err.Error(), "acme/bad/v1/bad.proto:5:") || !strings.Contains(err.Error(), "UnknownType") {
		t.Fatalf("error %q missing file:line or unknown type diagnostic", err.Error())
	}

	// Valid module with dep + WKT passes ValidateOnUpload: true.
	fStrict.createModule(t, fStrict.alice, "alice", "dep", storage.VisibilityPublic)
	fStrict.createModule(t, fStrict.alice, "alice", "app", storage.VisibilityPublic)
	depFile := file("dep/v1/dep.proto", "syntax = \"proto3\";\npackage dep.v1;\nmessage Base {}\n")
	depCommit := fStrict.upload(t, fStrict.alice, UploadInput{
		Contents: []UploadContent{content("alice", "dep", depFile)},
	})[0]
	appFile := file("app/v1/app.proto", "syntax = \"proto3\";\npackage app.v1;\nimport \"dep/v1/dep.proto\";\nimport \"google/protobuf/timestamp.proto\";\nmessage App { dep.v1.Base b = 1; google.protobuf.Timestamp t = 2; }\n")
	fStrict.upload(t, fStrict.alice, UploadInput{
		Contents:     []UploadContent{content("alice", "app", appFile)},
		DepCommitIDs: []string{depCommit.ID},
	})

	// With ValidateOnUpload: false, the same broken proto is accepted on upload,
	// and GetFileDescriptorSet reports ErrFailedPrecondition with diagnostics.
	fLax := newFixtureWithOptions(t, Options{
		PublicHost:         testPublicHost,
		AllowAnonymousRead: true,
		ValidateOnUpload:   false,
		Compiler:           compiler.New(),
	})
	fLax.createModule(t, fLax.alice, "alice", "bad", storage.VisibilityPublic)
	c := fLax.upload(t, fLax.alice, UploadInput{
		Contents: []UploadContent{content("alice", "bad", badProto)},
	})[0]
	_, _, err = fLax.svc.GetFileDescriptorSet(anonCtx(), FDSResourceRef{ID: c.ID}, compiler.FDSOptions{})
	assertErrIs(t, err, ErrFailedPrecondition)
	if !strings.Contains(err.Error(), "acme/bad/v1/bad.proto:5:") {
		t.Fatalf("compile error %q missing diagnostic", err.Error())
	}
}
