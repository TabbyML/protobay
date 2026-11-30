package registry

import (
	"slices"
	"testing"

	"github.com/icycodes/protobuf-registry/internal/digest"
	"github.com/icycodes/protobuf-registry/internal/storage"
)

func downloadPaths(c DownloadContent) []string {
	paths := make([]string, len(c.Files))
	for i, f := range c.Files {
		paths[i] = f.Path
	}
	return paths
}

func TestDownloadFilters(t *testing.T) {
	f := newFixture(t)
	f.createModule(t, f.alice, "alice", "weather", storage.VisibilityPublic)
	extra := protoFile("acme/weather/v1/extra/extra.proto", "acme.weather.v1.extra")
	other := protoFile("acme/other.proto", "acme")
	f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "weather", weatherProto, extra, other, licenseFile, readmeFile)}})
	ref := ResourceRefInput{Owner: "alice", Module: "weather"}

	download := func(in DownloadInput) []string {
		t.Helper()
		in.Resource = ref
		out, err := f.svc.Download(anonCtx(), []DownloadInput{in})
		if err != nil {
			t.Fatalf("Download(%+v): %v", in, err)
		}
		return downloadPaths(out[0])
	}

	all, err := f.svc.Download(anonCtx(), []DownloadInput{{Resource: ref}})
	if err != nil {
		t.Fatal(err)
	}
	wantAll := []string{"LICENSE", "README.md", "acme/other.proto", extra.Path, weatherProto.Path}
	if got := downloadPaths(all[0]); !slices.Equal(got, wantAll) {
		t.Fatalf("all = %v", got)
	}
	if string(all[0].Files[0].Content) != "MIT\n" || string(all[0].Files[4].Content) != string(weatherProto.Content) {
		t.Fatal("file content mismatch")
	}
	if string(all[0].V1BufYAML) != "version: v1\nname: bsr.example.com/alice/weather\n" || all[0].V1BufLock != nil {
		t.Fatalf("v1 files = %q, %q", all[0].V1BufYAML, all[0].V1BufLock)
	}

	if got := download(DownloadInput{FileTypes: []storage.FileType{storage.FileTypeProto}}); !slices.Equal(got, []string{"acme/other.proto", extra.Path, weatherProto.Path}) {
		t.Fatalf("proto only = %v", got)
	}
	if got := download(DownloadInput{Paths: []string{"acme/weather"}}); !slices.Equal(got, []string{extra.Path, weatherProto.Path}) {
		t.Fatalf("dir prefix = %v", got)
	}
	if got := download(DownloadInput{Paths: []string{"LICENSE", "acme/other.proto"}}); !slices.Equal(got, []string{"LICENSE", "acme/other.proto"}) {
		t.Fatalf("exact paths = %v", got)
	}
	// "acme/weath" is not a directory prefix of "acme/weather/...".
	_, err = f.svc.Download(anonCtx(), []DownloadInput{{Resource: ref, Paths: []string{"acme/weath"}}})
	assertErrIs(t, err, storage.ErrNotFound)
	_, err = f.svc.Download(anonCtx(), []DownloadInput{{Resource: ref, Paths: []string{"README.md"}, FileTypes: []storage.FileType{storage.FileTypeProto}}})
	assertErrIs(t, err, storage.ErrNotFound)
	if got := download(DownloadInput{Paths: []string{"buf.md", "README.md"}, PathsAllowNotExist: true}); !slices.Equal(got, []string{"README.md"}) {
		t.Fatalf("allow not exist = %v", got)
	}
	_, err = f.svc.Download(anonCtx(), []DownloadInput{{Resource: ref, Paths: []string{"../x"}}})
	assertErrIs(t, err, ErrInvalidArgument)
	_, err = f.svc.Download(anonCtx(), []DownloadInput{{Resource: ref, FileTypes: []storage.FileType{9}}})
	assertErrIs(t, err, ErrInvalidArgument)
	_, err = f.svc.Download(anonCtx(), nil)
	assertErrIs(t, err, ErrInvalidArgument)
}

func TestDownloadWithDepsRecomputesDigests(t *testing.T) {
	f := newChainFixture(t)
	out, err := f.svc.Download(anonCtx(), []DownloadInput{{Resource: ResourceRefInput{Owner: "alice", Module: "mod-c"}}})
	if err != nil {
		t.Fatal(err)
	}
	c := out[0]
	if c.Commit.ID != f.c.ID || c.V1BufLock == nil {
		t.Fatalf("content = %+v", c)
	}
	// B5 = files + all transitive dep B5s; B4 = files + synthesized buf.yaml/buf.lock.
	if got := mustB5(t, c.Files, f.a.B5Digest, f.b.B5Digest); !slices.Equal(got, c.Commit.B5Digest) {
		t.Fatal("recomputed B5 differs")
	}
	b4, err := digest.B4(c.Files, &digest.File{Path: "buf.yaml", Content: c.V1BufYAML}, &digest.File{Path: "buf.lock", Content: c.V1BufLock})
	if err != nil || !slices.Equal(b4, c.Commit.B4Digest) {
		t.Fatalf("recomputed B4 differs: %v", err)
	}
}

func TestDownloadPrivateAuthz(t *testing.T) {
	f := newFixture(t)
	f.createModule(t, f.alice, "alice", "secret", storage.VisibilityPrivate)
	f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "secret", weatherProto)}})
	in := []DownloadInput{{Resource: ResourceRefInput{Owner: "alice", Module: "secret"}}}
	_, err := f.svc.Download(anonCtx(), in)
	assertErrIs(t, err, ErrUnauthenticated)
	_, err = f.svc.Download(ctxFor(f.bob), in)
	assertErrIs(t, err, ErrPermissionDenied)
	if _, err := f.svc.Download(ctxFor(f.admin), in); err != nil {
		t.Fatal(err)
	}
}
