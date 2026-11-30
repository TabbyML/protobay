package registry

import (
	"context"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/icycodes/protobuf-registry/internal/auth"
	"github.com/icycodes/protobuf-registry/internal/digest"
	"github.com/icycodes/protobuf-registry/internal/storage"
	"github.com/icycodes/protobuf-registry/internal/storage/blobfs"
	"github.com/icycodes/protobuf-registry/internal/storage/sqlite"
)

const testPublicHost = "bsr.example.com"

type fixture struct {
	svc   *Service
	meta  *sqlite.Store
	blobs *blobfs.Store
	alice storage.User
	bob   storage.User
	admin storage.User
}

func newFixture(t *testing.T) *fixture {
	return newFixtureWithOptions(t, Options{PublicHost: testPublicHost, AllowAnonymousRead: true})
}

func newFixtureWithOptions(t *testing.T, opts Options) *fixture {
	t.Helper()
	dir := t.TempDir()
	meta, err := sqlite.Open(context.Background(), filepath.Join(dir, "pbsr.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = meta.Close() })
	blobs, err := blobfs.New(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatalf("blobfs.New: %v", err)
	}
	f := &fixture{svc: New(meta, blobs, opts), meta: meta, blobs: blobs}
	f.alice = f.createUser(t, "alice", false)
	f.bob = f.createUser(t, "bob", false)
	f.admin = f.createUser(t, "admin", true)
	return f
}

func (f *fixture) createUser(t *testing.T, name string, admin bool) storage.User {
	t.Helper()
	u, err := auth.CreateUser(context.Background(), f.meta, name, admin)
	if err != nil {
		t.Fatalf("CreateUser(%s): %v", name, err)
	}
	return u
}

func ctxFor(u storage.User) context.Context {
	return auth.WithPrincipal(context.Background(), auth.Principal{UserID: u.ID, Username: u.Username, Admin: u.Admin})
}

func anonCtx() context.Context { return context.Background() }

func (f *fixture) createModule(t *testing.T, u storage.User, owner, name string, vis storage.Visibility) storage.Module {
	t.Helper()
	mods, err := f.svc.CreateModules(ctxFor(u), []CreateModuleInput{{Owner: OwnerRefInput{Name: owner}, Name: name, Visibility: vis}})
	if err != nil {
		t.Fatalf("CreateModules(%s/%s): %v", owner, name, err)
	}
	return mods[0]
}

func (f *fixture) upload(t *testing.T, u storage.User, in UploadInput) []storage.Commit {
	t.Helper()
	commits, err := f.svc.Upload(ctxFor(u), in)
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if len(commits) != len(in.Contents) {
		t.Fatalf("Upload returned %d commits, want %d", len(commits), len(in.Contents))
	}
	return commits
}

func (f *fixture) blob(t *testing.T, d []byte) string {
	t.Helper()
	b, err := f.blobs.Get(context.Background(), hex.EncodeToString(d))
	if err != nil {
		t.Fatalf("blobs.Get: %v", err)
	}
	return string(b)
}

func content(owner, module string, files ...digest.File) UploadContent {
	return UploadContent{Module: ModuleRefInput{Owner: owner, Module: module}, Files: files}
}

func file(path, body string) digest.File { return digest.File{Path: path, Content: []byte(body)} }

func mustB5(t *testing.T, files []digest.File, deps ...[]byte) []byte {
	t.Helper()
	b5, err := digest.B5(files, deps)
	if err != nil {
		t.Fatalf("digest.B5: %v", err)
	}
	return b5
}

func assertErrIs(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("error = %v, want errors.Is(%v)", err, target)
	}
}

func TestNormalizeCommitID(t *testing.T) {
	id := storage.NewID()
	dashed := id[0:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
	for _, in := range []string{id, dashed} {
		got, err := NormalizeCommitID(in)
		if err != nil || got != id {
			t.Fatalf("NormalizeCommitID(%q) = %q, %v; want %q", in, got, err, id)
		}
	}
	upper := []byte(dashed)
	for i, c := range upper {
		if c >= 'a' && c <= 'f' {
			upper[i] = c - 'a' + 'A'
		}
	}
	if got, err := NormalizeCommitID(string(upper)); err != nil || got != id {
		t.Fatalf("NormalizeCommitID(upper) = %q, %v", got, err)
	}
	for _, bad := range []string{"", "abc", id + "0", id[:31] + "g", "0123456789ab-cdef-0123-456789abcdef"} {
		_, err := NormalizeCommitID(bad)
		assertErrIs(t, err, ErrInvalidArgument)
	}
}

func TestResolveModuleRef(t *testing.T) {
	f := newFixture(t)
	m := f.createModule(t, f.alice, "alice", "weather", storage.VisibilityPublic)
	ctx := context.Background()

	byID, err := f.svc.ResolveModuleRef(ctx, ModuleRefInput{ID: m.ID})
	if err != nil || byID.ID != m.ID {
		t.Fatalf("by id: %+v, %v", byID, err)
	}
	byName, err := f.svc.ResolveModuleRef(ctx, ModuleRefInput{Owner: "ALICE", Module: "Weather"})
	if err != nil || byName.ID != m.ID {
		t.Fatalf("by name (case-insensitive): %+v, %v", byName, err)
	}
	_, err = f.svc.ResolveModuleRef(ctx, ModuleRefInput{Owner: "nobody", Module: "weather"})
	assertErrIs(t, err, storage.ErrNotFound)
	_, err = f.svc.ResolveModuleRef(ctx, ModuleRefInput{Owner: "alice", Module: "missing"})
	assertErrIs(t, err, storage.ErrNotFound)
	_, err = f.svc.ResolveModuleRef(ctx, ModuleRefInput{})
	assertErrIs(t, err, ErrInvalidArgument)
	_, err = f.svc.ResolveModuleRef(ctx, ModuleRefInput{ID: m.ID, Owner: "alice", Module: "weather"})
	assertErrIs(t, err, ErrInvalidArgument)
}

func TestNewUsesWallClock(t *testing.T) {
	f := newFixture(t)
	before := time.Now().Add(-time.Second)
	if got := f.svc.timestamp(); got.Before(before) || got.Location() != time.UTC {
		t.Fatalf("timestamp = %v", got)
	}
}
