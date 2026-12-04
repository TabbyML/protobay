package registry

import (
	"slices"
	"testing"

	"github.com/TabbyML/protobay/internal/storage"
)

func graphIDs(g Graph) []string {
	ids := make([]string, len(g.Commits))
	for i, c := range g.Commits {
		ids[i] = c.ID
	}
	return ids
}

func TestGetGraphChain(t *testing.T) {
	f := newChainFixture(t)
	g, err := f.svc.GetGraph(anonCtx(), []ResourceRefInput{{Owner: "alice", Module: "mod-c"}})
	if err != nil {
		t.Fatal(err)
	}
	ids := graphIDs(g)
	if len(ids) != 3 || ids[0] != f.c.ID {
		t.Fatalf("commits = %v", ids)
	}
	deps := ids[1:]
	slices.Sort(deps)
	want := []string{f.a.ID, f.b.ID}
	slices.Sort(want)
	if !slices.Equal(deps, want) {
		t.Fatalf("dep commits = %v, want %v", deps, want)
	}
	wantEdges := []GraphEdge{{FromCommitID: f.c.ID, ToCommitID: f.b.ID}, {FromCommitID: f.b.ID, ToCommitID: f.a.ID}}
	if len(g.Edges) != 2 {
		t.Fatalf("edges = %+v", g.Edges)
	}
	for _, e := range wantEdges {
		if !slices.Contains(g.Edges, e) {
			t.Fatalf("edges %+v missing %+v", g.Edges, e)
		}
	}
	for _, c := range g.Commits {
		if len(c.B5Digest) != 64 || len(c.B4Digest) != 64 {
			t.Fatalf("commit %s digests not populated", c.ID)
		}
	}
}

func TestGetGraphDiamondDeduplicated(t *testing.T) {
	f := newFixture(t)
	for _, name := range []string{"base", "left", "right", "top"} {
		f.createModule(t, f.alice, "alice", name, storage.VisibilityPublic)
	}
	base := f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "base", protoFile("base/base.proto", "base"))}})[0]
	sides := f.upload(t, f.alice, UploadInput{
		Contents: []UploadContent{
			content("alice", "left", protoFile("left/left.proto", "left", "base/base.proto")),
			content("alice", "right", protoFile("right/right.proto", "right", "base/base.proto")),
		},
		DepCommitIDs: []string{base.ID},
	})
	top := f.upload(t, f.alice, UploadInput{
		Contents:     []UploadContent{content("alice", "top", protoFile("top/top.proto", "top", "left/left.proto", "right/right.proto"))},
		DepCommitIDs: []string{sides[0].ID, sides[1].ID, base.ID},
	})[0]

	// Request top and left (left is also a dep of top): each commit appears once.
	g, err := f.svc.GetGraph(anonCtx(), []ResourceRefInput{{ID: top.ID}, {Owner: "alice", Module: "left"}})
	if err != nil {
		t.Fatal(err)
	}
	ids := graphIDs(g)
	if len(ids) != 4 || ids[0] != top.ID || ids[1] != sides[0].ID {
		t.Fatalf("commits = %v", ids)
	}
	if len(g.Edges) != 4 {
		t.Fatalf("edges = %+v", g.Edges)
	}
	for _, e := range []GraphEdge{
		{FromCommitID: top.ID, ToCommitID: sides[0].ID},
		{FromCommitID: top.ID, ToCommitID: sides[1].ID},
		{FromCommitID: sides[0].ID, ToCommitID: base.ID},
		{FromCommitID: sides[1].ID, ToCommitID: base.ID},
	} {
		if !slices.Contains(g.Edges, e) {
			t.Fatalf("edges %+v missing %+v", g.Edges, e)
		}
	}
}

func TestGetGraphAuthz(t *testing.T) {
	f := newFixture(t)
	f.createModule(t, f.alice, "alice", "secret", storage.VisibilityPrivate)
	f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "secret", weatherProto)}})
	ref := []ResourceRefInput{{Owner: "alice", Module: "secret"}}
	_, err := f.svc.GetGraph(anonCtx(), ref)
	assertErrIs(t, err, storage.ErrNotFound)
	_, err = f.svc.GetGraph(ctxFor(f.bob), ref)
	assertErrIs(t, err, storage.ErrNotFound)
	if _, err := f.svc.GetGraph(ctxFor(f.alice), ref); err != nil {
		t.Fatal(err)
	}
	_, err = f.svc.GetGraph(anonCtx(), nil)
	assertErrIs(t, err, ErrInvalidArgument)
}

// TestGetGraphPrivateDepAuthz covers a public module depending on a private
// module: the private dep commit must not leak to callers who cannot read it.
func TestGetGraphPrivateDepAuthz(t *testing.T) {
	f := newFixture(t)
	f.createModule(t, f.alice, "alice", "secret", storage.VisibilityPrivate)
	f.createModule(t, f.alice, "alice", "open", storage.VisibilityPublic)
	secret := f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "secret", protoFile("secret/secret.proto", "secret"))}})[0]
	open := f.upload(t, f.alice, UploadInput{
		Contents:     []UploadContent{content("alice", "open", protoFile("open/open.proto", "open", "secret/secret.proto"))},
		DepCommitIDs: []string{secret.ID},
	})[0]

	for _, ref := range []ResourceRefInput{{Owner: "alice", Module: "open"}, {ID: open.ID}} {
		_, err := f.svc.GetGraph(anonCtx(), []ResourceRefInput{ref})
		assertErrIs(t, err, storage.ErrNotFound)
		_, err = f.svc.GetGraph(ctxFor(f.bob), []ResourceRefInput{ref})
		assertErrIs(t, err, storage.ErrNotFound)
		for _, u := range []storage.User{f.alice, f.admin} {
			g, err := f.svc.GetGraph(ctxFor(u), []ResourceRefInput{ref})
			if err != nil {
				t.Fatalf("%s: %v", u.Username, err)
			}
			if ids := graphIDs(g); !slices.Equal(ids, []string{open.ID, secret.ID}) {
				t.Fatalf("%s: commits = %v", u.Username, ids)
			}
			if want := []GraphEdge{{FromCommitID: open.ID, ToCommitID: secret.ID}}; !slices.Equal(g.Edges, want) {
				t.Fatalf("%s: edges = %+v, want %+v", u.Username, g.Edges, want)
			}
		}
	}
}
