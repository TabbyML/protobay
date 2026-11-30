package registry

import (
	"slices"
	"strings"
	"testing"

	"github.com/icycodes/protobuf-registry/internal/storage"
)

func commitIDs(commits []storage.Commit) []string {
	ids := make([]string, len(commits))
	for i, c := range commits {
		ids[i] = c.ID
	}
	return ids
}

// uploadVersions uploads n distinct commits to alice/weather and returns them oldest first.
func uploadVersions(t *testing.T, f *fixture, n int) []storage.Commit {
	t.Helper()
	var out []storage.Commit
	for i := range n {
		body := protoFile("acme/weather/v1/weather.proto", "acme.weather.v1")
		body.Content = append(body.Content, []byte(strings.Repeat("// v\n", i+1))...)
		out = append(out, f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "weather", body)}})[0])
	}
	return out
}

func TestGetCommits(t *testing.T) {
	f := newChainFixture(t)
	commits, err := f.svc.GetCommits(anonCtx(), []ResourceRefInput{{Owner: "alice", Module: "mod-c"}, {ID: f.a.ID}, {Owner: "alice", Module: "mod-b", LabelName: "main"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := commitIDs(commits); !slices.Equal(got, []string{f.c.ID, f.a.ID, f.b.ID}) {
		t.Fatalf("GetCommits = %v", got)
	}
	_, err = f.svc.GetCommits(anonCtx(), nil)
	assertErrIs(t, err, ErrInvalidArgument)
}

func TestListCommitsOrderPaginationAndIDQuery(t *testing.T) {
	f := newFixture(t)
	f.createModule(t, f.alice, "alice", "weather", storage.VisibilityPublic)
	versions := uploadVersions(t, f, 3)
	ids := commitIDs(versions)
	mod := ResourceRefInput{Owner: "alice", Module: "weather"}

	desc, next, err := f.svc.ListCommits(anonCtx(), ListCommitsInput{Resource: mod, Desc: true})
	if err != nil || next != "" {
		t.Fatalf("desc: %v, next %q", err, next)
	}
	wantDesc := slices.Clone(ids)
	slices.Reverse(wantDesc)
	if got := commitIDs(desc); !slices.Equal(got, wantDesc) {
		t.Fatalf("desc = %v, want %v", got, wantDesc)
	}

	page1, next, err := f.svc.ListCommits(anonCtx(), ListCommitsInput{Resource: mod, Page: storage.Page{Size: 2}})
	if err != nil || next == "" || !slices.Equal(commitIDs(page1), ids[:2]) {
		t.Fatalf("page1 = %v, next %q, %v", commitIDs(page1), next, err)
	}
	page2, next, err := f.svc.ListCommits(anonCtx(), ListCommitsInput{Resource: mod, Page: storage.Page{Size: 2, Token: next}})
	if err != nil || next != "" || !slices.Equal(commitIDs(page2), ids[2:]) {
		t.Fatalf("page2 = %v, next %q, %v", commitIDs(page2), next, err)
	}

	q, _, err := f.svc.ListCommits(anonCtx(), ListCommitsInput{Resource: mod, IDQuery: strings.ToUpper(dashed(ids[1])[:24])})
	if err != nil || !slices.Equal(commitIDs(q), ids[1:2]) {
		t.Fatalf("id_query = %v, %v", commitIDs(q), err)
	}

	// Label and commit refs list the single commit they point at.
	label, _, err := f.svc.ListCommits(anonCtx(), ListCommitsInput{Resource: ResourceRefInput{Owner: "alice", Module: "weather", LabelName: "main"}})
	if err != nil || !slices.Equal(commitIDs(label), ids[2:]) {
		t.Fatalf("label ref = %v, %v", commitIDs(label), err)
	}
	single, _, err := f.svc.ListCommits(anonCtx(), ListCommitsInput{Resource: ResourceRefInput{ID: ids[0]}})
	if err != nil || !slices.Equal(commitIDs(single), ids[:1]) {
		t.Fatalf("commit ref = %v, %v", commitIDs(single), err)
	}
	none, _, err := f.svc.ListCommits(anonCtx(), ListCommitsInput{Resource: ResourceRefInput{ID: ids[0]}, IDQuery: "zz"})
	if err != nil || len(none) != 0 {
		t.Fatalf("commit ref with id_query mismatch = %v, %v", commitIDs(none), err)
	}
	_, _, err = f.svc.ListCommits(anonCtx(), ListCommitsInput{Resource: mod, Page: storage.Page{Token: "%%"}})
	assertErrIs(t, err, ErrInvalidArgument)
}
