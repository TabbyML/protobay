package registry

import (
	"context"
	"strings"
	"testing"

	"github.com/TabbyML/protobay/internal/compiler"
	"github.com/TabbyML/protobay/internal/storage"
)

// TestPrivateModuleReadNoExistenceOracle verifies that when AllowAnonymousRead
// is enabled, unauthorized reads (anonymous or authenticated non-member) of a
// private module return the exact same storage.ErrNotFound error shape as a
// genuinely nonexistent module across every read endpoint, while authorized
// principals (owner, org member, org viewer, admin) still succeed.
func TestPrivateModuleReadNoExistenceOracle(t *testing.T) {
	f := newFixtureWithOptions(t, Options{
		PublicHost:         testPublicHost,
		AllowAnonymousRead: true,
		Compiler:           compiler.New(),
	})

	f.createOrg(t, f.alice, "acme")
	member := f.createUser(t, "carol", false)
	viewer := f.createUser(t, "dave", false)
	f.addMember(t, f.alice, "acme", member.Username, storage.OrgRoleMember)
	f.addMember(t, f.alice, "acme", viewer.Username, storage.OrgRoleViewer)

	privMod := f.createModule(t, f.alice, "acme", "secret", storage.VisibilityPrivate)
	privCommit := f.upload(t, f.alice, UploadInput{
		Contents: []UploadContent{content("acme", "secret", weatherProto)},
	})[0]
	privLabel, err := f.meta.GetLabelByName(context.Background(), privMod.ID, "main")
	if err != nil {
		t.Fatalf("GetLabelByName: %v", err)
	}
	missingID := storage.NewID()

	normalize := func(err error, token string) string {
		if err == nil {
			return "<nil>"
		}
		return strings.ReplaceAll(err.Error(), token, "<REF>")
	}

	type readProbe struct {
		name      string
		privToken string
		missToken string
		callPriv  func(context.Context) error
		callMiss  func(context.Context) error
	}

	probes := []readProbe{
		{
			name:      "GetModules/name",
			privToken: "secret",
			missToken: "missing",
			callPriv: func(ctx context.Context) error {
				_, err := f.svc.GetModules(ctx, []ModuleRefInput{{Owner: "acme", Module: "secret"}})
				return err
			},
			callMiss: func(ctx context.Context) error {
				_, err := f.svc.GetModules(ctx, []ModuleRefInput{{Owner: "acme", Module: "missing"}})
				return err
			},
		},
		{
			name:      "GetModules/id",
			privToken: privMod.ID,
			missToken: missingID,
			callPriv: func(ctx context.Context) error {
				_, err := f.svc.GetModules(ctx, []ModuleRefInput{{ID: privMod.ID}})
				return err
			},
			callMiss: func(ctx context.Context) error {
				_, err := f.svc.GetModules(ctx, []ModuleRefInput{{ID: missingID}})
				return err
			},
		},
		{
			name:      "GetCommits/name",
			privToken: "secret",
			missToken: "missing",
			callPriv: func(ctx context.Context) error {
				_, err := f.svc.GetCommits(ctx, []ResourceRefInput{{Owner: "acme", Module: "secret"}})
				return err
			},
			callMiss: func(ctx context.Context) error {
				_, err := f.svc.GetCommits(ctx, []ResourceRefInput{{Owner: "acme", Module: "missing"}})
				return err
			},
		},
		{
			name:      "GetCommits/id",
			privToken: privCommit.ID,
			missToken: missingID,
			callPriv: func(ctx context.Context) error {
				_, err := f.svc.GetCommits(ctx, []ResourceRefInput{{ID: privCommit.ID}})
				return err
			},
			callMiss: func(ctx context.Context) error {
				_, err := f.svc.GetCommits(ctx, []ResourceRefInput{{ID: missingID}})
				return err
			},
		},
		{
			name:      "ListCommits/name",
			privToken: "secret",
			missToken: "missing",
			callPriv: func(ctx context.Context) error {
				_, _, err := f.svc.ListCommits(ctx, ListCommitsInput{Resource: ResourceRefInput{Owner: "acme", Module: "secret"}})
				return err
			},
			callMiss: func(ctx context.Context) error {
				_, _, err := f.svc.ListCommits(ctx, ListCommitsInput{Resource: ResourceRefInput{Owner: "acme", Module: "missing"}})
				return err
			},
		},
		{
			name:      "GetLabels/name",
			privToken: "secret",
			missToken: "missing",
			callPriv: func(ctx context.Context) error {
				_, err := f.svc.GetLabels(ctx, []ModuleLabelRefInput{{Owner: "acme", Module: "secret", Label: "main"}})
				return err
			},
			callMiss: func(ctx context.Context) error {
				_, err := f.svc.GetLabels(ctx, []ModuleLabelRefInput{{Owner: "acme", Module: "missing", Label: "main"}})
				return err
			},
		},
		{
			name:      "GetLabels/id",
			privToken: privLabel.ID,
			missToken: missingID,
			callPriv: func(ctx context.Context) error {
				_, err := f.svc.GetLabels(ctx, []ModuleLabelRefInput{{ID: privLabel.ID}})
				return err
			},
			callMiss: func(ctx context.Context) error {
				_, err := f.svc.GetLabels(ctx, []ModuleLabelRefInput{{ID: missingID}})
				return err
			},
		},
		{
			name:      "ListLabels/name",
			privToken: "secret",
			missToken: "missing",
			callPriv: func(ctx context.Context) error {
				_, _, err := f.svc.ListLabels(ctx, ListLabelsInput{Resource: ResourceRefInput{Owner: "acme", Module: "secret"}})
				return err
			},
			callMiss: func(ctx context.Context) error {
				_, _, err := f.svc.ListLabels(ctx, ListLabelsInput{Resource: ResourceRefInput{Owner: "acme", Module: "missing"}})
				return err
			},
		},
		{
			name:      "ListLabelHistory/name",
			privToken: "secret",
			missToken: "missing",
			callPriv: func(ctx context.Context) error {
				_, _, err := f.svc.ListLabelHistory(ctx, ListLabelHistoryInput{Label: ModuleLabelRefInput{Owner: "acme", Module: "secret", Label: "main"}})
				return err
			},
			callMiss: func(ctx context.Context) error {
				_, _, err := f.svc.ListLabelHistory(ctx, ListLabelHistoryInput{Label: ModuleLabelRefInput{Owner: "acme", Module: "missing", Label: "main"}})
				return err
			},
		},
		{
			name:      "Download/name",
			privToken: "secret",
			missToken: "missing",
			callPriv: func(ctx context.Context) error {
				_, err := f.svc.Download(ctx, []DownloadInput{{Resource: ResourceRefInput{Owner: "acme", Module: "secret"}}})
				return err
			},
			callMiss: func(ctx context.Context) error {
				_, err := f.svc.Download(ctx, []DownloadInput{{Resource: ResourceRefInput{Owner: "acme", Module: "missing"}}})
				return err
			},
		},
		{
			name:      "GetGraph/name",
			privToken: "secret",
			missToken: "missing",
			callPriv: func(ctx context.Context) error {
				_, err := f.svc.GetGraph(ctx, []ResourceRefInput{{Owner: "acme", Module: "secret"}})
				return err
			},
			callMiss: func(ctx context.Context) error {
				_, err := f.svc.GetGraph(ctx, []ResourceRefInput{{Owner: "acme", Module: "missing"}})
				return err
			},
		},
		{
			name:      "GetResources/name",
			privToken: "secret",
			missToken: "missing",
			callPriv: func(ctx context.Context) error {
				_, err := f.svc.GetResources(ctx, []ResourceRefInput{{Owner: "acme", Module: "secret", LabelName: "main"}})
				return err
			},
			callMiss: func(ctx context.Context) error {
				_, err := f.svc.GetResources(ctx, []ResourceRefInput{{Owner: "acme", Module: "missing", LabelName: "main"}})
				return err
			},
		},
		{
			name:      "GetResources/commitID",
			privToken: privCommit.ID,
			missToken: missingID,
			callPriv: func(ctx context.Context) error {
				_, err := f.svc.GetResources(ctx, []ResourceRefInput{{ID: privCommit.ID}})
				return err
			},
			callMiss: func(ctx context.Context) error {
				_, err := f.svc.GetResources(ctx, []ResourceRefInput{{ID: missingID}})
				return err
			},
		},
		{
			name:      "GetResources/labelID",
			privToken: privLabel.ID,
			missToken: missingID,
			callPriv: func(ctx context.Context) error {
				_, err := f.svc.GetResources(ctx, []ResourceRefInput{{ID: privLabel.ID}})
				return err
			},
			callMiss: func(ctx context.Context) error {
				_, err := f.svc.GetResources(ctx, []ResourceRefInput{{ID: missingID}})
				return err
			},
		},
		{
			name:      "GetResources/moduleID",
			privToken: privMod.ID,
			missToken: missingID,
			callPriv: func(ctx context.Context) error {
				_, err := f.svc.GetResources(ctx, []ResourceRefInput{{ID: privMod.ID}})
				return err
			},
			callMiss: func(ctx context.Context) error {
				_, err := f.svc.GetResources(ctx, []ResourceRefInput{{ID: missingID}})
				return err
			},
		},
		{
			name:      "GetFileDescriptorSet/name",
			privToken: "secret",
			missToken: "missing",
			callPriv: func(ctx context.Context) error {
				_, _, err := f.svc.GetFileDescriptorSet(ctx, FDSResourceRef{Owner: "acme", Module: "secret"}, compiler.FDSOptions{})
				return err
			},
			callMiss: func(ctx context.Context) error {
				_, _, err := f.svc.GetFileDescriptorSet(ctx, FDSResourceRef{Owner: "acme", Module: "missing"}, compiler.FDSOptions{})
				return err
			},
		},
		{
			name:      "GetFileDescriptorSet/commitID",
			privToken: privCommit.ID,
			missToken: missingID,
			callPriv: func(ctx context.Context) error {
				_, _, err := f.svc.GetFileDescriptorSet(ctx, FDSResourceRef{ID: privCommit.ID}, compiler.FDSOptions{})
				return err
			},
			callMiss: func(ctx context.Context) error {
				_, _, err := f.svc.GetFileDescriptorSet(ctx, FDSResourceRef{ID: missingID}, compiler.FDSOptions{})
				return err
			},
		},
		{
			name:      "GetFileDescriptorSet/labelID",
			privToken: privLabel.ID,
			missToken: missingID,
			callPriv: func(ctx context.Context) error {
				_, _, err := f.svc.GetFileDescriptorSet(ctx, FDSResourceRef{ID: privLabel.ID}, compiler.FDSOptions{})
				return err
			},
			callMiss: func(ctx context.Context) error {
				_, _, err := f.svc.GetFileDescriptorSet(ctx, FDSResourceRef{ID: missingID}, compiler.FDSOptions{})
				return err
			},
		},
		{
			name:      "GetFileDescriptorSet/moduleID",
			privToken: privMod.ID,
			missToken: missingID,
			callPriv: func(ctx context.Context) error {
				_, _, err := f.svc.GetFileDescriptorSet(ctx, FDSResourceRef{ID: privMod.ID}, compiler.FDSOptions{})
				return err
			},
			callMiss: func(ctx context.Context) error {
				_, _, err := f.svc.GetFileDescriptorSet(ctx, FDSResourceRef{ID: missingID}, compiler.FDSOptions{})
				return err
			},
		},
	}

	for _, p := range probes {
		t.Run(p.name, func(t *testing.T) {
			anonPrivErr := p.callPriv(anonCtx())
			anonMissErr := p.callMiss(anonCtx())
			assertErrIs(t, anonPrivErr, storage.ErrNotFound)
			assertErrIs(t, anonMissErr, storage.ErrNotFound)
			if got, want := normalize(anonPrivErr, p.privToken), normalize(anonMissErr, p.missToken); got != want {
				t.Fatalf("anonymous error shape differs:\nprivate: %q\nmissing: %q", anonPrivErr.Error(), anonMissErr.Error())
			}

			bobPrivErr := p.callPriv(ctxFor(f.bob))
			bobMissErr := p.callMiss(ctxFor(f.bob))
			assertErrIs(t, bobPrivErr, storage.ErrNotFound)
			assertErrIs(t, bobMissErr, storage.ErrNotFound)
			if got, want := normalize(bobPrivErr, p.privToken), normalize(bobMissErr, p.missToken); got != want {
				t.Fatalf("non-member error shape differs:\nprivate: %q\nmissing: %q", bobPrivErr.Error(), bobMissErr.Error())
			}

			for _, authz := range []struct {
				role string
				user storage.User
			}{
				{"org-owner", f.alice},
				{"org-member", member},
				{"org-viewer", viewer},
				{"admin", f.admin},
			} {
				if err := p.callPriv(ctxFor(authz.user)); err != nil {
					t.Fatalf("%s read failed: %v", authz.role, err)
				}
			}
		})
	}
}

// TestAnonymousReadDisabledAllReadEndpoints verifies that when AllowAnonymousRead
// is false, unauthenticated callers receive ErrUnauthenticated on every read
// endpoint (for public, private, and missing modules alike), while authenticated
// non-members still receive storage.ErrNotFound for private modules.
func TestAnonymousReadDisabledAllReadEndpoints(t *testing.T) {
	f := newFixtureWithOptions(t, Options{
		PublicHost:         testPublicHost,
		AllowAnonymousRead: false,
		Compiler:           compiler.New(),
	})

	f.createModule(t, f.alice, "alice", "open", storage.VisibilityPublic)
	f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "open", weatherProto)}})

	f.createModule(t, f.alice, "alice", "secret", storage.VisibilityPrivate)
	f.upload(t, f.alice, UploadInput{Contents: []UploadContent{content("alice", "secret", weatherProto)}})

	calls := []struct {
		name string
		call func(ctx context.Context, mod string) error
	}{
		{"GetModules", func(ctx context.Context, mod string) error {
			_, err := f.svc.GetModules(ctx, []ModuleRefInput{{Owner: "alice", Module: mod}})
			return err
		}},
		{"GetCommits", func(ctx context.Context, mod string) error {
			_, err := f.svc.GetCommits(ctx, []ResourceRefInput{{Owner: "alice", Module: mod}})
			return err
		}},
		{"ListCommits", func(ctx context.Context, mod string) error {
			_, _, err := f.svc.ListCommits(ctx, ListCommitsInput{Resource: ResourceRefInput{Owner: "alice", Module: mod}})
			return err
		}},
		{"GetLabels", func(ctx context.Context, mod string) error {
			_, err := f.svc.GetLabels(ctx, []ModuleLabelRefInput{{Owner: "alice", Module: mod, Label: "main"}})
			return err
		}},
		{"ListLabels", func(ctx context.Context, mod string) error {
			_, _, err := f.svc.ListLabels(ctx, ListLabelsInput{Resource: ResourceRefInput{Owner: "alice", Module: mod}})
			return err
		}},
		{"ListLabelHistory", func(ctx context.Context, mod string) error {
			_, _, err := f.svc.ListLabelHistory(ctx, ListLabelHistoryInput{Label: ModuleLabelRefInput{Owner: "alice", Module: mod, Label: "main"}})
			return err
		}},
		{"Download", func(ctx context.Context, mod string) error {
			_, err := f.svc.Download(ctx, []DownloadInput{{Resource: ResourceRefInput{Owner: "alice", Module: mod}}})
			return err
		}},
		{"GetGraph", func(ctx context.Context, mod string) error {
			_, err := f.svc.GetGraph(ctx, []ResourceRefInput{{Owner: "alice", Module: mod}})
			return err
		}},
		{"GetResources", func(ctx context.Context, mod string) error {
			_, err := f.svc.GetResources(ctx, []ResourceRefInput{{Owner: "alice", Module: mod}})
			return err
		}},
		{"GetFileDescriptorSet", func(ctx context.Context, mod string) error {
			_, _, err := f.svc.GetFileDescriptorSet(ctx, FDSResourceRef{Owner: "alice", Module: mod}, compiler.FDSOptions{})
			return err
		}},
	}

	for _, tc := range calls {
		t.Run(tc.name, func(t *testing.T) {
			for _, mod := range []string{"open", "secret", "nonexistent"} {
				assertErrIs(t, tc.call(anonCtx(), mod), ErrUnauthenticated)
			}
			if err := tc.call(ctxFor(f.bob), "open"); err != nil {
				t.Fatalf("bob read public: %v", err)
			}
			assertErrIs(t, tc.call(ctxFor(f.bob), "secret"), storage.ErrNotFound)
			if err := tc.call(ctxFor(f.alice), "secret"); err != nil {
				t.Fatalf("alice read private: %v", err)
			}
		})
	}
}
