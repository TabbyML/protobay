package connectapi

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"buf.build/gen/go/bufbuild/buf/connectrpc/go/buf/alpha/registry/v1alpha1/registryv1alpha1connect"
	registryv1alpha1 "buf.build/gen/go/bufbuild/buf/protocolbuffers/go/buf/alpha/registry/v1alpha1"
	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1beta1/modulev1beta1connect"
	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/owner/v1/ownerv1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	modulev1beta1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1beta1"
	ownerv1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/owner/v1"
	"connectrpc.com/connect"
	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/compiler"
	"github.com/TabbyML/protobay/internal/registry"
	"github.com/TabbyML/protobay/internal/storage"
	"github.com/TabbyML/protobay/internal/storage/blobfs"
	"github.com/TabbyML/protobay/internal/storage/sqlite"
)

type oracleFixture struct {
	url       string
	client    *http.Client
	alice     string // org owner
	bob       string // authenticated non-member
	carol     string // org member
	dave      string // org viewer
	admin     string // site admin
	meta      *sqlite.Store
	privMod   *modulev1.Module
	privComm  *modulev1.Commit
	privLabel *modulev1.Label
	pubMod    *modulev1.Module
}

func newOracleFixture(t *testing.T, allowAnonymousRead bool) *oracleFixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	meta, err := sqlite.Open(ctx, filepath.Join(dir, "protobay.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = meta.Close() })
	blobs, err := blobfs.New(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatalf("blobfs.New: %v", err)
	}
	for _, name := range []string{"alice", "bob", "carol", "dave"} {
		if _, err := auth.CreateUser(ctx, meta, name, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := auth.EnsureAdmin(ctx, meta, "admin"); err != nil {
		t.Fatal(err)
	}
	makeTok := func(user string) string {
		tok, _, err := auth.CreateToken(ctx, meta, user, "test", 0)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	f := &oracleFixture{
		alice: makeTok("alice"),
		bob:   makeTok("bob"),
		carol: makeTok("carol"),
		dave:  makeTok("dave"),
		admin: testAdminToken,
		meta:  meta,
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	interceptor := auth.NewInterceptor(meta, auth.Config{AdminToken: testAdminToken, AdminUsername: "admin", Logger: logger})
	reg := registry.New(meta, blobs, registry.Options{
		PublicHost:         "bsr.example.com",
		AllowAnonymousRead: allowAnonymousRead,
		Compiler:           compiler.New(),
	})
	mux := http.NewServeMux()
	Register(mux, Dependencies{Meta: meta, Registry: reg, Logger: logger}, connect.WithInterceptors(interceptor))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	f.url = srv.URL
	f.client = srv.Client()

	orgs := ownerv1connect.NewOrganizationServiceClient(f.client, f.url)
	modules := modulev1connect.NewModuleServiceClient(f.client, f.url)
	uploads := modulev1connect.NewUploadServiceClient(f.client, f.url)
	labels := modulev1connect.NewLabelServiceClient(f.client, f.url)

	if _, err := orgs.CreateOrganizations(ctx, withToken(&ownerv1.CreateOrganizationsRequest{
		Values: []*ownerv1.CreateOrganizationsRequest_Value{{Name: "acme"}},
	}, f.alice)); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.AdminPutOrgMember(ctx, meta, "acme", "carol", storage.OrgRoleMember); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.AdminPutOrgMember(ctx, meta, "acme", "dave", storage.OrgRoleViewer); err != nil {
		t.Fatal(err)
	}

	created, err := modules.CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{
		Values: []*modulev1.CreateModulesRequest_Value{
			{OwnerRef: ownerNameRef("acme"), Name: "secret", Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PRIVATE},
			{OwnerRef: ownerNameRef("acme"), Name: "open", Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC},
		},
	}, f.alice))
	if err != nil {
		t.Fatal(err)
	}
	f.privMod = created.Msg.GetModules()[0]
	f.pubMod = created.Msg.GetModules()[1]

	up, err := uploads.Upload(ctx, withToken(&modulev1.UploadRequest{
		Contents: []*modulev1.UploadRequest_Content{
			{
				ModuleRef: moduleNameRef("acme", "secret"),
				Files: []*modulev1.File{
					{Path: "acme/secret/v1/secret.proto", Content: []byte("syntax = \"proto3\";\npackage acme.secret.v1;\nmessage Secret { string v = 1; }\n")},
				},
			},
			{
				ModuleRef: moduleNameRef("acme", "open"),
				Files: []*modulev1.File{
					{Path: "acme/open/v1/open.proto", Content: []byte("syntax = \"proto3\";\npackage acme.open.v1;\nmessage Open { string v = 1; }\n")},
				},
			},
		},
	}, f.alice))
	if err != nil {
		t.Fatal(err)
	}
	f.privComm = up.Msg.GetCommits()[0]

	gl, err := labels.GetLabels(ctx, withToken(&modulev1.GetLabelsRequest{
		LabelRefs: []*modulev1.LabelRef{labelNameRef("acme", "secret", "main")},
	}, f.alice))
	if err != nil {
		t.Fatal(err)
	}
	f.privLabel = gl.Msg.GetLabels()[0]
	return f
}

func TestConnectAPIPrivateModuleNoExistenceOracle(t *testing.T) {
	ctx := context.Background()
	f := newOracleFixture(t, true)

	v1Mods := modulev1connect.NewModuleServiceClient(f.client, f.url)
	v1Commits := modulev1connect.NewCommitServiceClient(f.client, f.url)
	v1Labels := modulev1connect.NewLabelServiceClient(f.client, f.url)
	v1Downloads := modulev1connect.NewDownloadServiceClient(f.client, f.url)
	v1Graphs := modulev1connect.NewGraphServiceClient(f.client, f.url)
	v1Resources := modulev1connect.NewResourceServiceClient(f.client, f.url)
	v1FDS := modulev1connect.NewFileDescriptorSetServiceClient(f.client, f.url)

	b1Mods := modulev1beta1connect.NewModuleServiceClient(f.client, f.url)
	b1Commits := modulev1beta1connect.NewCommitServiceClient(f.client, f.url)
	b1Labels := modulev1beta1connect.NewLabelServiceClient(f.client, f.url)
	b1Downloads := modulev1beta1connect.NewDownloadServiceClient(f.client, f.url)
	b1Graphs := modulev1beta1connect.NewGraphServiceClient(f.client, f.url)
	b1Resources := modulev1beta1connect.NewResourceServiceClient(f.client, f.url)

	missingID := storage.NewID()
	normalize := func(err error, token string) string {
		if err == nil {
			return "<nil>"
		}
		return strings.ReplaceAll(err.Error(), token, "<REF>")
	}

	type rpcProbe struct {
		name      string
		privToken string
		missToken string
		callPriv  func(token string) error
		callMiss  func(token string) error
	}

	probes := []rpcProbe{
		{
			name:      "v1/GetModules/name",
			privToken: "secret",
			missToken: "nonexistent",
			callPriv: func(tok string) error {
				_, err := v1Mods.GetModules(ctx, withToken(&modulev1.GetModulesRequest{ModuleRefs: []*modulev1.ModuleRef{moduleNameRef("acme", "secret")}}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := v1Mods.GetModules(ctx, withToken(&modulev1.GetModulesRequest{ModuleRefs: []*modulev1.ModuleRef{moduleNameRef("acme", "nonexistent")}}, tok))
				return err
			},
		},
		{
			name:      "v1/GetModules/id",
			privToken: f.privMod.GetId(),
			missToken: missingID,
			callPriv: func(tok string) error {
				_, err := v1Mods.GetModules(ctx, withToken(&modulev1.GetModulesRequest{ModuleRefs: []*modulev1.ModuleRef{{Value: &modulev1.ModuleRef_Id{Id: f.privMod.GetId()}}}}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := v1Mods.GetModules(ctx, withToken(&modulev1.GetModulesRequest{ModuleRefs: []*modulev1.ModuleRef{{Value: &modulev1.ModuleRef_Id{Id: missingID}}}}, tok))
				return err
			},
		},
		{
			name:      "v1beta1/GetModules/name",
			privToken: "secret",
			missToken: "nonexistent",
			callPriv: func(tok string) error {
				_, err := b1Mods.GetModules(ctx, withToken(&modulev1beta1.GetModulesRequest{ModuleRefs: []*modulev1beta1.ModuleRef{v1beta1ModuleNameRef("acme", "secret")}}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := b1Mods.GetModules(ctx, withToken(&modulev1beta1.GetModulesRequest{ModuleRefs: []*modulev1beta1.ModuleRef{v1beta1ModuleNameRef("acme", "nonexistent")}}, tok))
				return err
			},
		},
		{
			name:      "v1/GetCommits/name",
			privToken: "secret",
			missToken: "nonexistent",
			callPriv: func(tok string) error {
				_, err := v1Commits.GetCommits(ctx, withToken(&modulev1.GetCommitsRequest{ResourceRefs: []*modulev1.ResourceRef{resourceNameRef("acme", "secret", "", false)}}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := v1Commits.GetCommits(ctx, withToken(&modulev1.GetCommitsRequest{ResourceRefs: []*modulev1.ResourceRef{resourceNameRef("acme", "nonexistent", "", false)}}, tok))
				return err
			},
		},
		{
			name:      "v1/GetCommits/id",
			privToken: f.privComm.GetId(),
			missToken: missingID,
			callPriv: func(tok string) error {
				_, err := v1Commits.GetCommits(ctx, withToken(&modulev1.GetCommitsRequest{ResourceRefs: []*modulev1.ResourceRef{resourceIDRef(f.privComm.GetId())}}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := v1Commits.GetCommits(ctx, withToken(&modulev1.GetCommitsRequest{ResourceRefs: []*modulev1.ResourceRef{resourceIDRef(missingID)}}, tok))
				return err
			},
		},
		{
			name:      "v1/ListCommits/name",
			privToken: "secret",
			missToken: "nonexistent",
			callPriv: func(tok string) error {
				_, err := v1Commits.ListCommits(ctx, withToken(&modulev1.ListCommitsRequest{ResourceRef: resourceNameRef("acme", "secret", "", false)}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := v1Commits.ListCommits(ctx, withToken(&modulev1.ListCommitsRequest{ResourceRef: resourceNameRef("acme", "nonexistent", "", false)}, tok))
				return err
			},
		},
		{
			name:      "v1beta1/GetCommits/name",
			privToken: "secret",
			missToken: "nonexistent",
			callPriv: func(tok string) error {
				_, err := b1Commits.GetCommits(ctx, withToken(&modulev1beta1.GetCommitsRequest{ResourceRefs: []*modulev1beta1.ResourceRef{v1beta1ResourceNameRef("acme", "secret", "", false)}}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := b1Commits.GetCommits(ctx, withToken(&modulev1beta1.GetCommitsRequest{ResourceRefs: []*modulev1beta1.ResourceRef{v1beta1ResourceNameRef("acme", "nonexistent", "", false)}}, tok))
				return err
			},
		},
		{
			name:      "v1beta1/ListCommits/name",
			privToken: "secret",
			missToken: "nonexistent",
			callPriv: func(tok string) error {
				_, err := b1Commits.ListCommits(ctx, withToken(&modulev1beta1.ListCommitsRequest{ResourceRef: v1beta1ResourceNameRef("acme", "secret", "", false)}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := b1Commits.ListCommits(ctx, withToken(&modulev1beta1.ListCommitsRequest{ResourceRef: v1beta1ResourceNameRef("acme", "nonexistent", "", false)}, tok))
				return err
			},
		},
		{
			name:      "v1/GetLabels/name",
			privToken: "secret",
			missToken: "nonexistent",
			callPriv: func(tok string) error {
				_, err := v1Labels.GetLabels(ctx, withToken(&modulev1.GetLabelsRequest{LabelRefs: []*modulev1.LabelRef{labelNameRef("acme", "secret", "main")}}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := v1Labels.GetLabels(ctx, withToken(&modulev1.GetLabelsRequest{LabelRefs: []*modulev1.LabelRef{labelNameRef("acme", "nonexistent", "main")}}, tok))
				return err
			},
		},
		{
			name:      "v1/GetLabels/id",
			privToken: f.privLabel.GetId(),
			missToken: missingID,
			callPriv: func(tok string) error {
				_, err := v1Labels.GetLabels(ctx, withToken(&modulev1.GetLabelsRequest{LabelRefs: []*modulev1.LabelRef{{Value: &modulev1.LabelRef_Id{Id: f.privLabel.GetId()}}}}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := v1Labels.GetLabels(ctx, withToken(&modulev1.GetLabelsRequest{LabelRefs: []*modulev1.LabelRef{{Value: &modulev1.LabelRef_Id{Id: missingID}}}}, tok))
				return err
			},
		},
		{
			name:      "v1/ListLabels/name",
			privToken: "secret",
			missToken: "nonexistent",
			callPriv: func(tok string) error {
				_, err := v1Labels.ListLabels(ctx, withToken(&modulev1.ListLabelsRequest{ResourceRef: resourceNameRef("acme", "secret", "", false)}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := v1Labels.ListLabels(ctx, withToken(&modulev1.ListLabelsRequest{ResourceRef: resourceNameRef("acme", "nonexistent", "", false)}, tok))
				return err
			},
		},
		{
			name:      "v1/ListLabelHistory/name",
			privToken: "secret",
			missToken: "nonexistent",
			callPriv: func(tok string) error {
				_, err := v1Labels.ListLabelHistory(ctx, withToken(&modulev1.ListLabelHistoryRequest{LabelRef: labelNameRef("acme", "secret", "main")}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := v1Labels.ListLabelHistory(ctx, withToken(&modulev1.ListLabelHistoryRequest{LabelRef: labelNameRef("acme", "nonexistent", "main")}, tok))
				return err
			},
		},
		{
			name:      "v1beta1/GetLabels/name",
			privToken: "secret",
			missToken: "nonexistent",
			callPriv: func(tok string) error {
				_, err := b1Labels.GetLabels(ctx, withToken(&modulev1beta1.GetLabelsRequest{LabelRefs: []*modulev1beta1.LabelRef{v1beta1LabelNameRef("acme", "secret", "main")}}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := b1Labels.GetLabels(ctx, withToken(&modulev1beta1.GetLabelsRequest{LabelRefs: []*modulev1beta1.LabelRef{v1beta1LabelNameRef("acme", "nonexistent", "main")}}, tok))
				return err
			},
		},
		{
			name:      "v1beta1/ListLabels/name",
			privToken: "secret",
			missToken: "nonexistent",
			callPriv: func(tok string) error {
				_, err := b1Labels.ListLabels(ctx, withToken(&modulev1beta1.ListLabelsRequest{ResourceRef: v1beta1ResourceNameRef("acme", "secret", "", false)}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := b1Labels.ListLabels(ctx, withToken(&modulev1beta1.ListLabelsRequest{ResourceRef: v1beta1ResourceNameRef("acme", "nonexistent", "", false)}, tok))
				return err
			},
		},
		{
			name:      "v1beta1/ListLabelHistory/name",
			privToken: "secret",
			missToken: "nonexistent",
			callPriv: func(tok string) error {
				_, err := b1Labels.ListLabelHistory(ctx, withToken(&modulev1beta1.ListLabelHistoryRequest{LabelRef: v1beta1LabelNameRef("acme", "secret", "main")}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := b1Labels.ListLabelHistory(ctx, withToken(&modulev1beta1.ListLabelHistoryRequest{LabelRef: v1beta1LabelNameRef("acme", "nonexistent", "main")}, tok))
				return err
			},
		},
		{
			name:      "v1/Download/name",
			privToken: "secret",
			missToken: "nonexistent",
			callPriv: func(tok string) error {
				_, err := v1Downloads.Download(ctx, withToken(&modulev1.DownloadRequest{Values: []*modulev1.DownloadRequest_Value{{ResourceRef: resourceNameRef("acme", "secret", "", false)}}}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := v1Downloads.Download(ctx, withToken(&modulev1.DownloadRequest{Values: []*modulev1.DownloadRequest_Value{{ResourceRef: resourceNameRef("acme", "nonexistent", "", false)}}}, tok))
				return err
			},
		},
		{
			name:      "v1beta1/Download/name",
			privToken: "secret",
			missToken: "nonexistent",
			callPriv: func(tok string) error {
				_, err := b1Downloads.Download(ctx, withToken(&modulev1beta1.DownloadRequest{Values: []*modulev1beta1.DownloadRequest_Value{{ResourceRef: v1beta1ResourceNameRef("acme", "secret", "", false)}}}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := b1Downloads.Download(ctx, withToken(&modulev1beta1.DownloadRequest{Values: []*modulev1beta1.DownloadRequest_Value{{ResourceRef: v1beta1ResourceNameRef("acme", "nonexistent", "", false)}}}, tok))
				return err
			},
		},
		{
			name:      "v1/GetGraph/name",
			privToken: "secret",
			missToken: "nonexistent",
			callPriv: func(tok string) error {
				_, err := v1Graphs.GetGraph(ctx, withToken(&modulev1.GetGraphRequest{ResourceRefs: []*modulev1.ResourceRef{resourceNameRef("acme", "secret", "", false)}}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := v1Graphs.GetGraph(ctx, withToken(&modulev1.GetGraphRequest{ResourceRefs: []*modulev1.ResourceRef{resourceNameRef("acme", "nonexistent", "", false)}}, tok))
				return err
			},
		},
		{
			name:      "v1beta1/GetGraph/name",
			privToken: "secret",
			missToken: "nonexistent",
			callPriv: func(tok string) error {
				_, err := b1Graphs.GetGraph(ctx, withToken(&modulev1beta1.GetGraphRequest{ResourceRefs: []*modulev1beta1.GetGraphRequest_ResourceRef{{ResourceRef: v1beta1ResourceNameRef("acme", "secret", "", false), Registry: "bsr.example.com"}}}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := b1Graphs.GetGraph(ctx, withToken(&modulev1beta1.GetGraphRequest{ResourceRefs: []*modulev1beta1.GetGraphRequest_ResourceRef{{ResourceRef: v1beta1ResourceNameRef("acme", "nonexistent", "", false), Registry: "bsr.example.com"}}}, tok))
				return err
			},
		},
		{
			name:      "v1/GetResources/name",
			privToken: "secret",
			missToken: "nonexistent",
			callPriv: func(tok string) error {
				_, err := v1Resources.GetResources(ctx, withToken(&modulev1.GetResourcesRequest{ResourceRefs: []*modulev1.ResourceRef{resourceNameRef("acme", "secret", "main", true)}}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := v1Resources.GetResources(ctx, withToken(&modulev1.GetResourcesRequest{ResourceRefs: []*modulev1.ResourceRef{resourceNameRef("acme", "nonexistent", "main", true)}}, tok))
				return err
			},
		},
		{
			name:      "v1/GetResources/id",
			privToken: f.privComm.GetId(),
			missToken: missingID,
			callPriv: func(tok string) error {
				_, err := v1Resources.GetResources(ctx, withToken(&modulev1.GetResourcesRequest{ResourceRefs: []*modulev1.ResourceRef{resourceIDRef(f.privComm.GetId())}}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := v1Resources.GetResources(ctx, withToken(&modulev1.GetResourcesRequest{ResourceRefs: []*modulev1.ResourceRef{resourceIDRef(missingID)}}, tok))
				return err
			},
		},
		{
			name:      "v1beta1/GetResources/name",
			privToken: "secret",
			missToken: "nonexistent",
			callPriv: func(tok string) error {
				_, err := b1Resources.GetResources(ctx, withToken(&modulev1beta1.GetResourcesRequest{ResourceRefs: []*modulev1beta1.ResourceRef{v1beta1ResourceNameRef("acme", "secret", "", false)}}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := b1Resources.GetResources(ctx, withToken(&modulev1beta1.GetResourcesRequest{ResourceRefs: []*modulev1beta1.ResourceRef{v1beta1ResourceNameRef("acme", "nonexistent", "", false)}}, tok))
				return err
			},
		},
		{
			name:      "v1/GetFileDescriptorSet/name",
			privToken: "secret",
			missToken: "nonexistent",
			callPriv: func(tok string) error {
				_, err := v1FDS.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{ResourceRef: resourceNameRef("acme", "secret", "", false)}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := v1FDS.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{ResourceRef: resourceNameRef("acme", "nonexistent", "", false)}, tok))
				return err
			},
		},
		{
			name:      "v1/GetFileDescriptorSet/commitID",
			privToken: f.privComm.GetId(),
			missToken: missingID,
			callPriv: func(tok string) error {
				_, err := v1FDS.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{ResourceRef: resourceIDRef(f.privComm.GetId())}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := v1FDS.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{ResourceRef: resourceIDRef(missingID)}, tok))
				return err
			},
		},
		{
			name:      "v1/GetFileDescriptorSet/labelID",
			privToken: f.privLabel.GetId(),
			missToken: missingID,
			callPriv: func(tok string) error {
				_, err := v1FDS.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{ResourceRef: resourceIDRef(f.privLabel.GetId())}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := v1FDS.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{ResourceRef: resourceIDRef(missingID)}, tok))
				return err
			},
		},
		{
			name:      "v1/GetFileDescriptorSet/moduleID",
			privToken: f.privMod.GetId(),
			missToken: missingID,
			callPriv: func(tok string) error {
				_, err := v1FDS.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{ResourceRef: resourceIDRef(f.privMod.GetId())}, tok))
				return err
			},
			callMiss: func(tok string) error {
				_, err := v1FDS.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{ResourceRef: resourceIDRef(missingID)}, tok))
				return err
			},
		},
	}

	for _, p := range probes {
		t.Run(p.name, func(t *testing.T) {
			anonPrivErr := p.callPriv("")
			anonMissErr := p.callMiss("")
			wantCode(t, anonPrivErr, connect.CodeNotFound)
			wantCode(t, anonMissErr, connect.CodeNotFound)
			if got, want := normalize(anonPrivErr, p.privToken), normalize(anonMissErr, p.missToken); got != want {
				t.Fatalf("anonymous Connect error differs:\nprivate: %q\nmissing: %q", anonPrivErr.Error(), anonMissErr.Error())
			}

			bobPrivErr := p.callPriv(f.bob)
			bobMissErr := p.callMiss(f.bob)
			wantCode(t, bobPrivErr, connect.CodeNotFound)
			wantCode(t, bobMissErr, connect.CodeNotFound)
			if got, want := normalize(bobPrivErr, p.privToken), normalize(bobMissErr, p.missToken); got != want {
				t.Fatalf("non-member Connect error differs:\nprivate: %q\nmissing: %q", bobPrivErr.Error(), bobMissErr.Error())
			}

			for _, authz := range []struct {
				role  string
				token string
			}{
				{"org-owner", f.alice},
				{"org-member", f.carol},
				{"org-viewer", f.dave},
				{"admin", f.admin},
			} {
				if err := p.callPriv(authz.token); err != nil {
					t.Fatalf("%s read failed: %v", authz.role, err)
				}
			}
		})
	}

	// Write endpoints and WhoAmI / GetCurrentUser still return Unauthenticated / PermissionDenied.
	t.Run("writes_and_whoami_unchanged", func(t *testing.T) {
		uploads := modulev1connect.NewUploadServiceClient(f.client, f.url)
		users := ownerv1connect.NewUserServiceClient(f.client, f.url)
		authn := registryv1alpha1connect.NewAuthnServiceClient(f.client, f.url)

		desc := "nope"
		_, err := v1Mods.CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{OwnerRef: ownerNameRef("acme"), Name: "newmod"}}}, ""))
		wantCode(t, err, connect.CodeUnauthenticated)
		_, err = v1Mods.CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{OwnerRef: ownerNameRef("acme"), Name: "newmod"}}}, f.bob))
		wantCode(t, err, connect.CodePermissionDenied)

		_, err = v1Mods.UpdateModules(ctx, withToken(&modulev1.UpdateModulesRequest{Values: []*modulev1.UpdateModulesRequest_Value{{ModuleRef: moduleNameRef("acme", "secret"), Description: &desc}}}, ""))
		wantCode(t, err, connect.CodeUnauthenticated)
		_, err = v1Mods.UpdateModules(ctx, withToken(&modulev1.UpdateModulesRequest{Values: []*modulev1.UpdateModulesRequest_Value{{ModuleRef: moduleNameRef("acme", "secret"), Description: &desc}}}, f.bob))
		wantCode(t, err, connect.CodePermissionDenied)

		_, err = v1Mods.DeleteModules(ctx, withToken(&modulev1.DeleteModulesRequest{ModuleRefs: []*modulev1.ModuleRef{moduleNameRef("acme", "secret")}}, ""))
		wantCode(t, err, connect.CodeUnauthenticated)
		_, err = v1Mods.DeleteModules(ctx, withToken(&modulev1.DeleteModulesRequest{ModuleRefs: []*modulev1.ModuleRef{moduleNameRef("acme", "secret")}}, f.bob))
		wantCode(t, err, connect.CodePermissionDenied)

		uploadReq := &modulev1.UploadRequest{Contents: []*modulev1.UploadRequest_Content{{
			ModuleRef: moduleNameRef("acme", "secret"),
			Files:     []*modulev1.File{{Path: "acme/secret/v1/secret.proto", Content: []byte("syntax = \"proto3\";\n")}},
		}}}
		_, err = uploads.Upload(ctx, withToken(uploadReq, ""))
		wantCode(t, err, connect.CodeUnauthenticated)
		_, err = uploads.Upload(ctx, withToken(uploadReq, f.bob))
		wantCode(t, err, connect.CodePermissionDenied)

		_, err = v1Labels.CreateOrUpdateLabels(ctx, withToken(&modulev1.CreateOrUpdateLabelsRequest{Values: []*modulev1.CreateOrUpdateLabelsRequest_Value{{
			LabelRef: labelNameRef("acme", "secret", "v2"), CommitId: f.privComm.GetId(),
		}}}, ""))
		wantCode(t, err, connect.CodeUnauthenticated)
		_, err = v1Labels.CreateOrUpdateLabels(ctx, withToken(&modulev1.CreateOrUpdateLabelsRequest{Values: []*modulev1.CreateOrUpdateLabelsRequest_Value{{
			LabelRef: labelNameRef("acme", "secret", "v2"), CommitId: f.privComm.GetId(),
		}}}, f.bob))
		wantCode(t, err, connect.CodePermissionDenied)

		_, err = v1Labels.ArchiveLabels(ctx, withToken(&modulev1.ArchiveLabelsRequest{LabelRefs: []*modulev1.LabelRef{labelNameRef("acme", "secret", "main")}}, ""))
		wantCode(t, err, connect.CodeUnauthenticated)
		_, err = v1Labels.ArchiveLabels(ctx, withToken(&modulev1.ArchiveLabelsRequest{LabelRefs: []*modulev1.LabelRef{labelNameRef("acme", "secret", "main")}}, f.bob))
		wantCode(t, err, connect.CodePermissionDenied)

		_, err = users.GetCurrentUser(ctx, withToken(&ownerv1.GetCurrentUserRequest{}, ""))
		wantCode(t, err, connect.CodeUnauthenticated)
		_, err = authn.GetCurrentUser(ctx, withToken(&registryv1alpha1.GetCurrentUserRequest{}, ""))
		wantCode(t, err, connect.CodeUnauthenticated)
	})
}

func TestConnectAPIAnonymousReadDisabled(t *testing.T) {
	ctx := context.Background()
	f := newOracleFixture(t, false)

	v1Mods := modulev1connect.NewModuleServiceClient(f.client, f.url)
	v1Commits := modulev1connect.NewCommitServiceClient(f.client, f.url)
	v1Labels := modulev1connect.NewLabelServiceClient(f.client, f.url)
	v1Downloads := modulev1connect.NewDownloadServiceClient(f.client, f.url)
	v1Graphs := modulev1connect.NewGraphServiceClient(f.client, f.url)
	v1Resources := modulev1connect.NewResourceServiceClient(f.client, f.url)
	v1FDS := modulev1connect.NewFileDescriptorSetServiceClient(f.client, f.url)

	calls := []struct {
		name string
		call func(token, mod string) error
	}{
		{"GetModules", func(tok, mod string) error {
			_, err := v1Mods.GetModules(ctx, withToken(&modulev1.GetModulesRequest{ModuleRefs: []*modulev1.ModuleRef{moduleNameRef("acme", mod)}}, tok))
			return err
		}},
		{"GetCommits", func(tok, mod string) error {
			_, err := v1Commits.GetCommits(ctx, withToken(&modulev1.GetCommitsRequest{ResourceRefs: []*modulev1.ResourceRef{resourceNameRef("acme", mod, "", false)}}, tok))
			return err
		}},
		{"ListCommits", func(tok, mod string) error {
			_, err := v1Commits.ListCommits(ctx, withToken(&modulev1.ListCommitsRequest{ResourceRef: resourceNameRef("acme", mod, "", false)}, tok))
			return err
		}},
		{"GetLabels", func(tok, mod string) error {
			_, err := v1Labels.GetLabels(ctx, withToken(&modulev1.GetLabelsRequest{LabelRefs: []*modulev1.LabelRef{labelNameRef("acme", mod, "main")}}, tok))
			return err
		}},
		{"ListLabels", func(tok, mod string) error {
			_, err := v1Labels.ListLabels(ctx, withToken(&modulev1.ListLabelsRequest{ResourceRef: resourceNameRef("acme", mod, "", false)}, tok))
			return err
		}},
		{"ListLabelHistory", func(tok, mod string) error {
			_, err := v1Labels.ListLabelHistory(ctx, withToken(&modulev1.ListLabelHistoryRequest{LabelRef: labelNameRef("acme", mod, "main")}, tok))
			return err
		}},
		{"Download", func(tok, mod string) error {
			_, err := v1Downloads.Download(ctx, withToken(&modulev1.DownloadRequest{Values: []*modulev1.DownloadRequest_Value{{ResourceRef: resourceNameRef("acme", mod, "", false)}}}, tok))
			return err
		}},
		{"GetGraph", func(tok, mod string) error {
			_, err := v1Graphs.GetGraph(ctx, withToken(&modulev1.GetGraphRequest{ResourceRefs: []*modulev1.ResourceRef{resourceNameRef("acme", mod, "", false)}}, tok))
			return err
		}},
		{"GetResources", func(tok, mod string) error {
			_, err := v1Resources.GetResources(ctx, withToken(&modulev1.GetResourcesRequest{ResourceRefs: []*modulev1.ResourceRef{resourceNameRef("acme", mod, "", false)}}, tok))
			return err
		}},
		{"GetFileDescriptorSet", func(tok, mod string) error {
			_, err := v1FDS.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{ResourceRef: resourceNameRef("acme", mod, "", false)}, tok))
			return err
		}},
	}

	for _, tc := range calls {
		t.Run(tc.name, func(t *testing.T) {
			for _, mod := range []string{"open", "secret", "nonexistent"} {
				wantCode(t, tc.call("", mod), connect.CodeUnauthenticated)
			}
			if err := tc.call(f.bob, "open"); err != nil {
				t.Fatalf("bob read public: %v", err)
			}
			wantCode(t, tc.call(f.bob, "secret"), connect.CodeNotFound)
			if err := tc.call(f.dave, "secret"); err != nil {
				t.Fatalf("viewer read private: %v", err)
			}
		})
	}
}
