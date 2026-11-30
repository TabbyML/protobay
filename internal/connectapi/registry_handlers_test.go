package connectapi

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/owner/v1/ownerv1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	ownerv1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/owner/v1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/auth"
	"github.com/icycodes/protobuf-registry/internal/digest"
	"github.com/icycodes/protobuf-registry/internal/registry"
	"github.com/icycodes/protobuf-registry/internal/storage/blobfs"
	"github.com/icycodes/protobuf-registry/internal/storage/sqlite"
)

const testAdminToken = "test-admin-token"

type registryServer struct {
	url    string
	client *http.Client
	alice  string // bearer tokens
	bob    string
	admin  string
	meta   *sqlite.Store
}

func newRegistryServer(t *testing.T) *registryServer {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	meta, err := sqlite.Open(ctx, filepath.Join(dir, "pbsr.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = meta.Close() })
	blobs, err := blobfs.New(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatalf("blobfs.New: %v", err)
	}
	for _, name := range []string{"alice", "bob"} {
		if _, err := auth.CreateUser(ctx, meta, name, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := auth.EnsureAdmin(ctx, meta, "admin"); err != nil {
		t.Fatal(err)
	}
	aliceToken, _, err := auth.CreateToken(ctx, meta, "alice", "test", 0)
	if err != nil {
		t.Fatal(err)
	}
	bobToken, _, err := auth.CreateToken(ctx, meta, "bob", "test", 0)
	if err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	interceptor := auth.NewInterceptor(meta, auth.Config{AdminToken: testAdminToken, AdminUsername: "admin", Logger: logger})
	reg := registry.New(meta, blobs, registry.Options{PublicHost: "bsr.example.com", AllowAnonymousRead: true})
	mux := http.NewServeMux()
	Register(mux, Dependencies{Meta: meta, Registry: reg, Logger: logger}, connect.WithInterceptors(interceptor))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &registryServer{url: srv.URL, client: srv.Client(), alice: aliceToken, bob: bobToken, admin: testAdminToken, meta: meta}
}

func withToken[T any](msg *T, token string) *connect.Request[T] {
	req := connect.NewRequest(msg)
	if token != "" {
		req.Header().Set("Authorization", "Bearer "+token)
	}
	return req
}

func moduleNameRef(owner, module string) *modulev1.ModuleRef {
	return &modulev1.ModuleRef{Value: &modulev1.ModuleRef_Name_{Name: &modulev1.ModuleRef_Name{Owner: owner, Module: module}}}
}

func ownerNameRef(name string) *ownerv1.OwnerRef {
	return &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: name}}
}

func wantCode(t *testing.T, err error, code connect.Code) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected %v, got nil error", code)
	}
	if got := connect.CodeOf(err); got != code {
		t.Fatalf("code = %v, want %v (err=%v)", got, code, err)
	}
}

func TestRegistryHandlersPushFlow(t *testing.T) {
	ctx := context.Background()
	s := newRegistryServer(t)
	modules := modulev1connect.NewModuleServiceClient(s.client, s.url)
	uploads := modulev1connect.NewUploadServiceClient(s.client, s.url)
	owners := ownerv1connect.NewOwnerServiceClient(s.client, s.url)

	// buf push first calls GetModules: NotFound before creation.
	_, err := modules.GetModules(ctx, withToken(&modulev1.GetModulesRequest{ModuleRefs: []*modulev1.ModuleRef{moduleNameRef("alice", "weather")}}, s.alice))
	wantCode(t, err, connect.CodeNotFound)

	// buf push --create: CreateModules one at a time, tolerating AlreadyExists.
	createReq := &modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef: ownerNameRef("alice"), Name: "weather", Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC,
	}}}
	created, err := modules.CreateModules(ctx, withToken(createReq, s.alice))
	if err != nil {
		t.Fatalf("CreateModules: %v", err)
	}
	mod := created.Msg.GetModules()[0]
	if mod.GetName() != "weather" || mod.GetVisibility() != modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC ||
		mod.GetState() != modulev1.ModuleState_MODULE_STATE_ACTIVE || mod.GetDefaultLabelName() != "main" ||
		len(mod.GetId()) != 32 || mod.GetCreateTime() == nil {
		t.Fatalf("created module = %v", mod)
	}
	_, err = modules.CreateModules(ctx, withToken(createReq, s.alice))
	wantCode(t, err, connect.CodeAlreadyExists)
	_, err = modules.CreateModules(ctx, withToken(createReq, ""))
	wantCode(t, err, connect.CodeUnauthenticated)
	_, err = modules.CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef: ownerNameRef("alice"), Name: "x",
	}}}, s.alice))
	wantCode(t, err, connect.CodeInvalidArgument)

	got, err := modules.GetModules(ctx, withToken(&modulev1.GetModulesRequest{ModuleRefs: []*modulev1.ModuleRef{
		moduleNameRef("alice", "weather"),
		{Value: &modulev1.ModuleRef_Id{Id: mod.GetId()}},
	}}, ""))
	if err != nil || len(got.Msg.GetModules()) != 2 || got.Msg.GetModules()[1].GetId() != mod.GetId() {
		t.Fatalf("GetModules = %v, %v", got, err)
	}

	files := []*modulev1.File{
		{Path: "weather/v1/weather.proto", Content: []byte("syntax = \"proto3\";\npackage weather.v1;\nimport \"google/protobuf/timestamp.proto\";\n")},
		{Path: "LICENSE", Content: []byte("MIT\n")},
	}
	uploadReq := &modulev1.UploadRequest{Contents: []*modulev1.UploadRequest_Content{{
		ModuleRef:        moduleNameRef("alice", "weather"),
		Files:            files,
		SourceControlUrl: "https://github.com/alice/weather/commit/1",
	}}}
	up, err := uploads.Upload(ctx, withToken(uploadReq, s.alice))
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	commit := up.Msg.GetCommits()[0]
	wantB5, _ := digest.B5([]digest.File{
		{Path: files[0].GetPath(), Content: files[0].GetContent()},
		{Path: files[1].GetPath(), Content: files[1].GetContent()},
	}, nil)
	if commit.GetDigest().GetType() != modulev1.DigestType_DIGEST_TYPE_B5 || !slices.Equal(commit.GetDigest().GetValue(), wantB5) {
		t.Fatalf("commit digest = %v", commit.GetDigest())
	}
	if commit.GetModuleId() != mod.GetId() || commit.GetOwnerId() != mod.GetOwnerId() || len(commit.GetId()) != 32 ||
		commit.GetCreatedByUserId() == "" || commit.GetSourceControlUrl() != "https://github.com/alice/weather/commit/1" ||
		commit.GetCreateTime() == nil {
		t.Fatalf("commit = %v", commit)
	}
	again, err := uploads.Upload(ctx, withToken(uploadReq, s.alice))
	if err != nil || again.Msg.GetCommits()[0].GetId() != commit.GetId() {
		t.Fatalf("idempotent re-upload = %v, %v", again, err)
	}

	// Workspace push: app imports weather (dep via dep_commit_ids) with a scoped label.
	if _, err := modules.CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef: ownerNameRef("alice"), Name: "app",
	}}}, s.alice)); err != nil {
		t.Fatal(err)
	}
	appUp, err := uploads.Upload(ctx, withToken(&modulev1.UploadRequest{
		Contents: []*modulev1.UploadRequest_Content{{
			ModuleRef:       moduleNameRef("alice", "app"),
			Files:           []*modulev1.File{{Path: "app/app.proto", Content: []byte("syntax = \"proto3\";\nimport \"weather/v1/weather.proto\";\n")}},
			ScopedLabelRefs: []*modulev1.ScopedLabelRef{{Value: &modulev1.ScopedLabelRef_Name{Name: "v1.0.0"}}},
		}},
		DepCommitIds: []string{commit.GetId()},
	}, s.alice))
	if err != nil {
		t.Fatalf("app Upload: %v", err)
	}
	appWantB5, _ := digest.B5([]digest.File{{Path: "app/app.proto", Content: []byte("syntax = \"proto3\";\nimport \"weather/v1/weather.proto\";\n")}}, [][]byte{wantB5})
	if !slices.Equal(appUp.Msg.GetCommits()[0].GetDigest().GetValue(), appWantB5) {
		t.Fatal("app B5 mismatch")
	}

	// Error code mapping for uploads.
	_, err = uploads.Upload(ctx, withToken(uploadReq, ""))
	wantCode(t, err, connect.CodeUnauthenticated)
	_, err = uploads.Upload(ctx, withToken(uploadReq, s.bob))
	wantCode(t, err, connect.CodePermissionDenied)
	_, err = uploads.Upload(ctx, withToken(&modulev1.UploadRequest{Contents: []*modulev1.UploadRequest_Content{{
		ModuleRef: moduleNameRef("alice", "missing"), Files: files,
	}}}, s.alice))
	wantCode(t, err, connect.CodeNotFound)
	_, err = uploads.Upload(ctx, withToken(&modulev1.UploadRequest{Contents: []*modulev1.UploadRequest_Content{{
		ModuleRef: moduleNameRef("alice", "weather"), Files: append(files, &modulev1.File{Path: "foo.txt", Content: []byte("x")}),
	}}}, s.alice))
	wantCode(t, err, connect.CodeInvalidArgument)
	_, err = uploads.Upload(ctx, withToken(&modulev1.UploadRequest{Contents: []*modulev1.UploadRequest_Content{{
		ModuleRef: moduleNameRef("alice", "weather"),
		Files:     []*modulev1.File{{Path: "w.proto", Content: []byte("syntax = \"proto3\";\nimport \"nope/x.proto\";\n")}},
	}}}, s.alice))
	wantCode(t, err, connect.CodeInvalidArgument)

	// Delete with dependents => FailedPrecondition.
	_, err = modules.DeleteModules(ctx, withToken(&modulev1.DeleteModulesRequest{ModuleRefs: []*modulev1.ModuleRef{moduleNameRef("alice", "weather")}}, s.alice))
	wantCode(t, err, connect.CodeFailedPrecondition)
	_, err = modules.DeleteModules(ctx, withToken(&modulev1.DeleteModulesRequest{ModuleRefs: []*modulev1.ModuleRef{moduleNameRef("alice", "app")}}, s.bob))
	wantCode(t, err, connect.CodePermissionDenied)
	if _, err := modules.DeleteModules(ctx, withToken(&modulev1.DeleteModulesRequest{ModuleRefs: []*modulev1.ModuleRef{
		moduleNameRef("alice", "app"), moduleNameRef("alice", "weather"),
	}}, s.alice)); err != nil {
		t.Fatalf("DeleteModules: %v", err)
	}

	// Owners: user and organization variants.
	if _, err := modules.CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef: ownerNameRef("acme"), Name: "infra",
	}}}, s.admin)); err != nil {
		t.Fatalf("admin CreateModules under new org: %v", err)
	}
	ownersResp, err := owners.GetOwners(ctx, withToken(&ownerv1.GetOwnersRequest{OwnerRefs: []*ownerv1.OwnerRef{
		ownerNameRef("alice"), ownerNameRef("acme"),
	}}, ""))
	if err != nil {
		t.Fatalf("GetOwners: %v", err)
	}
	user := ownersResp.Msg.GetOwners()[0].GetUser()
	org := ownersResp.Msg.GetOwners()[1].GetOrganization()
	if user == nil || user.GetName() != "alice" || user.GetId() != mod.GetOwnerId() || user.GetState() != ownerv1.UserState_USER_STATE_ACTIVE {
		t.Fatalf("user owner = %v", ownersResp.Msg.GetOwners()[0])
	}
	if org == nil || org.GetName() != "acme" || org.GetId() == "" {
		t.Fatalf("org owner = %v", ownersResp.Msg.GetOwners()[1])
	}
	byID, err := owners.GetOwners(ctx, withToken(&ownerv1.GetOwnersRequest{OwnerRefs: []*ownerv1.OwnerRef{
		{Value: &ownerv1.OwnerRef_Id{Id: org.GetId()}},
	}}, ""))
	if err != nil || byID.Msg.GetOwners()[0].GetOrganization().GetName() != "acme" {
		t.Fatalf("GetOwners by id = %v, %v", byID, err)
	}
	_, err = owners.GetOwners(ctx, withToken(&ownerv1.GetOwnersRequest{OwnerRefs: []*ownerv1.OwnerRef{ownerNameRef("nobody")}}, ""))
	wantCode(t, err, connect.CodeNotFound)
}

func TestModuleServiceListUpdateAndVisibility(t *testing.T) {
	ctx := context.Background()
	s := newRegistryServer(t)
	modules := modulev1connect.NewModuleServiceClient(s.client, s.url)

	for _, v := range []struct {
		name string
		vis  modulev1.ModuleVisibility
	}{
		{"aa", modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC},
		{"bb", modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC},
		{"cc", modulev1.ModuleVisibility_MODULE_VISIBILITY_UNSPECIFIED}, // defaults to private
	} {
		if _, err := modules.CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
			OwnerRef: ownerNameRef("alice"), Name: v.name, Visibility: v.vis,
		}}}, s.alice)); err != nil {
			t.Fatal(err)
		}
	}

	// Private module: invisible to other users.
	_, err := modules.GetModules(ctx, withToken(&modulev1.GetModulesRequest{ModuleRefs: []*modulev1.ModuleRef{moduleNameRef("alice", "cc")}}, s.bob))
	wantCode(t, err, connect.CodePermissionDenied)
	_, err = modules.GetModules(ctx, withToken(&modulev1.GetModulesRequest{ModuleRefs: []*modulev1.ModuleRef{moduleNameRef("alice", "cc")}}, ""))
	wantCode(t, err, connect.CodeUnauthenticated)
	priv, err := modules.GetModules(ctx, withToken(&modulev1.GetModulesRequest{ModuleRefs: []*modulev1.ModuleRef{moduleNameRef("alice", "cc")}}, s.alice))
	if err != nil || priv.Msg.GetModules()[0].GetVisibility() != modulev1.ModuleVisibility_MODULE_VISIBILITY_PRIVATE {
		t.Fatalf("owner GetModules private = %v, %v", priv, err)
	}

	list := func(token string, req *modulev1.ListModulesRequest) *modulev1.ListModulesResponse {
		t.Helper()
		resp, err := modules.ListModules(ctx, withToken(req, token))
		if err != nil {
			t.Fatalf("ListModules: %v", err)
		}
		return resp.Msg
	}
	names := func(mods []*modulev1.Module) []string {
		var out []string
		for _, m := range mods {
			out = append(out, m.GetName())
		}
		return out
	}
	if got := names(list(s.bob, &modulev1.ListModulesRequest{}).GetModules()); !slices.Equal(got, []string{"bb", "aa"}) {
		t.Fatalf("bob list (default desc) = %v", got)
	}
	if got := names(list(s.alice, &modulev1.ListModulesRequest{}).GetModules()); !slices.Equal(got, []string{"cc", "bb", "aa"}) {
		t.Fatalf("alice list = %v", got)
	}
	page1 := list(s.alice, &modulev1.ListModulesRequest{
		PageSize: 2, OwnerRefs: []*ownerv1.OwnerRef{ownerNameRef("alice")}, Order: modulev1.ListModulesRequest_ORDER_CREATE_TIME_ASC,
	})
	if got := names(page1.GetModules()); !slices.Equal(got, []string{"aa", "bb"}) || page1.GetNextPageToken() == "" {
		t.Fatalf("page1 = %v token %q", got, page1.GetNextPageToken())
	}
	page2 := list(s.alice, &modulev1.ListModulesRequest{
		PageSize: 2, PageToken: page1.GetNextPageToken(), OwnerRefs: []*ownerv1.OwnerRef{ownerNameRef("alice")},
		Order: modulev1.ListModulesRequest_ORDER_CREATE_TIME_ASC,
	})
	if got := names(page2.GetModules()); !slices.Equal(got, []string{"cc"}) || page2.GetNextPageToken() != "" {
		t.Fatalf("page2 = %v token %q", got, page2.GetNextPageToken())
	}
	_, err = modules.ListModules(ctx, withToken(&modulev1.ListModulesRequest{Order: modulev1.ListModulesRequest_ORDER_UPDATE_TIME_DESC}, ""))
	wantCode(t, err, connect.CodeInvalidArgument)
	_, err = modules.ListModules(ctx, withToken(&modulev1.ListModulesRequest{PageToken: "%%%"}, ""))
	wantCode(t, err, connect.CodeInvalidArgument)

	// UpdateModules: optional fields.
	desc := "public now"
	vis := modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC
	state := modulev1.ModuleState_MODULE_STATE_DEPRECATED
	label := "trunk"
	upd, err := modules.UpdateModules(ctx, withToken(&modulev1.UpdateModulesRequest{Values: []*modulev1.UpdateModulesRequest_Value{{
		ModuleRef: moduleNameRef("alice", "cc"), Description: &desc, Visibility: &vis, State: &state, DefaultLabelName: &label,
	}}}, s.alice))
	if err != nil {
		t.Fatalf("UpdateModules: %v", err)
	}
	m := upd.Msg.GetModules()[0]
	if m.GetDescription() != desc || m.GetVisibility() != vis || m.GetState() != state || m.GetDefaultLabelName() != label {
		t.Fatalf("updated module = %v", m)
	}
	if _, err := modules.GetModules(ctx, withToken(&modulev1.GetModulesRequest{ModuleRefs: []*modulev1.ModuleRef{moduleNameRef("alice", "cc")}}, s.bob)); err != nil {
		t.Fatalf("bob read after making public: %v", err)
	}
	_, err = modules.UpdateModules(ctx, withToken(&modulev1.UpdateModulesRequest{Values: []*modulev1.UpdateModulesRequest_Value{{
		ModuleRef: moduleNameRef("alice", "cc"), Description: &desc,
	}}}, s.bob))
	wantCode(t, err, connect.CodePermissionDenied)
	badURL := "javascript:alert(1)"
	_, err = modules.UpdateModules(ctx, withToken(&modulev1.UpdateModulesRequest{Values: []*modulev1.UpdateModulesRequest_Value{{
		ModuleRef: moduleNameRef("alice", "cc"), Url: &badURL,
	}}}, s.alice))
	wantCode(t, err, connect.CodeInvalidArgument)
}
