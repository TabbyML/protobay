package connectapi

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/auth"
	"github.com/icycodes/protobuf-registry/internal/compiler"
	"github.com/icycodes/protobuf-registry/internal/registry"
	"github.com/icycodes/protobuf-registry/internal/storage/blobfs"
	"github.com/icycodes/protobuf-registry/internal/storage/sqlite"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

func newFDSServer(t *testing.T, validateOnUpload bool) *registryServer {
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
	reg := registry.New(meta, blobs, registry.Options{
		PublicHost:         "bsr.example.com",
		AllowAnonymousRead: true,
		ValidateOnUpload:   validateOnUpload,
		Compiler:           compiler.New(),
	})
	mux := http.NewServeMux()
	Register(mux, Dependencies{Meta: meta, Registry: reg, Logger: logger}, connect.WithInterceptors(interceptor))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &registryServer{url: srv.URL, client: srv.Client(), alice: aliceToken, bob: bobToken, admin: testAdminToken}
}

func TestFileDescriptorSetServiceHandler(t *testing.T) {
	ctx := context.Background()
	s := newFDSServer(t, true)
	modules := modulev1connect.NewModuleServiceClient(s.client, s.url)
	uploads := modulev1connect.NewUploadServiceClient(s.client, s.url)
	fdsClient := modulev1connect.NewFileDescriptorSetServiceClient(s.client, s.url)

	// Create public modules A and B, and private module P.
	_, err := modules.CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{
		Values: []*modulev1.CreateModulesRequest_Value{
			{OwnerRef: ownerNameRef("alice"), Name: "mod-a", Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC},
			{OwnerRef: ownerNameRef("alice"), Name: "mod-b", Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC},
			{OwnerRef: ownerNameRef("alice"), Name: "mod-priv", Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PRIVATE},
		},
	}, s.alice))
	if err != nil {
		t.Fatalf("CreateModules: %v", err)
	}

	protoA := `syntax = "proto3";
package acme.a.v1;
import "google/protobuf/descriptor.proto";

extend google.protobuf.FieldOptions {
  string internal_doc = 50100 [retention = RETENTION_SOURCE];
  string runtime_doc = 50101;
}

// Base message.
message Base {
  string id = 1 [(internal_doc) = "secret", (runtime_doc) = "visible"];
}
`
	protoB := `syntax = "proto3";
package acme.b.v1;
import "acme/a/v1/a.proto";
import "google/protobuf/timestamp.proto";

// Child message.
message Child {
  acme.a.v1.Base base = 1;
  google.protobuf.Timestamp created = 2;
}
`
	protoPriv := `syntax = "proto3";
package acme.priv.v1;
message Secret { string token = 1; }
`

	upA, err := uploads.Upload(ctx, withToken(&modulev1.UploadRequest{
		Contents: []*modulev1.UploadRequest_Content{{
			ModuleRef: moduleNameRef("alice", "mod-a"),
			Files:     []*modulev1.File{{Path: "acme/a/v1/a.proto", Content: []byte(protoA)}},
		}},
	}, s.alice))
	if err != nil {
		t.Fatalf("Upload mod-a: %v", err)
	}
	commitA := upA.Msg.GetCommits()[0]

	upB, err := uploads.Upload(ctx, withToken(&modulev1.UploadRequest{
		Contents: []*modulev1.UploadRequest_Content{{
			ModuleRef: moduleNameRef("alice", "mod-b"),
			Files:     []*modulev1.File{{Path: "acme/b/v1/b.proto", Content: []byte(protoB)}},
		}},
		DepCommitIds: []string{commitA.GetId()},
	}, s.alice))
	if err != nil {
		t.Fatalf("Upload mod-b: %v", err)
	}
	commitB := upB.Msg.GetCommits()[0]

	upPriv, err := uploads.Upload(ctx, withToken(&modulev1.UploadRequest{
		Contents: []*modulev1.UploadRequest_Content{{
			ModuleRef: moduleNameRef("alice", "mod-priv"),
			Files:     []*modulev1.File{{Path: "acme/priv/v1/priv.proto", Content: []byte(protoPriv)}},
		}},
	}, s.alice))
	if err != nil {
		t.Fatalf("Upload mod-priv: %v", err)
	}
	commitPriv := upPriv.Msg.GetCommits()[0]

	modBRef := &modulev1.ResourceRef{Value: &modulev1.ResourceRef_Name_{Name: &modulev1.ResourceRef_Name{Owner: "alice", Module: "mod-b"}}}

	// 1. Default FDS for mod-b: includes imports in topological order, no source_code_info.
	resp, err := fdsClient.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{
		ResourceRef: modBRef,
	}, ""))
	if err != nil {
		t.Fatalf("GetFileDescriptorSet mod-b: %v", err)
	}
	if resp.Msg.GetCommit().GetId() != commitB.GetId() || len(resp.Msg.GetCommit().GetDigest().GetValue()) != 64 {
		t.Fatalf("unexpected commit: %v", resp.Msg.GetCommit())
	}
	fds := resp.Msg.GetFileDescriptorSet()
	names := make([]string, len(fds.GetFile()))
	for i, f := range fds.GetFile() {
		names[i] = f.GetName()
		if f.GetSourceCodeInfo() != nil {
			t.Fatalf("unexpected source_code_info on %s", f.GetName())
		}
	}
	if len(names) != 4 || names[len(names)-1] != "acme/b/v1/b.proto" {
		t.Fatalf("unexpected file order: %v", names)
	}
	if _, err := protodesc.NewFiles(fds); err != nil {
		t.Fatalf("protodesc.NewFiles: %v", err)
	}

	// 2. ExcludeImports returns only mod-b's file.
	noImpResp, err := fdsClient.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{
		ResourceRef:    modBRef,
		ExcludeImports: true,
	}, ""))
	if err != nil {
		t.Fatalf("GetFileDescriptorSet exclude_imports: %v", err)
	}
	var noImpNames []string
	for _, f := range noImpResp.Msg.GetFileDescriptorSet().GetFile() {
		noImpNames = append(noImpNames, f.GetName())
	}
	if !slices.Equal(noImpNames, []string{"acme/b/v1/b.proto"}) {
		t.Fatalf("exclude_imports files = %v, want [acme/b/v1/b.proto]", noImpNames)
	}

	// 3. IncludeSourceCodeInfo populates source_code_info.
	infoResp, err := fdsClient.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{
		ResourceRef:           modBRef,
		IncludeSourceCodeInfo: true,
	}, ""))
	if err != nil {
		t.Fatalf("GetFileDescriptorSet include_source_code_info: %v", err)
	}
	var gotChildComment bool
	for _, f := range infoResp.Msg.GetFileDescriptorSet().GetFile() {
		if f.GetName() == "acme/b/v1/b.proto" {
			for _, loc := range f.GetSourceCodeInfo().GetLocation() {
				if strings.Contains(loc.GetLeadingComments(), "Child message.") {
					gotChildComment = true
				}
			}
		}
	}
	if !gotChildComment {
		t.Fatal("expected Child message comment in source_code_info")
	}

	// 4. Source-retention options over the ConnectRPC wire.
	hasCustomOpts := func(t *testing.T, fds *descriptorpb.FileDescriptorSet) (hasSource, hasRuntime bool) {
		t.Helper()
		regFiles, err := protodesc.NewFiles(fds)
		if err != nil {
			t.Fatalf("protodesc.NewFiles: %v", err)
		}
		fd, err := regFiles.FindFileByPath("acme/a/v1/a.proto")
		if err != nil {
			t.Fatal(err)
		}
		types := new(protoregistry.Types)
		if err := types.RegisterExtension(dynamicpb.NewExtensionType(fd.Extensions().ByName("internal_doc"))); err != nil {
			t.Fatal(err)
		}
		if err := types.RegisterExtension(dynamicpb.NewExtensionType(fd.Extensions().ByName("runtime_doc"))); err != nil {
			t.Fatal(err)
		}
		var fieldOpts *descriptorpb.FieldOptions
		for _, f := range fds.GetFile() {
			if f.GetName() == "acme/a/v1/a.proto" {
				fieldOpts = f.GetMessageType()[0].GetField()[0].GetOptions()
			}
		}
		raw, err := proto.Marshal(fieldOpts)
		if err != nil {
			t.Fatal(err)
		}
		var decoded descriptorpb.FieldOptions
		if err := (proto.UnmarshalOptions{Resolver: types}).Unmarshal(raw, &decoded); err != nil {
			t.Fatal(err)
		}
		decoded.ProtoReflect().Range(func(fd protoreflect.FieldDescriptor, _ protoreflect.Value) bool {
			switch fd.FullName() {
			case "acme.a.v1.internal_doc":
				hasSource = true
			case "acme.a.v1.runtime_doc":
				hasRuntime = true
			}
			return true
		})
		return hasSource, hasRuntime
	}

	modARef := &modulev1.ResourceRef{Value: &modulev1.ResourceRef_Id{Id: commitA.GetId()}}
	strippedA, err := fdsClient.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{
		ResourceRef: modARef,
	}, ""))
	if err != nil {
		t.Fatalf("GetFileDescriptorSet mod-a stripped: %v", err)
	}
	if hasSrc, hasRun := hasCustomOpts(t, strippedA.Msg.GetFileDescriptorSet()); hasSrc || !hasRun {
		t.Fatalf("stripped options: hasSource=%v hasRuntime=%v, want false, true", hasSrc, hasRun)
	}

	retainedA, err := fdsClient.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{
		ResourceRef:                   modARef,
		IncludeSourceRetentionOptions: true,
	}, ""))
	if err != nil {
		t.Fatalf("GetFileDescriptorSet mod-a retained: %v", err)
	}
	if hasSrc, hasRun := hasCustomOpts(t, retainedA.Msg.GetFileDescriptorSet()); !hasSrc || !hasRun {
		t.Fatalf("retained options: hasSource=%v hasRuntime=%v, want true, true", hasSrc, hasRun)
	}

	// 5. include_types / exclude_types => CodeUnimplemented.
	_, err = fdsClient.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{
		ResourceRef:  modBRef,
		IncludeTypes: []string{"acme.b.v1.Child"},
	}, ""))
	wantCode(t, err, connect.CodeUnimplemented)

	_, err = fdsClient.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{
		ResourceRef:  modBRef,
		ExcludeTypes: []string{"acme.b.v1.Child"},
	}, ""))
	wantCode(t, err, connect.CodeUnimplemented)

	// 6. Private module honors read authz.
	privRef := &modulev1.ResourceRef{Value: &modulev1.ResourceRef_Name_{Name: &modulev1.ResourceRef_Name{Owner: "alice", Module: "mod-priv"}}}
	_, err = fdsClient.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{ResourceRef: privRef}, ""))
	wantCode(t, err, connect.CodeUnauthenticated)

	_, err = fdsClient.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{ResourceRef: privRef}, s.bob))
	wantCode(t, err, connect.CodePermissionDenied)

	privResp, err := fdsClient.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{ResourceRef: privRef}, s.alice))
	if err != nil || privResp.Msg.GetCommit().GetId() != commitPriv.GetId() {
		t.Fatalf("alice private FDS: %v, %v", privResp, err)
	}
	if _, err := fdsClient.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{ResourceRef: privRef}, s.admin)); err != nil {
		t.Fatalf("admin private FDS: %v", err)
	}

	// 7. Missing ref => InvalidArgument; nonexistent resource => NotFound.
	_, err = fdsClient.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{}, ""))
	wantCode(t, err, connect.CodeInvalidArgument)

	_, err = fdsClient.GetFileDescriptorSet(ctx, withToken(&modulev1.GetFileDescriptorSetRequest{
		ResourceRef: &modulev1.ResourceRef{Value: &modulev1.ResourceRef_Name_{Name: &modulev1.ResourceRef_Name{Owner: "alice", Module: "does-not-exist"}}},
	}, ""))
	wantCode(t, err, connect.CodeNotFound)
}

func TestUploadValidationToggleViaConnectAPI(t *testing.T) {
	ctx := context.Background()
	badProto := []byte("syntax = \"proto3\";\npackage acme.bad.v1;\nmessage Foo { MissingType x = 1; }\n")

	// ValidateOnUpload: true rejects invalid proto with CodeInvalidArgument + diagnostics.
	strict := newFDSServer(t, true)
	strictMods := modulev1connect.NewModuleServiceClient(strict.client, strict.url)
	strictUp := modulev1connect.NewUploadServiceClient(strict.client, strict.url)
	if _, err := strictMods.CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{
		Values: []*modulev1.CreateModulesRequest_Value{{OwnerRef: ownerNameRef("alice"), Name: "bad"}},
	}, strict.alice)); err != nil {
		t.Fatal(err)
	}
	_, err := strictUp.Upload(ctx, withToken(&modulev1.UploadRequest{
		Contents: []*modulev1.UploadRequest_Content{{
			ModuleRef: moduleNameRef("alice", "bad"),
			Files:     []*modulev1.File{{Path: "acme/bad/v1/bad.proto", Content: badProto}},
		}},
	}, strict.alice))
	wantCode(t, err, connect.CodeInvalidArgument)
	if !strings.Contains(err.Error(), "acme/bad/v1/bad.proto:3:") {
		t.Fatalf("expected file:line diagnostic in error %q", err.Error())
	}

	// ValidateOnUpload: false accepts the same proto.
	lax := newFDSServer(t, false)
	laxMods := modulev1connect.NewModuleServiceClient(lax.client, lax.url)
	laxUp := modulev1connect.NewUploadServiceClient(lax.client, lax.url)
	if _, err := laxMods.CreateModules(ctx, withToken(&modulev1.CreateModulesRequest{
		Values: []*modulev1.CreateModulesRequest_Value{{OwnerRef: ownerNameRef("alice"), Name: "bad"}},
	}, lax.alice)); err != nil {
		t.Fatal(err)
	}
	if _, err := laxUp.Upload(ctx, withToken(&modulev1.UploadRequest{
		Contents: []*modulev1.UploadRequest_Content{{
			ModuleRef: moduleNameRef("alice", "bad"),
			Files:     []*modulev1.File{{Path: "acme/bad/v1/bad.proto", Content: badProto}},
		}},
	}, lax.alice)); err != nil {
		t.Fatalf("expected lax upload to succeed, got %v", err)
	}
}
