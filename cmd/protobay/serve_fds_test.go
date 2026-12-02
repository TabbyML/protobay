package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	ownerv1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/owner/v1"
	"connectrpc.com/connect"
)

// TestServeWiresCompilerAndFDS starts `protobay serve` with validate_on_upload=true,
// verifying that compiler.New() is wired into Upload validation and that
// FileDescriptorSetService is mounted and serves compiled descriptors.
func TestServeWiresCompilerAndFDS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "protobay.yaml")
	cfgYAML := fmt.Sprintf(`server:
  addr: %q
  public_host: "bsr.test"
  shutdown_timeout: 2s
storage:
  data_dir: %q
registry:
  validate_on_upload: true
`, addr, filepath.Join(dir, "data"))
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	const adminSecret = "serve-fds-admin-token"
	t.Setenv("PROTOBAY_ADMIN_TOKEN", adminSecret)
	t.Setenv("PROTOBAY_STORAGE_SQLITE_PATH", "")
	t.Setenv("PROTOBAY_REGISTRY_VALIDATE_ON_UPLOAD", "false")
	_ = os.Unsetenv("PROTOBAY_REGISTRY_VALIDATE_ON_UPLOAD")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- defaultCLI().run(ctx, []string{"serve", "--config", cfgPath}, io.Discard, &stderr) }()

	baseURL := "http://" + addr
	httpClient := &http.Client{}
	defer httpClient.CloseIdleConnections()
	waitForReady(t, httpClient, baseURL+"/readyz")

	authed := func(req connect.AnyRequest) {
		req.Header().Set("Authorization", "Bearer "+adminSecret)
	}

	modules := modulev1connect.NewModuleServiceClient(httpClient, baseURL)
	createReq := connect.NewRequest(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef:   &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "acme"}},
		Name:       "weather",
		Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC,
	}}})
	authed(createReq)
	if _, err := modules.CreateModules(ctx, createReq); err != nil {
		t.Fatalf("CreateModules: %v (stderr %s)", err, stderr.String())
	}

	uploads := modulev1connect.NewUploadServiceClient(httpClient, baseURL)
	modRef := &modulev1.ModuleRef{Value: &modulev1.ModuleRef_Name_{Name: &modulev1.ModuleRef_Name{Owner: "acme", Module: "weather"}}}

	// Invalid proto must be rejected because validate_on_upload=true and compiler.New() is wired.
	badReq := connect.NewRequest(&modulev1.UploadRequest{Contents: []*modulev1.UploadRequest_Content{{
		ModuleRef: modRef,
		Files:     []*modulev1.File{{Path: "weather.proto", Content: []byte("syntax = \"proto3\";\nmessage Broken { NoSuchType x = 1; }\n")}},
	}}})
	authed(badReq)
	if _, err := uploads.Upload(ctx, badReq); connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "weather.proto:2:") {
		t.Fatalf("bad Upload err = %v, want InvalidArgument with weather.proto:2:", err)
	}

	// Valid proto importing a WKT succeeds.
	goodReq := connect.NewRequest(&modulev1.UploadRequest{Contents: []*modulev1.UploadRequest_Content{{
		ModuleRef: modRef,
		Files: []*modulev1.File{{
			Path:    "weather/v1/weather.proto",
			Content: []byte("syntax = \"proto3\";\npackage weather.v1;\nimport \"google/protobuf/timestamp.proto\";\nmessage Forecast { google.protobuf.Timestamp at = 1; }\n"),
		}},
	}}})
	authed(goodReq)
	upResp, err := uploads.Upload(ctx, goodReq)
	if err != nil {
		t.Fatalf("valid Upload: %v", err)
	}
	commitID := upResp.Msg.GetCommits()[0].GetId()

	// FileDescriptorSetService serves the compiled descriptor set with WKT before module file.
	fdsClient := modulev1connect.NewFileDescriptorSetServiceClient(httpClient, baseURL)
	fdsResp, err := fdsClient.GetFileDescriptorSet(ctx, connect.NewRequest(&modulev1.GetFileDescriptorSetRequest{
		ResourceRef: &modulev1.ResourceRef{Value: &modulev1.ResourceRef_Name_{Name: &modulev1.ResourceRef_Name{Owner: "acme", Module: "weather"}}},
	}))
	if err != nil {
		t.Fatalf("GetFileDescriptorSet: %v", err)
	}
	if fdsResp.Msg.GetCommit().GetId() != commitID {
		t.Fatalf("commit id = %s, want %s", fdsResp.Msg.GetCommit().GetId(), commitID)
	}
	files := fdsResp.Msg.GetFileDescriptorSet().GetFile()
	if len(files) != 2 || files[0].GetName() != "google/protobuf/timestamp.proto" || files[1].GetName() != "weather/v1/weather.proto" {
		t.Fatalf("unexpected FDS files: %v", files)
	}

	httpClient.CloseIdleConnections()
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("serve exit=%d stderr=%q", code, stderr.String())
	}
}
