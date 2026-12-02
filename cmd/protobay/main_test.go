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

	"github.com/icycodes/protobay/internal/config"
	"github.com/icycodes/protobay/internal/storage/blobs3/s3mock"
)

func TestMetadataStoreLabel(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  config.Storage
		want string
	}{
		{"sqlite default path", config.Storage{DataDir: "/data", Metadata: config.MetadataStorage{Backend: "sqlite"}},
			"sqlite " + filepath.Join("/data", "protobay.db")},
		{"sqlite explicit path", config.Storage{SQLitePath: "/x/meta.db", Metadata: config.MetadataStorage{Backend: "sqlite"}},
			"sqlite /x/meta.db"},
		{"postgres url", config.Storage{Metadata: config.MetadataStorage{Backend: "postgres",
			DSN: "postgres://protobay:s3cret@db.example.com:5433/registry?sslmode=disable&pool_max_conns=10"}},
			"postgres db.example.com/registry"},
		{"postgres keyword/value", config.Storage{Metadata: config.MetadataStorage{Backend: "postgres",
			DSN: "host=db.internal user=protobay password=s3cret dbname=meta sslmode=disable"}},
			"postgres db.internal/meta"},
		{"postgres unparsable", config.Storage{Metadata: config.MetadataStorage{Backend: "postgres",
			DSN: "postgres://protobay:s3cret@db:notaport/x"}},
			"postgres (unparsable dsn)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := metadataStoreLabel(tc.cfg)
			if got != tc.want {
				t.Fatalf("metadataStoreLabel = %q, want %q", got, tc.want)
			}
			if strings.Contains(got, "s3cret") {
				t.Fatalf("metadataStoreLabel leaked the password: %q", got)
			}
		})
	}
}

func TestSessionSecretWarning(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		name string
		cfg  config.WebUI
		want string
	}{
		{"disabled and unset", config.WebUI{}, ""},
		{"disabled and set", config.WebUI{SessionSecret: secret}, ""},
		{"enabled and unset", config.WebUI{Enabled: true}, "webui.session_secret"},
		{"enabled and set", config.WebUI{Enabled: true, SessionSecret: secret}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := sessionSecretWarning(tc.cfg)
			if tc.want == "" {
				if got != "" {
					t.Fatalf("sessionSecretWarning = %q, want no warning", got)
				}
				return
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("sessionSecretWarning = %q, want it to mention %q", got, tc.want)
			}
		})
	}
}

func TestRunMigrateCreatesDatabase(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	configPath := filepath.Join(dir, "protobay.yaml")
	if err := os.WriteFile(configPath, []byte("storage:\n  data_dir: "+dataDir+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PROTOBAY_STORAGE_SQLITE_PATH", "")

	for i := 0; i < 2; i++ { // second run is a no-op
		var stdout, stderr bytes.Buffer
		if code := run([]string{"migrate", "--config", configPath}, &stdout, &stderr); code != 0 {
			t.Fatalf("migrate run %d exit = %d, stderr: %s", i, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), filepath.Join(dataDir, "protobay.db")) {
			t.Fatalf("migrate stdout = %q", stdout.String())
		}
	}
	if _, err := os.Stat(filepath.Join(dataDir, "protobay.db")); err != nil {
		t.Fatalf("database not created: %v", err)
	}
}

func TestServeWithS3BlobStore(t *testing.T) {
	mock := s3mock.New()
	defer mock.Close()
	mock.CreateBucket("protobay-test-bucket")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "protobay.yaml")
	sqliteFile := filepath.Join(dir, "protobay.db")
	cfgYAML := fmt.Sprintf("server:\n  addr: %q\n  public_host: \"bsr.test\"\n  shutdown_timeout: 2s\nstorage:\n  data_dir: \"\"\n  sqlite_path: %q\n", addr, sqliteFile)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	const (
		adminSecret = "serve-s3-admin-token"
		s3Secret    = "s3-secret-must-never-be-logged"
	)
	t.Setenv("PROTOBAY_ADMIN_TOKEN", adminSecret)
	t.Setenv("PROTOBAY_STORAGE_BLOBS_BACKEND", "s3")
	t.Setenv("PROTOBAY_STORAGE_BLOBS_S3_BUCKET", "protobay-test-bucket")
	t.Setenv("PROTOBAY_STORAGE_BLOBS_S3_REGION", "us-east-1")
	t.Setenv("PROTOBAY_STORAGE_BLOBS_S3_ENDPOINT", mock.URL())
	t.Setenv("PROTOBAY_STORAGE_BLOBS_S3_USE_PATH_STYLE", "true")
	t.Setenv("PROTOBAY_STORAGE_BLOBS_S3_PREFIX", "e2e")
	t.Setenv("PROTOBAY_STORAGE_BLOBS_S3_ACCESS_KEY_ID", "AKIASERVETEST")
	t.Setenv("PROTOBAY_STORAGE_BLOBS_S3_SECRET_ACCESS_KEY", s3Secret)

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
		OwnerRef: &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "acme"}},
		Name:     "weather",
	}}})
	authed(createReq)
	if _, err := modules.CreateModules(ctx, createReq); err != nil {
		t.Fatalf("CreateModules: %v (stderr %s)", err, stderr.String())
	}

	protoContent := []byte("syntax = \"proto3\";\npackage acme.weather.v1;\n")
	uploads := modulev1connect.NewUploadServiceClient(httpClient, baseURL)
	uploadReq := connect.NewRequest(&modulev1.UploadRequest{Contents: []*modulev1.UploadRequest_Content{{
		ModuleRef: &modulev1.ModuleRef{Value: &modulev1.ModuleRef_Name_{Name: &modulev1.ModuleRef_Name{Owner: "acme", Module: "weather"}}},
		Files:     []*modulev1.File{{Path: "weather.proto", Content: protoContent}},
	}}})
	authed(uploadReq)
	up, err := uploads.Upload(ctx, uploadReq)
	if err != nil || len(up.Msg.GetCommits()) != 1 {
		t.Fatalf("Upload: %v, %v", up, err)
	}

	objs := mock.Objects()
	if len(objs) == 0 {
		t.Fatal("expected objects stored in s3mock after Upload, got 0")
	}
	foundProto := false
	for k, v := range objs {
		if !strings.HasPrefix(k, "e2e/shake256/") {
			t.Errorf("stored object key %q does not have expected prefix e2e/shake256/", k)
		}
		if bytes.Equal(v, protoContent) {
			foundProto = true
		}
	}
	if !foundProto {
		t.Fatal("uploaded proto content not found in s3mock objects")
	}
	if mock.SawChecksumOrChunked() {
		t.Fatal("s3mock observed disallowed checksum/chunked headers during serve")
	}
	if !strings.Contains(mock.LastAuthorization(), "AKIASERVETEST") {
		t.Fatalf("LastAuthorization = %q, want AKIASERVETEST", mock.LastAuthorization())
	}

	// Verify download reads back from S3.
	downloads := modulev1connect.NewDownloadServiceClient(httpClient, baseURL)
	dlReq := connect.NewRequest(&modulev1.DownloadRequest{Values: []*modulev1.DownloadRequest_Value{{
		ResourceRef: &modulev1.ResourceRef{Value: &modulev1.ResourceRef_Id{Id: up.Msg.GetCommits()[0].GetId()}},
	}}})
	authed(dlReq)
	dlResp, err := downloads.Download(ctx, dlReq)
	if err != nil {
		t.Fatalf("Download: %v", err)
	}
	if got := dlResp.Msg.GetContents()[0].GetFiles()[0].GetContent(); !bytes.Equal(got, protoContent) {
		t.Fatalf("Download content = %q, want %q", got, protoContent)
	}

	httpClient.CloseIdleConnections()
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("serve exit=%d stderr=%q", code, stderr.String())
	}
	if strings.Contains(stderr.String(), s3Secret) {
		t.Fatalf("server logs leaked S3 secret access key: %s", stderr.String())
	}
}
