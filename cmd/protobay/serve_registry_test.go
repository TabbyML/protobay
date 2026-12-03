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
	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/owner/v1/ownerv1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	ownerv1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/owner/v1"
	"connectrpc.com/connect"
)

// TestServeMountsRegistryServices starts `protobay serve` on real sqlite + blobfs
// storage and exercises the T005 Module, Upload and Owner services.
func TestServeMountsRegistryServices(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "protobay.yaml")
	cfgYAML := fmt.Sprintf("server:\n  addr: %q\n  public_host: \"bsr.test\"\n  shutdown_timeout: 2s\nstorage:\n  data_dir: %q\n", addr, filepath.Join(dir, "data"))
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	const adminSecret = "serve-registry-admin-token"
	t.Setenv("PROTOBAY_ADMIN_TOKEN", adminSecret)
	t.Setenv("PROTOBAY_STORAGE_SQLITE_PATH", "")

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

	uploads := modulev1connect.NewUploadServiceClient(httpClient, baseURL)
	uploadReq := connect.NewRequest(&modulev1.UploadRequest{Contents: []*modulev1.UploadRequest_Content{{
		ModuleRef: &modulev1.ModuleRef{Value: &modulev1.ModuleRef_Name_{Name: &modulev1.ModuleRef_Name{Owner: "acme", Module: "weather"}}},
		Files:     []*modulev1.File{{Path: "weather.proto", Content: []byte("syntax = \"proto3\";\n")}},
	}}})
	authed(uploadReq)
	up, err := uploads.Upload(ctx, uploadReq)
	if err != nil || len(up.Msg.GetCommits()) != 1 {
		t.Fatalf("Upload: %v, %v", up, err)
	}

	owners := ownerv1connect.NewOwnerServiceClient(httpClient, baseURL)
	ownersResp, err := owners.GetOwners(ctx, connect.NewRequest(&ownerv1.GetOwnersRequest{OwnerRefs: []*ownerv1.OwnerRef{
		{Value: &ownerv1.OwnerRef_Name{Name: "acme"}},
	}}))
	if err != nil || ownersResp.Msg.GetOwners()[0].GetOrganization().GetName() != "acme" {
		t.Fatalf("GetOwners: %v, %v", ownersResp, err)
	}

	// T010: OrganizationService and the /api/v1/ membership JSON API are mounted.
	orgs := ownerv1connect.NewOrganizationServiceClient(httpClient, baseURL)
	orgsResp, err := orgs.GetOrganizations(ctx, connect.NewRequest(&ownerv1.GetOrganizationsRequest{OrganizationRefs: []*ownerv1.OrganizationRef{
		{Value: &ownerv1.OrganizationRef_Name{Name: "acme"}},
	}}))
	if err != nil || orgsResp.Msg.GetOrganizations()[0].GetName() != "acme" {
		t.Fatalf("GetOrganizations: %v, %v", orgsResp, err)
	}
	putReq, _ := http.NewRequestWithContext(ctx, http.MethodPut, baseURL+"/api/v1/orgs/acme/members/admin", strings.NewReader(`{"role":"owner"}`))
	putResp, err := httpClient.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous PUT member status = %d, want 401", putResp.StatusCode)
	}
	putReq, _ = http.NewRequestWithContext(ctx, http.MethodPut, baseURL+"/api/v1/orgs/acme/members/admin", strings.NewReader(`{"role":"owner"}`))
	putReq.Header.Set("Authorization", "Bearer "+adminSecret)
	putResp, err = httpClient.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("admin PUT member status = %d, want 200", putResp.StatusCode)
	}
	listResp, err := httpClient.Get(baseURL + "/api/v1/orgs/acme/members")
	if err != nil {
		t.Fatal(err)
	}
	listBody, _ := io.ReadAll(listResp.Body)
	_ = listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK || !strings.Contains(string(listBody), `"username":"admin"`) {
		t.Fatalf("GET members = %d %s", listResp.StatusCode, listBody)
	}

	httpClient.CloseIdleConnections()
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("serve exit=%d stderr=%q", code, stderr.String())
	}
}

func TestServeEnforcesWriteRateLimit(t *testing.T) {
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
  write_rate_limit:
    requests: 1
    window: 1m
`, addr, filepath.Join(dir, "data"))
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	const adminSecret = "serve-ratelimit-admin-token"
	t.Setenv("PROTOBAY_ADMIN_TOKEN", adminSecret)
	t.Setenv("PROTOBAY_STORAGE_SQLITE_PATH", "")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- defaultCLI().run(ctx, []string{"serve", "--config", cfgPath}, io.Discard, &stderr) }()

	baseURL := "http://" + addr
	httpClient := &http.Client{}
	defer httpClient.CloseIdleConnections()
	waitForReady(t, httpClient, baseURL+"/readyz")

	modules := modulev1connect.NewModuleServiceClient(httpClient, baseURL)
	req1 := connect.NewRequest(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef: &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "acme"}},
		Name:     "m1",
	}}})
	req1.Header().Set("Authorization", "Bearer "+adminSecret)
	if _, err := modules.CreateModules(ctx, req1); err != nil {
		t.Fatalf("1st CreateModules: %v", err)
	}

	req2 := connect.NewRequest(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef: &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "acme"}},
		Name:     "m2",
	}}})
	req2.Header().Set("Authorization", "Bearer "+adminSecret)
	_, err = modules.CreateModules(ctx, req2)
	if err == nil || connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("2nd CreateModules err = %v, want CodeResourceExhausted", err)
	}
	if ce, ok := err.(*connect.Error); !ok || ce.Meta().Get("Retry-After") == "" {
		t.Fatalf("2nd CreateModules missing Retry-After meta: %v", err)
	}

	// Read still succeeds while throttled.
	getReq := connect.NewRequest(&modulev1.GetModulesRequest{ModuleRefs: []*modulev1.ModuleRef{{
		Value: &modulev1.ModuleRef_Name_{Name: &modulev1.ModuleRef_Name{Owner: "acme", Module: "m1"}},
	}}})
	getReq.Header().Set("Authorization", "Bearer "+adminSecret)
	if _, err := modules.GetModules(ctx, getReq); err != nil {
		t.Fatalf("GetModules while throttled: %v", err)
	}

	httpClient.CloseIdleConnections()
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("serve exit=%d stderr=%q", code, stderr.String())
	}
}

func TestServeEnforcesQuotas(t *testing.T) {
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
  quotas:
    max_modules_per_user: 1
    max_stored_bytes_per_user: 40
`, addr, filepath.Join(dir, "data"))
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	const adminSecret = "serve-quotas-admin-token"
	t.Setenv("PROTOBAY_ADMIN_TOKEN", adminSecret)
	t.Setenv("PROTOBAY_STORAGE_SQLITE_PATH", "")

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
	uploads := modulev1connect.NewUploadServiceClient(httpClient, baseURL)

	// Admin user creates 1 module under own user account (1/1).
	req1 := connect.NewRequest(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef: &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "admin"}},
		Name:     "m1",
	}}})
	authed(req1)
	if _, err := modules.CreateModules(ctx, req1); err != nil {
		t.Fatalf("1st CreateModules: %v", err)
	}

	// 2nd module under admin user exceeds max_modules_per_user.
	req2 := connect.NewRequest(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef: &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "admin"}},
		Name:     "m2",
	}}})
	authed(req2)
	_, err = modules.CreateModules(ctx, req2)
	if err == nil || connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("2nd CreateModules err = %v, want CodeResourceExhausted", err)
	}

	// Upload exceeding max_stored_bytes_per_user (40 bytes) fails with CodeResourceExhausted.
	upReq := connect.NewRequest(&modulev1.UploadRequest{Contents: []*modulev1.UploadRequest_Content{{
		ModuleRef: &modulev1.ModuleRef{Value: &modulev1.ModuleRef_Name_{Name: &modulev1.ModuleRef_Name{Owner: "admin", Module: "m1"}}},
		Files:     []*modulev1.File{{Path: "big.proto", Content: []byte("syntax = \"proto3\";\npackage big.v1;\nmessage Big {}\n")}},
	}}})
	authed(upReq)
	_, err = uploads.Upload(ctx, upReq)
	if err == nil || connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("oversized Upload err = %v, want CodeResourceExhausted", err)
	}

	httpClient.CloseIdleConnections()
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("serve exit=%d stderr=%q", code, stderr.String())
	}
}

func TestServeEnforcesRestrictPublicToAdmins(t *testing.T) {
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
  restrict_public_to_admins: true
`, addr, filepath.Join(dir, "data"))
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	const adminSecret = "serve-restrict-public-admin-token"
	t.Setenv("PROTOBAY_ADMIN_TOKEN", adminSecret)
	t.Setenv("PROTOBAY_STORAGE_SQLITE_PATH", "")

	// Provision a non-admin user and API token via CLI before starting serve.
	var cliOut, cliErr bytes.Buffer
	if code := defaultCLI().run(context.Background(), []string{"user", "create", "alice", "--config", cfgPath}, &cliOut, &cliErr); code != 0 {
		t.Fatalf("user create alice exit=%d stderr=%q", code, cliErr.String())
	}
	cliOut.Reset()
	cliErr.Reset()
	if code := defaultCLI().run(context.Background(), []string{"token", "create", "--user", "alice", "--config", cfgPath}, &cliOut, &cliErr); code != 0 {
		t.Fatalf("token create alice exit=%d stderr=%q", code, cliErr.String())
	}
	aliceToken := strings.TrimSpace(cliOut.String())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- defaultCLI().run(ctx, []string{"serve", "--config", cfgPath}, io.Discard, &stderr) }()

	baseURL := "http://" + addr
	httpClient := &http.Client{}
	defer httpClient.CloseIdleConnections()
	waitForReady(t, httpClient, baseURL+"/readyz")

	modules := modulev1connect.NewModuleServiceClient(httpClient, baseURL)

	// Non-admin cannot create a public module.
	pubCreateReq := connect.NewRequest(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef:   &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "alice"}},
		Name:       "publicmod",
		Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC,
	}}})
	pubCreateReq.Header().Set("Authorization", "Bearer "+aliceToken)
	_, err = modules.CreateModules(ctx, pubCreateReq)
	if err == nil || connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("non-admin public CreateModules err = %v, want CodePermissionDenied", err)
	}

	// Non-admin can create a private module.
	privCreateReq := connect.NewRequest(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef:   &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "alice"}},
		Name:       "privmod",
		Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PRIVATE,
	}}})
	privCreateReq.Header().Set("Authorization", "Bearer "+aliceToken)
	if _, err := modules.CreateModules(ctx, privCreateReq); err != nil {
		t.Fatalf("non-admin private CreateModules: %v", err)
	}

	// Non-admin cannot publish the private module as public.
	pubVis := modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC
	pubUpdateReq := connect.NewRequest(&modulev1.UpdateModulesRequest{Values: []*modulev1.UpdateModulesRequest_Value{{
		ModuleRef:  &modulev1.ModuleRef{Value: &modulev1.ModuleRef_Name_{Name: &modulev1.ModuleRef_Name{Owner: "alice", Module: "privmod"}}},
		Visibility: &pubVis,
	}}})
	pubUpdateReq.Header().Set("Authorization", "Bearer "+aliceToken)
	_, err = modules.UpdateModules(ctx, pubUpdateReq)
	if err == nil || connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("non-admin public UpdateModules err = %v, want CodePermissionDenied", err)
	}

	// Admin can create a public module and publish alice's private module as public.
	adminCreateReq := connect.NewRequest(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef:   &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "admin"}},
		Name:       "official",
		Visibility: modulev1.ModuleVisibility_MODULE_VISIBILITY_PUBLIC,
	}}})
	adminCreateReq.Header().Set("Authorization", "Bearer "+adminSecret)
	if _, err := modules.CreateModules(ctx, adminCreateReq); err != nil {
		t.Fatalf("admin public CreateModules: %v", err)
	}

	adminUpdateReq := connect.NewRequest(&modulev1.UpdateModulesRequest{Values: []*modulev1.UpdateModulesRequest_Value{{
		ModuleRef:  &modulev1.ModuleRef{Value: &modulev1.ModuleRef_Name_{Name: &modulev1.ModuleRef_Name{Owner: "alice", Module: "privmod"}}},
		Visibility: &pubVis,
	}}})
	adminUpdateReq.Header().Set("Authorization", "Bearer "+adminSecret)
	if _, err := modules.UpdateModules(ctx, adminUpdateReq); err != nil {
		t.Fatalf("admin public UpdateModules: %v", err)
	}

	httpClient.CloseIdleConnections()
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("serve exit=%d stderr=%q", code, stderr.String())
	}
}
