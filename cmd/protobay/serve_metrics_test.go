package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	ownerv1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/owner/v1"
	"connectrpc.com/connect"

	"github.com/icycodes/protobay/internal/metrics"
)

func allocAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestServeMetricsDisabledByDefault(t *testing.T) {
	addr := allocAddr(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "protobay.yaml")
	cfgYAML := fmt.Sprintf(`
server:
  addr: %q
  public_host: "bsr.test"
  shutdown_timeout: 2s
storage:
  data_dir: %q
`, addr, filepath.Join(dir, "data"))
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PROTOBAY_STORAGE_SQLITE_PATH", "")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr syncBuffer
	done := make(chan int, 1)
	go func() { done <- defaultCLI().run(ctx, []string{"serve", "--config", cfgPath}, io.Discard, &stderr) }()

	baseURL := "http://" + addr
	httpClient := &http.Client{}
	defer httpClient.CloseIdleConnections()
	waitForReady(t, httpClient, baseURL+"/readyz")

	resp, err := httpClient.Get(baseURL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /metrics status = %d, want 404 when metrics_enabled is default false", resp.StatusCode)
	}

	httpClient.CloseIdleConnections()
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("serve exit=%d stderr=%s", code, stderr.String())
	}
}

func TestServeMetricsMainMuxAndAuditLogs(t *testing.T) {
	addr := allocAddr(t)
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")

	// Seed an orphaned blob older than gc_grace so scheduled blob GC reclaims it.
	orphanDir := filepath.Join(dataDir, "blobs", "shake256", "aa")
	if err := os.MkdirAll(orphanDir, 0o755); err != nil {
		t.Fatal(err)
	}
	orphanContent := []byte("orphan-blob-payload-1234567890")
	orphanPath := filepath.Join(orphanDir, strings.Repeat("a", 128))
	if err := os.WriteFile(orphanPath, orphanContent, 0o644); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(orphanPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(dir, "protobay.yaml")
	cfgYAML := fmt.Sprintf(`
server:
  addr: %q
  public_host: "bsr.test"
  shutdown_timeout: 2s
  metrics_enabled: true
  metrics_addr: ""
storage:
  data_dir: %q
  gc_interval: 50ms
  gc_grace: 1m
registry:
  write_rate_limit:
    requests: 1
    window: 1m
log:
  level: info
  format: json
`, addr, dataDir)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	const adminSecret = "serve-metrics-admin-token"
	t.Setenv("PROTOBAY_ADMIN_TOKEN", adminSecret)
	t.Setenv("PROTOBAY_STORAGE_SQLITE_PATH", "")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr syncBuffer
	done := make(chan int, 1)
	go func() { done <- defaultCLI().run(ctx, []string{"serve", "--config", cfgPath}, io.Discard, &stderr) }()

	baseURL := "http://" + addr
	httpClient := &http.Client{}
	defer httpClient.CloseIdleConnections()
	waitForReady(t, httpClient, baseURL+"/readyz")

	modules := modulev1connect.NewModuleServiceClient(httpClient, baseURL)

	// 1. Unauthenticated RPC (recorded with code="unauthenticated").
	unauthReq := connect.NewRequest(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef: &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "acme"}},
		Name:     "blocked",
	}}})
	unauthReq.Header().Set("Authorization", "Bearer bad-token")
	if _, err := modules.CreateModules(ctx, unauthReq); err == nil {
		t.Fatal("expected unauthenticated error")
	}

	// 2. First authorized write succeeds (consumes the 1 write/window quota).
	createReq1 := connect.NewRequest(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef: &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "acme"}},
		Name:     "weather",
	}}})
	createReq1.Header().Set("Authorization", "Bearer "+adminSecret)
	if _, err := modules.CreateModules(ctx, createReq1); err != nil {
		t.Fatalf("first CreateModules: %v (stderr=%s)", err, stderr.String())
	}

	// 3. Second authorized write is rate-limited (increments protobay_write_rate_limited_total).
	createReq2 := connect.NewRequest(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef: &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "acme"}},
		Name:     "second",
	}}})
	createReq2.Header().Set("Authorization", "Bearer "+adminSecret)
	if _, err := modules.CreateModules(ctx, createReq2); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("second CreateModules err = %v, want ResourceExhausted", err)
	}

	// Wait for at least one scheduled blob GC tick to reclaim the orphaned blob.
	var metricsBody string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := httpClient.Get(baseURL + "/metrics")
		if err != nil {
			t.Fatalf("GET /metrics: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			t.Fatalf("GET /metrics status = %d, want 200", resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); ct != metrics.ContentType {
			_ = resp.Body.Close()
			t.Fatalf("Content-Type = %q, want %q", ct, metrics.ContentType)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		metricsBody = string(raw)
		if strings.Contains(metricsBody, fmt.Sprintf("protobay_blob_gc_reclaimed_bytes_total %d\n", len(orphanContent))) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	const createProc = modulev1connect.ModuleServiceCreateModulesProcedure
	for _, want := range []string{
		`protobay_rpc_requests_total{procedure="` + createProc + `",code="ok"} 1`,
		`protobay_rpc_requests_total{procedure="` + createProc + `",code="unauthenticated"} 1`,
		`protobay_rpc_requests_total{procedure="` + createProc + `",code="resource_exhausted"} 1`,
		`protobay_rpc_duration_seconds_count{procedure="` + createProc + `"} 3`,
		`protobay_write_rate_limited_total 1`,
		`protobay_blob_gc_runs_total{outcome="ok"} `,
		fmt.Sprintf("protobay_blob_gc_reclaimed_bytes_total %d\n", len(orphanContent)),
	} {
		if !strings.Contains(metricsBody, want) {
			t.Errorf("metrics output missing %q:\n%s", want, metricsBody)
		}
	}

	httpClient.CloseIdleConnections()
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("serve exit=%d stderr=%s", code, stderr.String())
	}

	// Verify structured JSON audit log for module.create was emitted on stderr.
	foundAudit := false
	for _, line := range strings.Split(strings.TrimSpace(stderr.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if rec["audit"] == true &&
			rec["actor"] == "admin" &&
			rec["action"] == "module.create" &&
			rec["target"] == "module:acme/weather" &&
			rec["outcome"] == "success" {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatalf("expected module.create audit record in JSON stderr logs:\n%s", stderr.String())
	}
}

func TestServeMetricsDedicatedListener(t *testing.T) {
	addr := allocAddr(t)
	metricsAddr := allocAddr(t)
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "protobay.yaml")
	cfgYAML := fmt.Sprintf(`
server:
  addr: %q
  public_host: "bsr.test"
  shutdown_timeout: 2s
  metrics_enabled: true
  metrics_addr: %q
storage:
  data_dir: %q
`, addr, metricsAddr, filepath.Join(dir, "data"))
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	const adminSecret = "serve-metrics-dedicated-token"
	t.Setenv("PROTOBAY_ADMIN_TOKEN", adminSecret)
	t.Setenv("PROTOBAY_STORAGE_SQLITE_PATH", "")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr syncBuffer
	done := make(chan int, 1)
	go func() { done <- defaultCLI().run(ctx, []string{"serve", "--config", cfgPath}, io.Discard, &stderr) }()

	baseURL := "http://" + addr
	metricsURL := "http://" + metricsAddr
	httpClient := &http.Client{}
	defer httpClient.CloseIdleConnections()
	waitForReady(t, httpClient, baseURL+"/readyz")

	// Main server must NOT expose /metrics when metrics_addr is set.
	mainResp, err := httpClient.Get(baseURL + "/metrics")
	if err != nil {
		t.Fatalf("GET main /metrics: %v", err)
	}
	_ = mainResp.Body.Close()
	if mainResp.StatusCode != http.StatusNotFound {
		t.Fatalf("main /metrics status = %d, want 404", mainResp.StatusCode)
	}

	// Trigger one RPC on main server, then scrape dedicated metrics_addr.
	modules := modulev1connect.NewModuleServiceClient(httpClient, baseURL)
	createReq := connect.NewRequest(&modulev1.CreateModulesRequest{Values: []*modulev1.CreateModulesRequest_Value{{
		OwnerRef: &ownerv1.OwnerRef{Value: &ownerv1.OwnerRef_Name{Name: "acme"}},
		Name:     "dedicated",
	}}})
	createReq.Header().Set("Authorization", "Bearer "+adminSecret)
	if _, err := modules.CreateModules(ctx, createReq); err != nil {
		t.Fatalf("CreateModules: %v", err)
	}

	resp, err := httpClient.Get(metricsURL + "/metrics")
	if err != nil {
		t.Fatalf("GET dedicated /metrics: %v", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dedicated /metrics status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != metrics.ContentType {
		t.Fatalf("dedicated /metrics Content-Type = %q, want %q", ct, metrics.ContentType)
	}
	const createProc = modulev1connect.ModuleServiceCreateModulesProcedure
	if want := `protobay_rpc_requests_total{procedure="` + createProc + `",code="ok"} 1`; !strings.Contains(string(raw), want) {
		t.Fatalf("dedicated /metrics missing %q:\n%s", want, raw)
	}

	httpClient.CloseIdleConnections()
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("serve exit=%d stderr=%s", code, stderr.String())
	}
}
