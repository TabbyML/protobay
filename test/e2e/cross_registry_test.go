//go:build e2e

package e2e

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	"connectrpc.com/connect"
)

// protobayInstance manages one TLS protobay server process that can be stopped
// and restarted on the same 127.0.0.1:<port> address.
type protobayInstance struct {
	name       string
	host       string
	baseURL    string
	bin        string
	configPath string
	env        []string
	httpClient *http.Client
	serverLog  *lockedBuffer

	cancel context.CancelFunc
	cmd    *exec.Cmd
}

func startProtobayInstance(
	t *testing.T,
	name string,
	bin string,
	certFile, keyFile, caFile string,
	configYAML string,
	users []string,
) (*protobayInstance, map[string]string) {
	t.Helper()
	port := freePort(t)
	return startProtobayInstanceOnPort(t, name, bin, port, certFile, keyFile, caFile, configYAML, users)
}

func startProtobayInstanceOnPort(
	t *testing.T,
	name string,
	bin string,
	port int,
	certFile, keyFile, caFile string,
	configYAML string,
	users []string,
) (*protobayInstance, map[string]string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	host := fmt.Sprintf("127.0.0.1:%d", port)
	dataDir := filepath.Join(dir, "data")
	configPath := ""
	if configYAML != "" {
		configPath = filepath.Join(dir, "protobay.yaml")
		if err := os.WriteFile(configPath, []byte(configYAML), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	env := append(os.Environ(),
		"PROTOBAY_SERVER_ADDR="+host,
		"PROTOBAY_SERVER_PUBLIC_HOST="+host,
		"PROTOBAY_SERVER_TLS_CERT_FILE="+certFile,
		"PROTOBAY_SERVER_TLS_KEY_FILE="+keyFile,
		"PROTOBAY_STORAGE_DATA_DIR="+dataDir,
		"PROTOBAY_ADMIN_TOKEN=protobay_e2e_admin_"+name,
		"PROTOBAY_AUTH_ALLOW_ANONYMOUS_READ=true",
		"PROTOBAY_REGISTRY_VALIDATE_ON_UPLOAD=true",
		"PROTOBAY_LOG_LEVEL=debug",
	)

	pool := x509.NewCertPool()
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	pool.AppendCertsFromPEM(caPEM)
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: pool},
		ForceAttemptHTTP2: true,
	}
	t.Cleanup(transport.CloseIdleConnections)

	inst := &protobayInstance{
		name:       name,
		host:       host,
		baseURL:    "https://" + host,
		bin:        bin,
		configPath: configPath,
		env:        env,
		httpClient: &http.Client{Transport: transport, Timeout: 30 * time.Second},
		serverLog:  &lockedBuffer{},
	}

	tokens := make(map[string]string, len(users))
	for _, u := range users {
		inst.cli(t, "user", "create", u)
		tokens[u] = inst.cli(t, "token", "create", "--user", u, "--note", "e2e")
	}

	inst.start(t)
	t.Cleanup(func() {
		inst.stop()
		if t.Failed() {
			t.Logf("[%s] protobay server log:\n%s", inst.name, inst.serverLog.String())
		}
	})
	return inst, tokens
}

func (inst *protobayInstance) cli(t *testing.T, args ...string) string {
	t.Helper()
	if inst.configPath != "" {
		args = append(args, "--config", inst.configPath)
	}
	cmd := exec.Command(inst.bin, args...)
	cmd.Env = inst.env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("[%s] protobay %v: %v\n%s", inst.name, args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (inst *protobayInstance) start(t *testing.T) {
	t.Helper()
	if inst.cmd != nil {
		return
	}
	args := []string{"serve"}
	if inst.configPath != "" {
		args = append(args, "--config", inst.configPath)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, inst.bin, args...)
	cmd.Env = inst.env
	cmd.Stdout = inst.serverLog
	cmd.Stderr = inst.serverLog
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 10 * time.Second
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("[%s] start protobay serve: %v", inst.name, err)
	}
	inst.cancel = cancel
	inst.cmd = cmd

	deadline := time.Now().Add(30 * time.Second)
	for {
		resp, err := inst.httpClient.Get(inst.baseURL + "/readyz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("[%s] not ready at %s: last err=%v\nlog:\n%s", inst.name, inst.baseURL, err, inst.serverLog.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (inst *protobayInstance) stop() {
	if inst.cmd == nil {
		return
	}
	inst.cancel()
	_ = inst.cmd.Wait()
	inst.cmd = nil
	inst.cancel = nil
}

// TestCrossRegistry exercises real buf CLI cross-registry dependency flows
// across two local TLS protobay instances (upstream + downstream):
//  1. Push ext/types to upstream.
//  2. Create acme/app on downstream depending on upstream's ext/types.
//  3. buf dep update + buf push to downstream (v1beta1 UploadService + upstream fetch + B5 verify).
//  4. Shut down upstream; call downstream GetFileDescriptorSet to prove offline compilation.
//  5. Restart upstream; cold-cache consumer depending on downstream/acme/app runs buf dep update + buf build.
//  6. Negative case: pushing a module referencing a non-allowlisted upstream host fails cleanly.
func TestCrossRegistry(t *testing.T) {
	bufBin := lookupBuf(t)
	root := t.TempDir()
	workDir := filepath.Join(root, "work")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}

	protobayBin := filepath.Join(root, "bin", "protobay")
	build := exec.Command("go", "build", "-o", protobayBin, "github.com/icycodes/protobay/cmd/protobay")
	build.Dir = repoRoot(t)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build protobay: %v\n%s", err, out)
	}

	// Shared throwaway CA + leaf cert (valid for 127.0.0.1 and localhost) so one
	// SSL_CERT_FILE trusts every local protobay instance in this test.
	certFile, keyFile, caFile := writeTLSFiles(t, filepath.Join(root, "tls"))

	upstream, upTokens := startProtobayInstance(t, "upstream", protobayBin, certFile, keyFile, caFile, "", []string{"ext"})
	rogue, rogueTokens := startProtobayInstance(t, "rogue", protobayBin, certFile, keyFile, caFile, "", []string{"rogue"})

	downstreamCfg := fmt.Sprintf(`registry:
  upstreams:
    enabled: true
    allow_private_ips: true
    registries:
      - host: %q
        scheme: "https"
        insecure_skip_verify: true
`, upstream.host)
	downstream, downTokens := startProtobayInstance(t, "downstream", protobayBin, certFile, keyFile, caFile, downstreamCfg, []string{"acme"})

	newProfile := func(name, publicRegistry string) *bufProfile {
		t.Helper()
		home := filepath.Join(workDir, "home-"+name)
		for _, sub := range []string{"config", "cache"} {
			if err := os.MkdirAll(filepath.Join(home, sub), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		var extraEnv []string
		if publicRegistry != "" {
			// buf CLI hardcodes buf.build as the only external registry allowed in
			// federated pushes unless overridden via BUF_TESTING_PUBLIC_REGISTRY.
			extraEnv = append(extraEnv, "BUF_TESTING_PUBLIC_REGISTRY="+publicRegistry)
		}
		return &bufProfile{
			name:     name,
			h:        &harness{bufBin: bufBin, caFile: caFile, workDir: workDir},
			home:     home,
			extraEnv: extraEnv,
		}
	}
	loginHost := func(t *testing.T, p *bufProfile, host, token string) {
		t.Helper()
		res := p.run(t, p.home, token+"\n", "registry", "login", host, "--token-stdin")
		if res.err != nil {
			t.Fatalf("[%s] login to %s failed: %s", p.name, host, res)
		}
	}

	publisher := newProfile("publisher", upstream.host)
	loginHost(t, publisher, upstream.host, upTokens["ext"])
	loginHost(t, publisher, downstream.host, downTokens["acme"])

	var extCommitID string
	var appCommitID string

	t.Run("01_push_upstream_ext_types", func(t *testing.T) {
		extDir := filepath.Join(workDir, "ext-types")
		writeFile(t, extDir, "buf.yaml", fmt.Sprintf(
			"version: v2\nmodules:\n  - path: .\n    name: %s/ext/types\n", upstream.host))
		writeFile(t, extDir, "ext/v1/types.proto", `syntax = "proto3";

package ext.v1;

// SharedType is hosted on the upstream registry.
message SharedType {
  string id = 1;
  string label = 2;
}
`)
		res := publisher.mustRun(t, extDir, "push", "--create", "--create-visibility", "public")
		extCommitID = pushedCommitID(t, &harness{host: upstream.host}, res, "ext", "types")
		t.Logf("pushed %s/ext/types:%s", upstream.host, extCommitID)
	})

	t.Run("02_dep_update_and_push_downstream_acme_app", func(t *testing.T) {
		appDir := filepath.Join(workDir, "acme-app")
		writeFile(t, appDir, "buf.yaml", fmt.Sprintf(
			"version: v2\nmodules:\n  - path: .\n    name: %s/acme/app\ndeps:\n  - %s/ext/types\n",
			downstream.host, upstream.host))
		writeFile(t, appDir, "acme/app/v1/app.proto", `syntax = "proto3";

package acme.app.v1;

import "ext/v1/types.proto";

// AppItem embeds a type from the upstream registry.
message AppItem {
  string name = 1;
  ext.v1.SharedType shared = 2;
}
`)
		publisher.mustRun(t, appDir, "dep", "update")
		dep := lockDep(t, appDir, upstream.host+"/ext/types")
		if dep.Commit != extCommitID {
			t.Fatalf("buf.lock ext/types commit = %s, want %s", dep.Commit, extCommitID)
		}
		publisher.mustRun(t, appDir, "build")

		res := publisher.mustRun(t, appDir, "push", "--create", "--create-visibility", "public")
		appCommitID = pushedCommitID(t, &harness{host: downstream.host}, res, "acme", "app")
		t.Logf("pushed %s/acme/app:%s", downstream.host, appCommitID)

		// Verify downstream GraphService reports ext/types in RegistryCommitIds.
		graphClient := modulev1connect.NewGraphServiceClient(downstream.httpClient, downstream.baseURL, bearer(downTokens["acme"]))
		gResp, err := graphClient.GetGraph(context.Background(), connect.NewRequest(&modulev1.GetGraphRequest{
			ResourceRefs: []*modulev1.ResourceRef{{
				Value: &modulev1.ResourceRef_Id{Id: appCommitID},
			}},
		}))
		if err != nil {
			t.Fatalf("downstream GetGraph: %v", err)
		}
		g := gResp.Msg.GetGraph()
		foundExt := false
		for _, rc := range g.GetRegistryCommitIds() {
			if rc.GetRegistry() == upstream.host && rc.GetCommitId() == extCommitID {
				foundExt = true
				break
			}
		}
		if !foundExt {
			t.Fatalf("downstream GetGraph missing RegistryCommitId %s/%s: got %v", upstream.host, extCommitID, g.GetRegistryCommitIds())
		}
		assertEdge(t, g, appCommitID, extCommitID)

		// Verify downstream Web UI renders the external dependency cleanly.
		resp, err := downstream.httpClient.Get(downstream.baseURL + "/acme/app/deps/main")
		if err != nil {
			t.Fatalf("GET /acme/app/deps/main: %v", err)
		}
		defer resp.Body.Close()
		bodyBytes, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read /acme/app/deps/main: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /acme/app/deps/main = %d, want 200", resp.StatusCode)
		}
		body := string(bodyBytes)
		for _, want := range []string{upstream.host + "/ext/types", `class="badge external"`, `class="node external"`} {
			if !strings.Contains(body, want) {
				t.Fatalf("GET /acme/app/deps/main missing %q:\n%s", want, body)
			}
		}
	})

	t.Run("03_offline_fds_compilation_with_upstream_stopped", func(t *testing.T) {
		upstream.stop()

		// Confirm upstream is actually unreachable before calling FDS.
		if resp, err := upstream.httpClient.Get(upstream.baseURL + "/healthz"); err == nil {
			resp.Body.Close()
			t.Fatal("upstream still responded after stop")
		}

		fdsClient := modulev1connect.NewFileDescriptorSetServiceClient(
			downstream.httpClient, downstream.baseURL, bearer(downTokens["acme"]),
		)
		resp, err := fdsClient.GetFileDescriptorSet(context.Background(), connect.NewRequest(&modulev1.GetFileDescriptorSetRequest{
			ResourceRef: &modulev1.ResourceRef{
				Value: &modulev1.ResourceRef_Name_{
					Name: &modulev1.ResourceRef_Name{Owner: "acme", Module: "app"},
				},
			},
		}))
		if err != nil {
			t.Fatalf("offline GetFileDescriptorSet failed with upstream stopped: %v", err)
		}
		var names []string
		for _, f := range resp.Msg.GetFileDescriptorSet().GetFile() {
			names = append(names, f.GetName())
		}
		for _, want := range []string{"acme/app/v1/app.proto", "ext/v1/types.proto"} {
			if !slices.Contains(names, want) {
				t.Fatalf("FDS files = %v, missing %q", names, want)
			}
		}
		t.Logf("offline FDS compiled cleanly with files: %v", names)
	})

	t.Run("04_consumer_dep_update_and_build_across_both_registries", func(t *testing.T) {
		// Restart upstream on the same port so buf can download ext/types directly
		// after learning about it from downstream's GraphService.
		upstream.start(t)

		consumer := newProfile("consumer", upstream.host)
		consumerDir := filepath.Join(workDir, "consumer")
		writeFile(t, consumerDir, "buf.yaml", fmt.Sprintf(
			"version: v2\nmodules:\n  - path: .\ndeps:\n  - %s/acme/app\n", downstream.host))
		writeFile(t, consumerDir, "consumer/v1/consumer.proto", `syntax = "proto3";

package consumer.v1;

import "acme/app/v1/app.proto";

message Wrapper {
  acme.app.v1.AppItem item = 1;
}
`)
		consumer.mustRun(t, consumerDir, "dep", "update")
		appDep := lockDep(t, consumerDir, downstream.host+"/acme/app")
		if appDep.Commit != appCommitID {
			t.Fatalf("consumer buf.lock acme/app commit = %s, want %s", appDep.Commit, appCommitID)
		}
		extDep := lockDep(t, consumerDir, upstream.host+"/ext/types")
		if extDep.Commit != extCommitID {
			t.Fatalf("consumer buf.lock ext/types commit = %s, want %s", extDep.Commit, extCommitID)
		}
		consumer.mustRun(t, consumerDir, "build")

		// Also verify a cold-cache direct `buf build` of the remote downstream module.
		cold := newProfile("cold-remote-build", upstream.host)
		image := filepath.Join(t.TempDir(), "app.binpb")
		cold.mustRun(t, t.TempDir(), "build", downstream.host+"/acme/app", "-o", image)
		if info, err := os.Stat(image); err != nil || info.Size() == 0 {
			t.Fatalf("remote buf build produced empty/missing image: %v", err)
		}
	})

	t.Run("05_non_allowlisted_upstream_rejected", func(t *testing.T) {
		// Point BUF_TESTING_PUBLIC_REGISTRY at rogue.host so buf CLI sends the
		// v1beta1 UploadRequest to downstream and we exercise downstream's
		// server-side allowlist rejection (not client-side filtering).
		roguePublisher := newProfile("rogue-publisher", rogue.host)
		loginHost(t, roguePublisher, rogue.host, rogueTokens["rogue"])
		loginHost(t, roguePublisher, downstream.host, downTokens["acme"])

		rogueDir := filepath.Join(workDir, "rogue-pkg")
		writeFile(t, rogueDir, "buf.yaml", fmt.Sprintf(
			"version: v2\nmodules:\n  - path: .\n    name: %s/rogue/pkg\n", rogue.host))
		writeFile(t, rogueDir, "rogue/v1/pkg.proto", `syntax = "proto3";

package rogue.v1;

message Secret {
  string value = 1;
}
`)
		roguePublisher.mustRun(t, rogueDir, "push", "--create", "--create-visibility", "public")

		blockedDir := filepath.Join(workDir, "acme-blocked")
		writeFile(t, blockedDir, "buf.yaml", fmt.Sprintf(
			"version: v2\nmodules:\n  - path: .\n    name: %s/acme/blocked\ndeps:\n  - %s/rogue/pkg\n",
			downstream.host, rogue.host))
		writeFile(t, blockedDir, "acme/blocked/v1/blocked.proto", `syntax = "proto3";

package acme.blocked.v1;

import "rogue/v1/pkg.proto";

message Blocked {
  rogue.v1.Secret secret = 1;
}
`)
		roguePublisher.mustRun(t, blockedDir, "dep", "update")
		res := roguePublisher.mustFail(t, blockedDir, "push", "--create", "--create-visibility", "public")
		if !strings.Contains(strings.ToLower(res.stderr), "not allowed") &&
			!strings.Contains(strings.ToLower(res.stderr), "permission_denied") {
			t.Fatalf("expected non-allowlisted upstream rejection, got: %s", res)
		}
	})
}
