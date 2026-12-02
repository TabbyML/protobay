//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"text/template"
	"time"

	"connectrpc.com/connect"
)

// bufInstallHint is printed when the buf CLI is not available. Keep the
// version in sync with BUF_VERSION in the Makefile.
const bufInstallHint = "buf CLI not found; install the pinned version with " +
	"`go install github.com/bufbuild/buf/cmd/buf@v1.75.0` or set $BUF_BIN"

// harness owns one running protobay server and the credentials minted for it.
type harness struct {
	bufBin string
	// host is the port-qualified public host buf dials, e.g. "localhost:41234".
	host       string
	baseURL    string
	caFile     string
	httpClient *http.Client

	adminToken string
	acmeToken  string
	otherToken string

	// protobayBin and protobayEnv run protobay CLI subcommands against the server's
	// configuration (same data directory / database as the running server).
	protobayBin string
	protobayEnv []string

	serverLog *lockedBuffer
	// workDir outlives individual subtests so fixtures copied in one
	// scenario can be reused by later ones.
	workDir string
}

// bufProfile is an isolated buf user environment: its own HOME, netrc,
// config and cache directories, so profiles never share credentials or
// cached modules with each other or with the developer's machine.
type bufProfile struct {
	name string
	h    *harness
	home string
	// extraEnv is appended to the isolated environment, e.g. BUF_TOKEN.
	extraEnv []string
}

// lockedBuffer collects subprocess output that is written concurrently.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// lookupBuf returns the buf binary path or skips the test.
func lookupBuf(t *testing.T) string {
	t.Helper()
	if bin := os.Getenv("BUF_BIN"); bin != "" {
		if _, err := os.Stat(bin); err != nil {
			t.Skipf("BUF_BIN=%q: %v; %s", bin, err, bufInstallHint)
		}
		return bin
	}
	bin, err := exec.LookPath("buf")
	if err != nil {
		t.Skip(bufInstallHint)
	}
	return bin
}

// harnessOptions customizes the protobay server started by newHarnessWith.
type harnessOptions struct {
	// env holds extra PROTOBAY_* variables appended after the harness defaults,
	// e.g. to select the s3 blob backend or the postgres metadata backend.
	env []string
}

// newHarness builds protobay, provisions users and tokens, and starts the server
// with TLS on a random localhost port. Everything lives under t.TempDir().
func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessWith(t, harnessOptions{})
}

// newHarnessWith is newHarness with extra server configuration.
func newHarnessWith(t *testing.T, opts harnessOptions) *harness {
	t.Helper()
	bufBin := lookupBuf(t)

	root := t.TempDir()
	h := &harness{
		bufBin:     bufBin,
		adminToken: "protobay_e2e_admin_token",
		serverLog:  &lockedBuffer{},
		workDir:    filepath.Join(root, "work"),
	}

	certFile, keyFile, caFile := writeTLSFiles(t, filepath.Join(root, "tls"))
	h.caFile = caFile

	port := freePort(t)
	h.host = fmt.Sprintf("localhost:%d", port)
	h.baseURL = "https://" + h.host

	protobayBin := filepath.Join(root, "bin", "protobay")
	build := exec.Command("go", "build", "-o", protobayBin, "github.com/icycodes/protobay/cmd/protobay")
	build.Dir = repoRoot(t)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build protobay: %v\n%s", err, out)
	}

	serverEnv := append(os.Environ(),
		"PROTOBAY_SERVER_ADDR="+fmt.Sprintf("127.0.0.1:%d", port),
		"PROTOBAY_SERVER_PUBLIC_HOST="+h.host,
		"PROTOBAY_SERVER_TLS_CERT_FILE="+certFile,
		"PROTOBAY_SERVER_TLS_KEY_FILE="+keyFile,
		"PROTOBAY_STORAGE_DATA_DIR="+filepath.Join(root, "data"),
		"PROTOBAY_ADMIN_TOKEN="+h.adminToken,
		"PROTOBAY_AUTH_ALLOW_ANONYMOUS_READ=true",
		"PROTOBAY_REGISTRY_VALIDATE_ON_UPLOAD=true",
		"PROTOBAY_LOG_LEVEL=debug",
		// Short poll interval so device-flow logins (buf polls at the
		// server-advertised interval) finish quickly.
		"PROTOBAY_AUTH_DEVICE_FLOW_POLL_INTERVAL=1s",
	)
	serverEnv = append(serverEnv, opts.env...)
	h.protobayBin = protobayBin
	h.protobayEnv = serverEnv
	h.protobay(t, "user", "create", "acme")
	h.protobay(t, "user", "create", "other")
	h.acmeToken = h.protobay(t, "token", "create", "--user", "acme", "--note", "e2e")
	h.otherToken = h.protobay(t, "token", "create", "--user", "other", "--note", "e2e")

	ctx, cancel := context.WithCancel(context.Background())
	serve := exec.CommandContext(ctx, protobayBin, "serve")
	serve.Env = serverEnv
	serve.Stdout = h.serverLog
	serve.Stderr = h.serverLog
	serve.Cancel = func() error { return serve.Process.Signal(os.Interrupt) }
	serve.WaitDelay = 10 * time.Second
	if err := serve.Start(); err != nil {
		t.Fatalf("start protobay serve: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = serve.Wait()
		if t.Failed() {
			t.Logf("protobay server log:\n%s", h.serverLog.String())
		}
	})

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
	h.httpClient = &http.Client{Transport: transport, Timeout: 30 * time.Second}

	h.waitReady(t)
	return h
}

// protobayResult is the outcome of one protobay CLI invocation.
type protobayResult struct {
	args   []string
	stdout string
	stderr string
	err    error
}

func (r protobayResult) String() string {
	return fmt.Sprintf("protobay %s (err=%v)\nstdout:\n%s\nstderr:\n%s", strings.Join(r.args, " "), r.err, r.stdout, r.stderr)
}

// runProtobay executes a protobay CLI subcommand with the server's environment and
// optional stdin, and returns its result.
func (h *harness) runProtobay(t *testing.T, stdin string, args ...string) protobayResult {
	t.Helper()
	cmd := exec.Command(h.protobayBin, args...)
	cmd.Env = h.protobayEnv
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	return protobayResult{args: args, stdout: stdout.String(), stderr: stderr.String(), err: err}
}

// protobay executes a protobay CLI subcommand, fails the test on a non-zero exit,
// and returns its trimmed stdout.
func (h *harness) protobay(t *testing.T, args ...string) string {
	t.Helper()
	res := h.runProtobay(t, "", args...)
	if res.err != nil {
		t.Fatalf("expected success: %s", res)
	}
	t.Logf("%s", res)
	return strings.TrimSpace(res.stdout)
}

// waitReady polls /readyz over TLS until the server answers 200.
func (h *harness) waitReady(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		resp, err := h.httpClient.Get(h.baseURL + "/readyz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("protobay not ready at %s: last error %v\nserver log:\n%s", h.baseURL, err, h.serverLog.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// bearer returns a Connect client option that authenticates with token.
func bearer(token string) connect.ClientOption {
	return connect.WithInterceptors(connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			req.Header().Set("Authorization", "Bearer "+token)
			return next(ctx, req)
		}
	}))
}

// newProfile creates an isolated buf environment under h.workDir.
func (h *harness) newProfile(t *testing.T, name string) *bufProfile {
	t.Helper()
	home := filepath.Join(h.workDir, "home-"+name)
	for _, dir := range []string{"config", "cache"} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return &bufProfile{name: name, h: h, home: home}
}

// env returns the complete environment for a buf subprocess. Nothing is
// inherited from the developer except PATH, so ~/.netrc, BUF_TOKEN and the
// buf cache are never consulted.
func (p *bufProfile) env() []string {
	return append([]string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + p.home,
		"NETRC=" + filepath.Join(p.home, ".netrc"),
		"XDG_CONFIG_HOME=" + filepath.Join(p.home, "config"),
		"XDG_CACHE_HOME=" + filepath.Join(p.home, "cache"),
		"BUF_CACHE_DIR=" + filepath.Join(p.home, "cache", "buf"),
		"SSL_CERT_FILE=" + p.h.caFile,
		"BUF_LOG_FORMAT=text",
		"NO_COLOR=1",
	}, p.extraEnv...)
}

// bufResult is the outcome of one buf invocation.
type bufResult struct {
	args   []string
	stdout string
	stderr string
	err    error
}

func (r bufResult) String() string {
	return fmt.Sprintf("buf %s (err=%v)\nstdout:\n%s\nstderr:\n%s", strings.Join(r.args, " "), r.err, r.stdout, r.stderr)
}

// run executes buf in dir with optional stdin and returns its result.
func (p *bufProfile) run(t *testing.T, dir, stdin string, args ...string) bufResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.h.bufBin, args...)
	cmd.Dir = dir
	cmd.Env = p.env()
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	res := bufResult{args: args, stdout: stdout.String(), stderr: stderr.String(), err: err}
	t.Logf("[%s] %s", p.name, res)
	return res
}

// mustRun executes buf and fails the test if it exits non-zero.
func (p *bufProfile) mustRun(t *testing.T, dir string, args ...string) bufResult {
	t.Helper()
	res := p.run(t, dir, "", args...)
	if res.err != nil {
		t.Fatalf("expected success: %s", res)
	}
	return res
}

// mustFail executes buf and fails the test if it exits zero.
func (p *bufProfile) mustFail(t *testing.T, dir string, args ...string) bufResult {
	t.Helper()
	res := p.run(t, dir, "", args...)
	if res.err == nil {
		t.Fatalf("expected failure: %s", res)
	}
	return res
}

// login runs `buf registry login --token-stdin` for this profile.
func (p *bufProfile) login(t *testing.T, token string) {
	t.Helper()
	res := p.run(t, p.home, token+"\n", "registry", "login", p.h.host, "--token-stdin")
	if res.err != nil {
		t.Fatalf("login failed: %s", res)
	}
}

// httpResponse is a fully read HTTP response.
type httpResponse struct {
	status int
	header http.Header
	body   []byte
}

// httpDo sends method path to the server with an optional bearer token and
// request body, and returns the fully read response.
func (h *harness) httpDo(t *testing.T, method, path, token, contentType string, body []byte) httpResponse {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, h.baseURL+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := h.httpClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: read body: %v", method, path, err)
	}
	return httpResponse{status: resp.StatusCode, header: resp.Header, body: data}
}

// writeModuleDir creates a single-module buf workspace named
// <host>/<owner>/<module> containing <owner>/<module>/v1/<module>.proto and
// returns its directory.
func (h *harness) writeModuleDir(t *testing.T, owner, module string) string {
	t.Helper()
	if err := os.MkdirAll(h.workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(h.workDir, owner+"-"+module+"-")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "buf.yaml", fmt.Sprintf("version: v2\nmodules:\n  - path: .\n    name: %s/%s/%s\n", h.host, owner, module))
	writeFile(t, dir, moduleProtoPath(owner, module), fmt.Sprintf(
		"syntax = \"proto3\";\n\npackage %s.%s.v1;\n\n// Record is a %s/%s fixture message.\nmessage Record {\n  string id = 1;\n}\n",
		owner, module, owner, module))
	return dir
}

// moduleProtoPath is the proto file written by writeModuleDir.
func moduleProtoPath(owner, module string) string {
	return owner + "/" + module + "/v1/" + module + ".proto"
}

// copyTestdata copies testdata/<name> into a fresh directory under h.workDir. Files
// ending in .tmpl are rendered with {{.Host}} set to the registry host and
// written without the suffix.
func (h *harness) copyTestdata(t *testing.T, name string) string {
	t.Helper()
	src := filepath.Join("testdata", name)
	if err := os.MkdirAll(h.workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	parent, err := os.MkdirTemp(h.workDir, name+"-")
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(parent, name)
	err = filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.HasSuffix(path, ".tmpl") {
			target = strings.TrimSuffix(target, ".tmpl")
			tmpl, err := template.New(rel).Option("missingkey=error").Parse(string(data))
			if err != nil {
				return err
			}
			var out bytes.Buffer
			if err := tmpl.Execute(&out, struct{ Host string }{h.host}); err != nil {
				return err
			}
			data = out.Bytes()
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		t.Fatalf("copy testdata %s: %v", name, err)
	}
	return dst
}

// writeFile writes content to dir/rel, creating parents.
func writeFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	path := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// readFile returns dir/rel as a string.
func readFile(t *testing.T, dir, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// freePort reserves and releases a localhost TCP port.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// repoRoot returns the module root (two levels above this file).
func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

// writeTLSFiles generates a throwaway CA and a server certificate for
// localhost / 127.0.0.1 / ::1, returning the server cert, key and CA paths.
func writeTLSFiles(t *testing.T, dir string) (certFile, keyFile, caFile string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "protobay e2e test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}

	certFile = filepath.Join(dir, "server.pem")
	keyFile = filepath.Join(dir, "server-key.pem")
	caFile = filepath.Join(dir, "ca.pem")
	writePEM(t, certFile, "CERTIFICATE", leafDER, 0o644)
	writePEM(t, keyFile, "EC PRIVATE KEY", leafKeyDER, 0o600)
	writePEM(t, caFile, "CERTIFICATE", caDER, 0o644)
	return certFile, keyFile, caFile
}

func writePEM(t *testing.T, path, blockType string, der []byte, mode os.FileMode) {
	t.Helper()
	data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
}
