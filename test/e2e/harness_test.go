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

// harness owns one running pbsr server and the credentials minted for it.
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

// newHarness builds pbsr, provisions users and tokens, and starts the server
// with TLS on a random localhost port. Everything lives under t.TempDir().
func newHarness(t *testing.T) *harness {
	t.Helper()
	bufBin := lookupBuf(t)

	root := t.TempDir()
	h := &harness{
		bufBin:     bufBin,
		adminToken: "pbsr_e2e_admin_token",
		serverLog:  &lockedBuffer{},
		workDir:    filepath.Join(root, "work"),
	}

	certFile, keyFile, caFile := writeTLSFiles(t, filepath.Join(root, "tls"))
	h.caFile = caFile

	port := freePort(t)
	h.host = fmt.Sprintf("localhost:%d", port)
	h.baseURL = "https://" + h.host

	pbsrBin := filepath.Join(root, "bin", "pbsr")
	build := exec.Command("go", "build", "-o", pbsrBin, "github.com/icycodes/protobuf-registry/cmd/pbsr")
	build.Dir = repoRoot(t)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build pbsr: %v\n%s", err, out)
	}

	serverEnv := append(os.Environ(),
		"PBSR_SERVER_ADDR="+fmt.Sprintf("127.0.0.1:%d", port),
		"PBSR_SERVER_PUBLIC_HOST="+h.host,
		"PBSR_SERVER_TLS_CERT_FILE="+certFile,
		"PBSR_SERVER_TLS_KEY_FILE="+keyFile,
		"PBSR_STORAGE_DATA_DIR="+filepath.Join(root, "data"),
		"PBSR_ADMIN_TOKEN="+h.adminToken,
		"PBSR_AUTH_ALLOW_ANONYMOUS_READ=true",
		"PBSR_REGISTRY_VALIDATE_ON_UPLOAD=true",
		"PBSR_LOG_LEVEL=debug",
	)
	pbsr := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(pbsrBin, args...)
		cmd.Env = serverEnv
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("pbsr %s: %v\nstdout:\n%s\nstderr:\n%s", strings.Join(args, " "), err, stdout.String(), stderr.String())
		}
		return strings.TrimSpace(stdout.String())
	}
	pbsr("user", "create", "acme")
	pbsr("user", "create", "other")
	h.acmeToken = pbsr("token", "create", "--user", "acme", "--note", "e2e")
	h.otherToken = pbsr("token", "create", "--user", "other", "--note", "e2e")

	ctx, cancel := context.WithCancel(context.Background())
	serve := exec.CommandContext(ctx, pbsrBin, "serve")
	serve.Env = serverEnv
	serve.Stdout = h.serverLog
	serve.Stderr = h.serverLog
	serve.Cancel = func() error { return serve.Process.Signal(os.Interrupt) }
	serve.WaitDelay = 10 * time.Second
	if err := serve.Start(); err != nil {
		t.Fatalf("start pbsr serve: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = serve.Wait()
		if t.Failed() {
			t.Logf("pbsr server log:\n%s", h.serverLog.String())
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
			t.Fatalf("pbsr not ready at %s: last error %v\nserver log:\n%s", h.baseURL, err, h.serverLog.String())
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
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + p.home,
		"NETRC=" + filepath.Join(p.home, ".netrc"),
		"XDG_CONFIG_HOME=" + filepath.Join(p.home, "config"),
		"XDG_CACHE_HOME=" + filepath.Join(p.home, "cache"),
		"BUF_CACHE_DIR=" + filepath.Join(p.home, "cache", "buf"),
		"SSL_CERT_FILE=" + p.h.caFile,
		"BUF_LOG_FORMAT=text",
		"NO_COLOR=1",
	}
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
		Subject:               pkix.Name{CommonName: "pbsr e2e test CA"},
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
