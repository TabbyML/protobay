package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"buf.build/gen/go/bufbuild/buf/connectrpc/go/buf/alpha/registry/v1alpha1/registryv1alpha1connect"
	registryv1alpha1 "buf.build/gen/go/bufbuild/buf/protocolbuffers/go/buf/alpha/registry/v1alpha1"
	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/owner/v1/ownerv1connect"
	ownerv1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/owner/v1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/config"
	"github.com/icycodes/protobay/internal/deviceflow"
	"github.com/icycodes/protobay/internal/storage"
	"github.com/icycodes/protobay/internal/storage/sqlite"
)

type cliMemStore struct {
	storage.MetadataStore

	mu           sync.Mutex
	users        map[string]storage.User
	usersByName  map[string]string
	tokens       map[string]storage.Token
	tokensByHash map[string]string
}

func newCLIMemStore() *cliMemStore {
	return &cliMemStore{
		users:        make(map[string]storage.User),
		usersByName:  make(map[string]string),
		tokens:       make(map[string]storage.Token),
		tokensByHash: make(map[string]string),
	}
}

func (m *cliMemStore) CreateUser(_ context.Context, u storage.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := strings.ToLower(u.Username)
	if _, ok := m.usersByName[key]; ok {
		return storage.ErrAlreadyExists
	}
	m.users[u.ID] = u
	m.usersByName[key] = u.ID
	return nil
}

func (m *cliMemStore) GetUserByID(_ context.Context, id string) (storage.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return storage.User{}, storage.ErrNotFound
	}
	return u, nil
}

func (m *cliMemStore) GetUserByUsername(_ context.Context, username string) (storage.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.usersByName[strings.ToLower(username)]
	if !ok {
		return storage.User{}, storage.ErrNotFound
	}
	return m.users[id], nil
}

func (m *cliMemStore) UpdateUser(_ context.Context, u storage.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.users[u.ID]
	if !ok {
		return storage.ErrNotFound
	}
	existing.Admin = u.Admin
	existing.Deactivated = u.Deactivated
	existing.UpdateTime = u.UpdateTime
	m.users[u.ID] = existing
	return nil
}

func (m *cliMemStore) CreateToken(_ context.Context, t storage.Token) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokens[t.ID] = t
	m.tokensByHash[string(t.Hash)] = t.ID
	return nil
}

func (m *cliMemStore) GetTokenByHash(_ context.Context, hash []byte) (storage.Token, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.tokensByHash[string(hash)]
	if !ok {
		return storage.Token{}, storage.ErrNotFound
	}
	return m.tokens[id], nil
}

func (m *cliMemStore) TouchToken(_ context.Context, id string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.tokens[id]
	if !ok {
		return storage.ErrNotFound
	}
	ts := at.UTC()
	tok.LastUsedTime = &ts
	m.tokens[id] = tok
	return nil
}

func (m *cliMemStore) Ping(_ context.Context) error { return nil }
func (m *cliMemStore) Close() error                 { return nil }

func TestUserCreateTokenCreateAndServeAuthnFlow(t *testing.T) {
	store := newCLIMemStore()
	c := cli{
		openMeta: func(_ context.Context, _ config.Storage) (storage.MetadataStore, error) {
			return store, nil
		},
	}

	// 1. protobay user create alice
	var out, errOut bytes.Buffer
	if code := c.run(context.Background(), []string{"user", "create", "alice"}, &out, &errOut); code != 0 {
		t.Fatalf("user create alice exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "created user alice") {
		t.Fatalf("unexpected stdout: %q", out.String())
	}

	// 2. protobay user create bob --admin (flag after positional argument)
	out.Reset()
	errOut.Reset()
	if code := c.run(context.Background(), []string{"user", "create", "bob", "--admin"}, &out, &errOut); code != 0 {
		t.Fatalf("user create bob --admin exit=%d stderr=%q", code, errOut.String())
	}
	bob, err := store.GetUserByUsername(context.Background(), "bob")
	if err != nil || !bob.Admin {
		t.Fatalf("expected bob to be admin, user=%+v err=%v", bob, err)
	}

	// 3. protobay token create --user alice --note laptop --expires 24h
	out.Reset()
	errOut.Reset()
	if code := c.run(context.Background(), []string{"token", "create", "--user", "alice", "--note", "laptop", "--expires", "24h"}, &out, &errOut); code != 0 {
		t.Fatalf("token create exit=%d stderr=%q", code, errOut.String())
	}
	aliceToken := strings.TrimSpace(out.String())
	if !strings.HasPrefix(aliceToken, auth.TokenPrefix) {
		t.Fatalf("printed token %q missing prefix %q", aliceToken, auth.TokenPrefix)
	}

	// 4. Start `protobay serve` with PROTOBAY_ADMIN_TOKEN and verify GetCurrentUser via minted token + admin token.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "protobay.yaml")
	cfgYAML := fmt.Sprintf("server:\n  addr: %q\n  shutdown_timeout: 2s\nstorage:\n  data_dir: %q\nauth:\n  admin_username: \"superadmin\"\n", addr, filepath.Join(tmpDir, "data"))
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	const adminSecret = "cli-bootstrap-admin-token"
	t.Setenv("PROTOBAY_ADMIN_TOKEN", adminSecret)

	srvCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var srvErr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- c.run(srvCtx, []string{"serve", "--config", cfgPath}, io.Discard, &srvErr)
	}()

	baseURL := "http://" + addr
	httpClient := &http.Client{}
	defer httpClient.CloseIdleConnections()
	waitForReady(t, httpClient, baseURL+"/readyz")

	client := registryv1alpha1connect.NewAuthnServiceClient(httpClient, baseURL)

	// Using alice's minted token returns alice from GetCurrentUser.
	aliceReq := connect.NewRequest(&registryv1alpha1.GetCurrentUserRequest{})
	aliceReq.Header().Set("Authorization", "Bearer "+aliceToken)
	aliceResp, err := client.GetCurrentUser(context.Background(), aliceReq)
	if err != nil {
		t.Fatalf("GetCurrentUser(alice): %v", err)
	}
	if aliceResp.Msg.GetUser().GetUsername() != "alice" {
		t.Fatalf("username = %q, want alice", aliceResp.Msg.GetUser().GetUsername())
	}

	// Using bootstrap admin token returns bootstrapped superadmin.
	adminReq := connect.NewRequest(&registryv1alpha1.GetCurrentUserRequest{})
	adminReq.Header().Set("Authorization", "Bearer "+adminSecret)
	adminResp, err := client.GetCurrentUser(context.Background(), adminReq)
	if err != nil {
		t.Fatalf("GetCurrentUser(admin): %v", err)
	}
	if adminResp.Msg.GetUser().GetUsername() != "superadmin" {
		t.Fatalf("admin username = %q, want superadmin", adminResp.Msg.GetUser().GetUsername())
	}

	// Anonymous GetCurrentUser fails with CodeUnauthenticated.
	_, err = client.GetCurrentUser(context.Background(), connect.NewRequest(&registryv1alpha1.GetCurrentUserRequest{}))
	if got := connect.CodeOf(err); got != connect.CodeUnauthenticated {
		t.Fatalf("anonymous code = %v, want CodeUnauthenticated", got)
	}

	httpClient.CloseIdleConnections()
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("serve exit=%d stderr=%q", code, srvErr.String())
	}
}

func TestUserAndTokenCLIValidation(t *testing.T) {
	store := newCLIMemStore()
	c := cli{
		openMeta: func(_ context.Context, _ config.Storage) (storage.MetadataStore, error) {
			return store, nil
		},
	}

	tests := []struct {
		name     string
		args     []string
		wantExit int
	}{
		{"user missing subcommand", []string{"user"}, 2},
		{"user create missing name", []string{"user", "create"}, 2},
		{"token missing subcommand", []string{"token"}, 2},
		{"token create missing --user", []string{"token", "create"}, 2},
		{"token create bad --expires", []string{"token", "create", "--user", "alice", "--expires", "-5m"}, 2},
		{"token create unknown user", []string{"token", "create", "--user", "ghost"}, 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if got := c.run(context.Background(), tc.args, &out, &errOut); got != tc.wantExit {
				t.Fatalf("args=%v exit=%d, want %d (stderr=%q)", tc.args, got, tc.wantExit, errOut.String())
			}
		})
	}
}

func waitForReady(t *testing.T, client *http.Client, url string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get(url)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("server at %s did not become ready in time", url)
}

func TestUserSetPasswordAndTokenListRevokeCLI(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "protobay.yaml")
	dbPath := filepath.Join(tmpDir, "protobay.db")
	cfgYAML := fmt.Sprintf("storage:\n  data_dir: %q\n  sqlite_path: %q\n", filepath.Join(tmpDir, "data"), dbPath)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	c := defaultCLI()
	var out, errOut bytes.Buffer

	// Create alice and bob.
	for _, name := range []string{"alice", "bob"} {
		out.Reset()
		errOut.Reset()
		if code := c.run(context.Background(), []string{"user", "create", name, "--config", cfgPath}, &out, &errOut); code != 0 {
			t.Fatalf("user create %s exit=%d stderr=%q", name, code, errOut.String())
		}
	}

	// user set-password without --password-stdin => exit 2.
	out.Reset()
	errOut.Reset()
	if code := c.run(context.Background(), []string{"user", "set-password", "alice", "--config", cfgPath}, &out, &errOut); code != 2 {
		t.Fatalf("set-password missing flag exit=%d, want 2", code)
	}

	// user set-password rejects < 8 chars => exit 1.
	cShort := defaultCLI()
	cShort.stdin = strings.NewReader("short7\n")
	out.Reset()
	errOut.Reset()
	if code := cShort.run(context.Background(), []string{"user", "set-password", "alice", "--password-stdin", "--config", cfgPath}, &out, &errOut); code != 1 {
		t.Fatalf("set-password short exit=%d, want 1 (stderr=%q)", code, errOut.String())
	}

	// user set-password unknown user => exit 1.
	cUnknown := defaultCLI()
	cUnknown.stdin = strings.NewReader("valid-password-123\n")
	out.Reset()
	errOut.Reset()
	if code := cUnknown.run(context.Background(), []string{"user", "set-password", "ghost", "--password-stdin", "--config", cfgPath}, &out, &errOut); code != 1 {
		t.Fatalf("set-password unknown user exit=%d, want 1", code)
	}

	// user set-password succeeds, persists verifiable hash, does not leak password or hash.
	const alicePass = "alice-cli-password-99"
	cSet := defaultCLI()
	cSet.stdin = strings.NewReader(alicePass + "\n")
	out.Reset()
	errOut.Reset()
	if code := cSet.run(context.Background(), []string{"user", "set-password", "alice", "--password-stdin", "--config", cfgPath}, &out, &errOut); code != 0 {
		t.Fatalf("set-password alice exit=%d stderr=%q", code, errOut.String())
	}
	if strings.Contains(out.String(), alicePass) || strings.Contains(out.String(), "pbkdf2") {
		t.Fatalf("set-password output leaked password or hash: %q", out.String())
	}

	// Verify stored password hash directly in sqlite.
	meta, err := sqlite.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	aliceUser, err := meta.GetUserByUsername(context.Background(), "alice")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	pwHash, err := meta.GetUserPasswordHash(context.Background(), aliceUser.ID)
	if err != nil {
		t.Fatalf("GetUserPasswordHash: %v", err)
	}
	if !deviceflow.VerifyPassword(pwHash, alicePass) {
		t.Fatal("stored password hash did not verify against set-password input")
	}
	_ = meta.Close()

	// Create two tokens for alice (one expiring, one non-expiring).
	out.Reset()
	errOut.Reset()
	if code := c.run(context.Background(), []string{"token", "create", "--user", "alice", "--note", "laptop", "--expires", "24h", "--config", cfgPath}, &out, &errOut); code != 0 {
		t.Fatalf("token create 1 exit=%d stderr=%q", code, errOut.String())
	}
	tok1Plain := strings.TrimSpace(out.String())

	out.Reset()
	errOut.Reset()
	if code := c.run(context.Background(), []string{"token", "create", "--user", "alice", "--note", "ci-bot", "--config", cfgPath}, &out, &errOut); code != 0 {
		t.Fatalf("token create 2 exit=%d stderr=%q", code, errOut.String())
	}
	tok2Plain := strings.TrimSpace(out.String())

	// token list --user alice shows id/note/created/expires/last_used and never the hash or plaintext.
	out.Reset()
	errOut.Reset()
	if code := c.run(context.Background(), []string{"token", "list", "--user", "alice", "--config", cfgPath}, &out, &errOut); code != 0 {
		t.Fatalf("token list exit=%d stderr=%q", code, errOut.String())
	}
	listOut := out.String()
	lines := strings.Split(strings.TrimSpace(listOut), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected header + 2 token lines, got %d:\n%s", len(lines), listOut)
	}
	if lines[0] != "ID\tNOTE\tCREATED\tEXPIRES\tLAST_USED" {
		t.Fatalf("unexpected header: %q", lines[0])
	}
	if !strings.Contains(listOut, "laptop") || !strings.Contains(listOut, "ci-bot") || !strings.Contains(listOut, "never") {
		t.Fatalf("token list missing expected fields:\n%s", listOut)
	}
	tok1Hash := auth.HashToken(tok1Plain)
	for _, secret := range []string{
		tok1Plain,
		tok2Plain,
		hex.EncodeToString(tok1Hash),
		base64.StdEncoding.EncodeToString(tok1Hash),
		base64.RawStdEncoding.EncodeToString(tok1Hash),
	} {
		if strings.Contains(listOut, secret) {
			t.Fatalf("token list leaked secret/hash %q:\n%s", secret, listOut)
		}
	}

	tok1ID := strings.Split(lines[1], "\t")[0]
	tok2ID := strings.Split(lines[2], "\t")[0]

	// token revoke unknown ID => exit 1.
	out.Reset()
	errOut.Reset()
	if code := c.run(context.Background(), []string{"token", "revoke", "nonexistent-id", "--config", cfgPath}, &out, &errOut); code != 1 {
		t.Fatalf("token revoke unknown exit=%d, want 1", code)
	}

	// token revoke with mismatched --user => exit 1, token still present.
	out.Reset()
	errOut.Reset()
	if code := c.run(context.Background(), []string{"token", "revoke", tok1ID, "--user", "bob", "--config", cfgPath}, &out, &errOut); code != 1 {
		t.Fatalf("token revoke mismatched user exit=%d, want 1", code)
	}

	// token revoke with matching --user => exit 0.
	out.Reset()
	errOut.Reset()
	if code := c.run(context.Background(), []string{"token", "revoke", tok1ID, "--user", "alice", "--config", cfgPath}, &out, &errOut); code != 0 {
		t.Fatalf("token revoke matching user exit=%d stderr=%q", code, errOut.String())
	}

	// token revoke without --user => exit 0.
	out.Reset()
	errOut.Reset()
	if code := c.run(context.Background(), []string{"token", "revoke", tok2ID, "--config", cfgPath}, &out, &errOut); code != 0 {
		t.Fatalf("token revoke exit=%d stderr=%q", code, errOut.String())
	}

	// token list now shows only the header.
	out.Reset()
	errOut.Reset()
	if code := c.run(context.Background(), []string{"token", "list", "--user", "alice", "--config", cfgPath}, &out, &errOut); code != 0 {
		t.Fatalf("token list after revoke exit=%d stderr=%q", code, errOut.String())
	}
	if len(strings.Split(strings.TrimSpace(out.String()), "\n")) != 1 {
		t.Fatalf("expected 0 tokens after revoking all, got:\n%s", out.String())
	}
}

func TestServeDeviceFlowEndToEndAndTokenRevocation(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "protobay.yaml")
	cfgYAML := fmt.Sprintf(`server:
  addr: %q
  public_host: "bsr.local"
  shutdown_timeout: 2s
storage:
  data_dir: %q
auth:
  device_flow:
    enabled: true
    code_ttl: 5m
    poll_interval: 1s
    token_ttl: 24h
`, addr, filepath.Join(tmpDir, "data"))
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	c := defaultCLI()
	var out, errOut bytes.Buffer
	if code := c.run(context.Background(), []string{"user", "create", "alice", "--config", cfgPath}, &out, &errOut); code != 0 {
		t.Fatalf("user create exit=%d stderr=%q", code, errOut.String())
	}
	cPW := defaultCLI()
	cPW.stdin = strings.NewReader("alice-serve-pass\n")
	if code := cPW.run(context.Background(), []string{"user", "set-password", "alice", "--password-stdin", "--config", cfgPath}, &out, &errOut); code != 0 {
		t.Fatalf("set-password exit=%d stderr=%q", code, errOut.String())
	}

	srvCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var srvErr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- defaultCLI().run(srvCtx, []string{"serve", "--config", cfgPath}, io.Discard, &srvErr)
	}()

	baseURL := "http://" + addr
	httpClient := &http.Client{}
	defer httpClient.CloseIdleConnections()
	waitForReady(t, httpClient, baseURL+"/readyz")

	// 1. Register client
	regResp, err := httpClient.Post(baseURL+"/oauth2/device/registration", "application/json", strings.NewReader(`{"client_name":"buf-e2e"}`))
	if err != nil {
		t.Fatalf("POST registration: %v", err)
	}
	var reg struct {
		ClientID string `json:"client_id"`
	}
	_ = json.NewDecoder(regResp.Body).Decode(&reg)
	regResp.Body.Close()
	if regResp.StatusCode != http.StatusOK || !strings.HasPrefix(reg.ClientID, "protobay-") {
		t.Fatalf("registration status=%d client_id=%q", regResp.StatusCode, reg.ClientID)
	}

	// 2. Authorize device
	authResp, err := httpClient.PostForm(baseURL+"/oauth2/device/authorization", url.Values{"client_id": {reg.ClientID}})
	if err != nil {
		t.Fatalf("POST authorization: %v", err)
	}
	var authData struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
	}
	_ = json.NewDecoder(authResp.Body).Decode(&authData)
	authResp.Body.Close()
	if authResp.StatusCode != http.StatusOK || authData.DeviceCode == "" || authData.UserCode == "" {
		t.Fatalf("authorization status=%d data=%+v", authResp.StatusCode, authData)
	}

	// 3. Approve via verify POST
	vResp, err := httpClient.PostForm(baseURL+"/oauth2/device/verify", url.Values{
		"user_code": {authData.UserCode},
		"username":  {"alice"},
		"password":  {"alice-serve-pass"},
		"action":    {"approve"},
	})
	if err != nil {
		t.Fatalf("POST verify: %v", err)
	}
	vResp.Body.Close()
	if vResp.StatusCode != http.StatusOK {
		t.Fatalf("verify status = %d, want 200", vResp.StatusCode)
	}

	// 4. Exchange device code for token
	tokResp, err := httpClient.PostForm(baseURL+"/oauth2/device/token", url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"client_id":   {reg.ClientID},
		"device_code": {authData.DeviceCode},
	})
	if err != nil {
		t.Fatalf("POST token: %v", err)
	}
	var tokData struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tokData)
	tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK || !strings.HasPrefix(tokData.AccessToken, auth.TokenPrefix) {
		t.Fatalf("token status=%d data=%+v", tokResp.StatusCode, tokData)
	}

	// 5. Verify minted token works with both AuthnService and UserService.GetCurrentUser
	authnClient := registryv1alpha1connect.NewAuthnServiceClient(httpClient, baseURL)
	authnReq := connect.NewRequest(&registryv1alpha1.GetCurrentUserRequest{})
	authnReq.Header().Set("Authorization", "Bearer "+tokData.AccessToken)
	authnResp, err := authnClient.GetCurrentUser(context.Background(), authnReq)
	if err != nil || authnResp.Msg.GetUser().GetUsername() != "alice" {
		t.Fatalf("AuthnService.GetCurrentUser = %v, %v; want alice", authnResp, err)
	}

	userClient := ownerv1connect.NewUserServiceClient(httpClient, baseURL)
	userReq := connect.NewRequest(&ownerv1.GetCurrentUserRequest{})
	userReq.Header().Set("Authorization", "Bearer "+tokData.AccessToken)
	userResp, err := userClient.GetCurrentUser(context.Background(), userReq)
	if err != nil || userResp.Msg.GetUser().GetName() != "alice" {
		t.Fatalf("UserService.GetCurrentUser = %v, %v; want alice", userResp, err)
	}

	// 6. List token via CLI (shows device login note + non-never LAST_USED) and revoke it
	out.Reset()
	errOut.Reset()
	if code := c.run(context.Background(), []string{"token", "list", "--user", "alice", "--config", cfgPath}, &out, &errOut); code != 0 {
		t.Fatalf("token list exit=%d stderr=%q", code, errOut.String())
	}
	listLines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(listLines) != 2 {
		t.Fatalf("expected 1 device token in list, got:\n%s", out.String())
	}
	fields := strings.Split(listLines[1], "\t")
	if fields[1] != "device login: buf-e2e" {
		t.Fatalf("token note = %q, want %q", fields[1], "device login: buf-e2e")
	}
	if fields[4] == "never" {
		t.Fatalf("expected LAST_USED to be updated after GetCurrentUser, got %q", fields[4])
	}

	out.Reset()
	errOut.Reset()
	if code := c.run(context.Background(), []string{"token", "revoke", fields[0], "--user", "alice", "--config", cfgPath}, &out, &errOut); code != 0 {
		t.Fatalf("token revoke exit=%d stderr=%q", code, errOut.String())
	}

	// 7. Subsequent auth with revoked token must fail with CodeUnauthenticated
	revokedReq := connect.NewRequest(&registryv1alpha1.GetCurrentUserRequest{})
	revokedReq.Header().Set("Authorization", "Bearer "+tokData.AccessToken)
	_, err = authnClient.GetCurrentUser(context.Background(), revokedReq)
	if got := connect.CodeOf(err); got != connect.CodeUnauthenticated {
		t.Fatalf("revoked token code = %v, want CodeUnauthenticated", got)
	}

	httpClient.CloseIdleConnections()
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("serve exit=%d stderr=%q", code, srvErr.String())
	}
}

func TestServeDeviceFlowDisabledReturns404(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "protobay.yaml")
	cfgYAML := fmt.Sprintf(`server:
  addr: %q
  shutdown_timeout: 2s
storage:
  data_dir: %q
auth:
  device_flow:
    enabled: false
`, addr, filepath.Join(tmpDir, "data"))
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	srvCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var srvErr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- defaultCLI().run(srvCtx, []string{"serve", "--config", cfgPath}, io.Discard, &srvErr)
	}()

	baseURL := "http://" + addr
	httpClient := &http.Client{}
	defer httpClient.CloseIdleConnections()
	waitForReady(t, httpClient, baseURL+"/readyz")

	resp, err := httpClient.Post(baseURL+"/oauth2/device/registration", "application/json", strings.NewReader(`{"client_name":"buf"}`))
	if err != nil {
		t.Fatalf("POST registration: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("disabled device_flow /registration status = %d, want 404", resp.StatusCode)
	}

	getResp, err := httpClient.Get(baseURL + "/oauth2/device/verify")
	if err != nil {
		t.Fatalf("GET verify: %v", err)
	}
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusNotFound {
		t.Fatalf("disabled device_flow /verify status = %d, want 404", getResp.StatusCode)
	}

	httpClient.CloseIdleConnections()
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("serve exit=%d stderr=%q", code, srvErr.String())
	}
}
