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
	"sync"
	"testing"
	"time"

	"buf.build/gen/go/bufbuild/buf/connectrpc/go/buf/alpha/registry/v1alpha1/registryv1alpha1connect"
	registryv1alpha1 "buf.build/gen/go/bufbuild/buf/protocolbuffers/go/buf/alpha/registry/v1alpha1"
	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/auth"
	"github.com/icycodes/protobuf-registry/internal/config"
	"github.com/icycodes/protobuf-registry/internal/storage"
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

	// 1. pbsr user create alice
	var out, errOut bytes.Buffer
	if code := c.run(context.Background(), []string{"user", "create", "alice"}, &out, &errOut); code != 0 {
		t.Fatalf("user create alice exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "created user alice") {
		t.Fatalf("unexpected stdout: %q", out.String())
	}

	// 2. pbsr user create bob --admin (flag after positional argument)
	out.Reset()
	errOut.Reset()
	if code := c.run(context.Background(), []string{"user", "create", "bob", "--admin"}, &out, &errOut); code != 0 {
		t.Fatalf("user create bob --admin exit=%d stderr=%q", code, errOut.String())
	}
	bob, err := store.GetUserByUsername(context.Background(), "bob")
	if err != nil || !bob.Admin {
		t.Fatalf("expected bob to be admin, user=%+v err=%v", bob, err)
	}

	// 3. pbsr token create --user alice --note laptop --expires 24h
	out.Reset()
	errOut.Reset()
	if code := c.run(context.Background(), []string{"token", "create", "--user", "alice", "--note", "laptop", "--expires", "24h"}, &out, &errOut); code != 0 {
		t.Fatalf("token create exit=%d stderr=%q", code, errOut.String())
	}
	aliceToken := strings.TrimSpace(out.String())
	if !strings.HasPrefix(aliceToken, auth.TokenPrefix) {
		t.Fatalf("printed token %q missing prefix %q", aliceToken, auth.TokenPrefix)
	}

	// 4. Start `pbsr serve` with PBSR_ADMIN_TOKEN and verify GetCurrentUser via minted token + admin token.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "pbsr.yaml")
	cfgYAML := fmt.Sprintf("server:\n  addr: %q\n  shutdown_timeout: 2s\nstorage:\n  data_dir: %q\nauth:\n  admin_username: \"superadmin\"\n", addr, filepath.Join(tmpDir, "data"))
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	const adminSecret = "cli-bootstrap-admin-token"
	t.Setenv("PBSR_ADMIN_TOKEN", adminSecret)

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
