package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/registry"
	"github.com/icycodes/protobay/internal/storage"
	"github.com/icycodes/protobay/internal/storage/blobfs"
	"github.com/icycodes/protobay/internal/storage/sqlite"
	"github.com/icycodes/protobay/internal/writethrottle"
)

const testAdminToken = "httpapi-admin-token"

type apiServer struct {
	url   string
	alice string
	bob   string
}

func newAPIServer(t *testing.T) *apiServer {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	meta, err := sqlite.Open(ctx, filepath.Join(dir, "protobay.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = meta.Close() })
	blobs, err := blobfs.New(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alice", "bob", "carol"} {
		if _, err := auth.CreateUser(ctx, meta, name, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := auth.EnsureAdmin(ctx, meta, "admin"); err != nil {
		t.Fatal(err)
	}
	aliceToken, _, err := auth.CreateToken(ctx, meta, "alice", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	bobToken, _, err := auth.CreateToken(ctx, meta, "bob", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.AdminCreateOrganization(ctx, meta, "acme", "", "alice"); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authn := auth.NewAuthenticator(meta, auth.Config{AdminToken: testAdminToken, AdminUsername: "admin", Logger: logger})
	reg := registry.New(meta, blobs, registry.Options{PublicHost: "bsr.example.com", AllowAnonymousRead: true})
	mux := http.NewServeMux()
	mux.Handle(Prefix, New(reg, authn, logger))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &apiServer{url: srv.URL, alice: aliceToken, bob: bobToken}
}

func (s *apiServer) do(t *testing.T, method, path, token, body string) (int, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, s.url+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func bearer(token string) string { return "Bearer " + token }

func wantError(t *testing.T, status int, body string, wantStatus int, wantCode string) {
	t.Helper()
	if status != wantStatus {
		t.Fatalf("status = %d, want %d (body %s)", status, wantStatus, body)
	}
	var e errorJSON
	if err := json.Unmarshal([]byte(body), &e); err != nil || e.Code != wantCode || e.Message == "" {
		t.Fatalf("error body = %s, want code %q", body, wantCode)
	}
}

func TestOrgMembersAPI(t *testing.T) {
	s := newAPIServer(t)
	const members = "/api/v1/orgs/acme/members"

	// Anonymous list is allowed; owners show up with their role.
	status, body := s.do(t, http.MethodGet, members, "", "")
	if status != http.StatusOK {
		t.Fatalf("GET members = %d %s", status, body)
	}
	var list listMembersJSON
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Members) != 1 || list.Members[0].Username != "alice" || list.Members[0].Role != "owner" ||
		list.Members[0].UserID == "" || list.Members[0].CreateTime.IsZero() {
		t.Fatalf("members = %+v", list.Members)
	}

	// Auth failures.
	status, body = s.do(t, http.MethodPut, members+"/bob", "", `{"role":"member"}`)
	wantError(t, status, body, http.StatusUnauthorized, "unauthenticated")
	status, body = s.do(t, http.MethodGet, members, "Bearer nope", "")
	wantError(t, status, body, http.StatusUnauthorized, "unauthenticated")
	status, body = s.do(t, http.MethodGet, members, "Basic abc", "")
	wantError(t, status, body, http.StatusUnauthorized, "unauthenticated")
	status, body = s.do(t, http.MethodPut, members+"/bob", bearer(s.bob), `{"role":"member"}`)
	wantError(t, status, body, http.StatusForbidden, "permission_denied")

	// Owner adds bob; bob (member) cannot manage membership.
	status, body = s.do(t, http.MethodPut, members+"/bob", bearer(s.alice), `{"role":"member"}`)
	if status != http.StatusOK {
		t.Fatalf("PUT bob = %d %s", status, body)
	}
	var m memberJSON
	if err := json.Unmarshal([]byte(body), &m); err != nil || m.Username != "bob" || m.Role != "member" {
		t.Fatalf("PUT bob body = %s (%v)", body, err)
	}
	status, body = s.do(t, http.MethodPut, members+"/carol", bearer(s.bob), `{"role":"member"}`)
	wantError(t, status, body, http.StatusForbidden, "permission_denied")
	status, body = s.do(t, http.MethodDelete, members+"/alice", bearer(s.bob), "")
	wantError(t, status, body, http.StatusForbidden, "permission_denied")

	// Validation and not-found.
	status, body = s.do(t, http.MethodPut, members+"/carol", bearer(s.alice), `{"role":"admin"}`)
	wantError(t, status, body, http.StatusBadRequest, "invalid_argument")
	status, body = s.do(t, http.MethodPut, members+"/carol", bearer(s.alice), `not json`)
	wantError(t, status, body, http.StatusBadRequest, "invalid_argument")
	status, body = s.do(t, http.MethodPut, members+"/carol", bearer(s.alice), `{"role":"member","x":1}`)
	wantError(t, status, body, http.StatusBadRequest, "invalid_argument")
	status, body = s.do(t, http.MethodPut, members+"/nobody", bearer(s.alice), `{"role":"member"}`)
	wantError(t, status, body, http.StatusNotFound, "not_found")
	status, body = s.do(t, http.MethodGet, "/api/v1/orgs/missing/members", "", "")
	wantError(t, status, body, http.StatusNotFound, "not_found")
	status, body = s.do(t, http.MethodGet, "/api/v1/orgs/alice/members", "", "")
	wantError(t, status, body, http.StatusNotFound, "not_found")

	// Last-owner guard.
	status, body = s.do(t, http.MethodDelete, members+"/alice", bearer(s.alice), "")
	wantError(t, status, body, http.StatusPreconditionFailed, "failed_precondition")

	// Promote bob, then remove alice.
	if status, body = s.do(t, http.MethodPut, members+"/bob", bearer(s.alice), `{"role":"OWNER"}`); status != http.StatusOK {
		t.Fatalf("promote bob = %d %s", status, body)
	}
	if status, body = s.do(t, http.MethodDelete, members+"/alice", bearer(s.bob), ""); status != http.StatusNoContent || body != "" {
		t.Fatalf("DELETE alice = %d %q", status, body)
	}
	status, body = s.do(t, http.MethodDelete, members+"/alice", bearer(s.bob), "")
	wantError(t, status, body, http.StatusNotFound, "not_found")

	// Admin token manages any org (including viewer role).
	if status, body = s.do(t, http.MethodPut, members+"/carol", bearer(testAdminToken), `{"role":"viewer"}`); status != http.StatusOK {
		t.Fatalf("admin PUT carol viewer = %d %s", status, body)
	}
	if !strings.Contains(body, `"role":"viewer"`) {
		t.Fatalf("PUT carol viewer body = %s, want role viewer", body)
	}
	status, body = s.do(t, http.MethodGet, members, "", "")
	if status != http.StatusOK || !strings.Contains(body, `"username":"bob"`) ||
		!strings.Contains(body, `"username":"carol"`) || !strings.Contains(body, `"role":"viewer"`) ||
		strings.Contains(body, `"username":"alice"`) {
		t.Fatalf("final members = %d %s", status, body)
	}

	// Wrong method on a known path.
	if status, _ = s.do(t, http.MethodPost, members, bearer(s.alice), ""); status != http.StatusMethodNotAllowed {
		t.Fatalf("POST members = %d, want 405", status)
	}
}

func TestRoleNames(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want storage.OrgRole
		ok   bool
	}{
		{"viewer", storage.OrgRoleViewer, true},
		{"Viewer", storage.OrgRoleViewer, true},
		{"member", storage.OrgRoleMember, true},
		{"Owner", storage.OrgRoleOwner, true},
		{"admin", 0, false},
		{"", 0, false},
	} {
		got, ok := ParseRole(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("ParseRole(%q) = %d, %t", tc.in, got, ok)
		}
	}
	if RoleName(storage.OrgRoleOwner) != "owner" || RoleName(storage.OrgRoleMember) != "member" || RoleName(storage.OrgRoleViewer) != "viewer" {
		t.Error("RoleName mismatch")
	}
}

func TestOrgMembersAPIRateLimit(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	meta, err := sqlite.Open(ctx, filepath.Join(dir, "protobay.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = meta.Close() })
	blobs, err := blobfs.New(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alice", "bob"} {
		if _, err := auth.CreateUser(ctx, meta, name, false); err != nil {
			t.Fatal(err)
		}
	}
	aliceToken, _, err := auth.CreateToken(ctx, meta, "alice", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.AdminCreateOrganization(ctx, meta, "acme", "", "alice"); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	th := writethrottle.New(writethrottle.Config{Requests: 1, Window: time.Minute, Now: func() time.Time { return now }})
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authn := auth.NewAuthenticator(meta, auth.Config{AdminToken: testAdminToken, AdminUsername: "admin", Logger: logger})
	reg := registry.New(meta, blobs, registry.Options{PublicHost: "bsr.example.com", AllowAnonymousRead: true, WriteThrottle: th})
	mux := http.NewServeMux()
	mux.Handle(Prefix, New(reg, authn, logger))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	// 1st PUT consumes Alice's single slot.
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/v1/orgs/acme/members/bob", strings.NewReader(`{"role":"member"}`))
	req.Header.Set("Authorization", bearer(aliceToken))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("1st PUT status = %d, want 200", resp.StatusCode)
	}

	// 2nd write returns 429 Too Many Requests + Retry-After.
	req, _ = http.NewRequest(http.MethodDelete, srv.URL+"/api/v1/orgs/acme/members/bob", nil)
	req.Header.Set("Authorization", bearer(aliceToken))
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	wantError(t, resp.StatusCode, string(bodyBytes), http.StatusTooManyRequests, "resource_exhausted")
	if got := resp.Header.Get("Retry-After"); got != "60" {
		t.Fatalf("Retry-After = %q, want %q", got, "60")
	}

	// GET remains unaffected.
	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/api/v1/orgs/acme/members", nil)
	req.Header.Set("Authorization", bearer(aliceToken))
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET while throttled = %d, want 200", resp.StatusCode)
	}
}
