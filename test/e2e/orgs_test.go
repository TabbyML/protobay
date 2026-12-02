//go:build e2e

package e2e

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

// TestOrgsRBAC drives organization membership end to end: the protobay org CLI
// manages members, buf push/export enforce org RBAC on a private org module,
// and the /api/v1/orgs/{org}/members JSON API reflects the membership.
func TestOrgsRBAC(t *testing.T) {
	h := newHarness(t)

	h.protobay(t, "user", "create", "carol")
	carolToken := h.protobay(t, "token", "create", "--user", "carol", "--note", "e2e")

	acme := h.newProfile(t, "acme")
	acme.login(t, h.acmeToken)
	carol := h.newProfile(t, "carol")
	carol.login(t, carolToken)
	other := h.newProfile(t, "other")
	other.login(t, h.otherToken)

	const org, module = "platform", "orgapi"
	ref := h.host + "/" + org + "/" + module
	modDir := h.writeModuleDir(t, org, module)
	protoPath := moduleProtoPath(org, module)

	t.Run("01_org_create_and_member_add", func(t *testing.T) {
		out := h.protobay(t, "org", "create", org, "--owner", "acme", "--description", "Platform team")
		if !strings.HasPrefix(out, "created organization platform (id=") || !strings.Contains(out, "owner=acme") {
			t.Fatalf("unexpected org create output: %q", out)
		}
		out = h.protobay(t, "org", "member", "add", org, "carol")
		if out != "carol is now member of platform" {
			t.Fatalf("unexpected member add output: %q", out)
		}
		rows := tsvRows(h.protobay(t, "org", "member", "list", org))
		if got := rows[0]; strings.Join(got, ",") != "USERNAME,ROLE,ADDED" {
			t.Fatalf("member list header = %v", got)
		}
		roles := map[string]string{}
		for _, row := range rows[1:] {
			roles[row[0]] = row[1]
		}
		if roles["acme"] != "owner" || roles["carol"] != "member" || len(roles) != 2 {
			t.Fatalf("member roles = %v, want acme=owner carol=member", roles)
		}
	})

	t.Run("02_buf_organization_create", func(t *testing.T) {
		// OrganizationService via the real buf CLI: the creator becomes owner.
		carol.mustRun(t, carol.home, "registry", "organization", "create", h.host+"/carolorg")
		rows := tsvRows(h.protobay(t, "org", "member", "list", "carolorg"))
		if len(rows) != 2 || rows[1][0] != "carol" || rows[1][1] != "owner" {
			t.Fatalf("carolorg members = %v, want carol as owner", rows)
		}
		res := carol.mustFail(t, carol.home, "registry", "organization", "create", h.host+"/api")
		if !strings.Contains(res.stderr, "reserved") {
			t.Fatalf("creating a reserved org name should fail: %s", res)
		}
	})

	t.Run("03_non_member_cannot_create_in_org", func(t *testing.T) {
		otherDir := h.writeModuleDir(t, org, "intruder")
		res := other.mustFail(t, otherDir, "push", "--create")
		if !strings.Contains(res.stderr, "permission_denied") {
			t.Fatalf("non-member create in org should fail with permission_denied: %s", res)
		}
	})

	t.Run("04_member_pushes_private_org_module", func(t *testing.T) {
		res := carol.mustRun(t, modDir, "push", "--create")
		pushedCommitID(t, h, res, org, module)
	})

	t.Run("05_members_read_non_member_denied", func(t *testing.T) {
		want := readFile(t, modDir, protoPath)
		for _, p := range []*bufProfile{carol, acme} {
			out := filepath.Join(t.TempDir(), "out")
			p.mustRun(t, t.TempDir(), "export", ref, "-o", out)
			if got := readFile(t, out, protoPath); got != want {
				t.Fatalf("[%s] exported %s differs:\n got: %q\nwant: %q", p.name, protoPath, got, want)
			}
		}
		res := other.mustFail(t, t.TempDir(), "export", ref, "-o", filepath.Join(t.TempDir(), "out"))
		if !strings.Contains(res.stderr, "permission_denied") {
			t.Fatalf("non-member export should fail with permission_denied: %s", res)
		}
		anon := h.newProfile(t, "anon-org")
		res = anon.mustFail(t, t.TempDir(), "export", ref, "-o", filepath.Join(t.TempDir(), "out"))
		if !strings.Contains(res.stderr, "not authenticated") {
			t.Fatalf("anonymous export of a private org module should fail as unauthenticated: %s", res)
		}
	})

	t.Run("06_non_member_push_denied", func(t *testing.T) {
		writeFile(t, modDir, protoPath, readFile(t, modDir, protoPath)+"\nmessage FromOther {}\n")
		res := other.mustFail(t, modDir, "push")
		if !strings.Contains(res.stderr, "permission_denied") {
			t.Fatalf("non-member push should fail with permission_denied: %s", res)
		}
		// The org owner can push the same change.
		res = acme.mustRun(t, modDir, "push")
		pushedCommitID(t, h, res, org, module)
	})

	t.Run("07_members_json_api", func(t *testing.T) {
		resp := h.httpDo(t, http.MethodGet, "/api/v1/orgs/"+org+"/members", h.acmeToken, "", nil)
		if resp.status != http.StatusOK {
			t.Fatalf("GET members = %d: %s", resp.status, resp.body)
		}
		var list struct {
			Members []struct {
				Username   string `json:"username"`
				UserID     string `json:"user_id"`
				Role       string `json:"role"`
				CreateTime string `json:"create_time"`
			} `json:"members"`
		}
		if err := json.Unmarshal(resp.body, &list); err != nil {
			t.Fatalf("decode members: %v\n%s", err, resp.body)
		}
		roles := map[string]string{}
		for _, m := range list.Members {
			if m.UserID == "" || m.CreateTime == "" {
				t.Fatalf("member %+v lacks user_id/create_time", m)
			}
			roles[m.Username] = m.Role
		}
		if roles["acme"] != "owner" || roles["carol"] != "member" || len(roles) != 2 {
			t.Fatalf("API member roles = %v, want acme=owner carol=member", roles)
		}

		// A plain member cannot manage membership.
		resp = h.httpDo(t, http.MethodPut, "/api/v1/orgs/"+org+"/members/other", carolToken, "application/json", []byte(`{"role":"member"}`))
		assertAPIError(t, resp, http.StatusForbidden, "permission_denied")
		// A bad token is rejected outright.
		resp = h.httpDo(t, http.MethodGet, "/api/v1/orgs/"+org+"/members", "protobay_not_a_real_token", "", nil)
		assertAPIError(t, resp, http.StatusUnauthorized, "unauthenticated")

		// The org owner can add and remove a member over the API.
		resp = h.httpDo(t, http.MethodPut, "/api/v1/orgs/"+org+"/members/other", h.acmeToken, "application/json", []byte(`{"role":"member"}`))
		if resp.status != http.StatusOK || !strings.Contains(string(resp.body), `"username":"other"`) {
			t.Fatalf("PUT member = %d: %s", resp.status, resp.body)
		}
		out := filepath.Join(t.TempDir(), "out")
		other.mustRun(t, t.TempDir(), "export", ref, "-o", out)
		resp = h.httpDo(t, http.MethodDelete, "/api/v1/orgs/"+org+"/members/other", h.acmeToken, "", nil)
		if resp.status != http.StatusNoContent {
			t.Fatalf("DELETE member = %d: %s", resp.status, resp.body)
		}
	})

	t.Run("08_member_remove_revokes_access", func(t *testing.T) {
		out := h.protobay(t, "org", "member", "remove", org, "carol")
		if out != "removed carol from platform" {
			t.Fatalf("unexpected member remove output: %q", out)
		}
		res := carol.mustFail(t, t.TempDir(), "export", ref, "-o", filepath.Join(t.TempDir(), "out"))
		if !strings.Contains(res.stderr, "permission_denied") {
			t.Fatalf("removed member export should fail with permission_denied: %s", res)
		}
		writeFile(t, modDir, protoPath, readFile(t, modDir, protoPath)+"\nmessage FromCarol {}\n")
		res = carol.mustFail(t, modDir, "push")
		if !strings.Contains(res.stderr, "permission_denied") {
			t.Fatalf("removed member push should fail with permission_denied: %s", res)
		}
		rows := tsvRows(h.protobay(t, "org", "member", "list", org))
		if len(rows) != 2 || rows[1][0] != "acme" {
			t.Fatalf("member list after remove = %v, want only acme", rows)
		}
	})
}

// assertAPIError checks a protobay JSON API error response.
func assertAPIError(t *testing.T, resp httpResponse, status int, code string) {
	t.Helper()
	var body struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(resp.body, &body); err != nil {
		t.Fatalf("decode API error (status %d): %v\n%s", resp.status, err, resp.body)
	}
	if resp.status != status || body.Code != code {
		t.Fatalf("API error = %d %q, want %d %q: %s", resp.status, body.Code, status, code, resp.body)
	}
}

// tsvRows splits tab-separated CLI output into rows of fields.
func tsvRows(out string) [][]string {
	var rows [][]string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		rows = append(rows, strings.Split(line, "\t"))
	}
	return rows
}
