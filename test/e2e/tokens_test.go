//go:build e2e

package e2e

import (
	"context"
	"strings"
	"testing"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/module/v1/modulev1connect"
	modulev1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/module/v1"
	"connectrpc.com/connect"
)

// TestTokenLifecycle covers `protobay token list` and `protobay token revoke`: a
// listed token works with buf until it is revoked, after which buf calls
// fail as unauthenticated.
func TestTokenLifecycle(t *testing.T) {
	h := newHarness(t)

	h.protobay(t, "user", "create", "dave")
	keepToken := h.protobay(t, "token", "create", "--user", "dave", "--note", "keep")
	revokeToken := h.protobay(t, "token", "create", "--user", "dave", "--note", "lifecycle", "--expires", "720h")

	var revokeID string
	t.Run("01_token_list", func(t *testing.T) {
		rows := tsvRows(h.protobay(t, "token", "list", "--user", "dave"))
		if got := strings.Join(rows[0], ","); got != "ID,NOTE,CREATED,EXPIRES,LAST_USED" {
			t.Fatalf("token list header = %q", got)
		}
		notes := map[string][]string{}
		for _, row := range rows[1:] {
			if len(row) != 5 {
				t.Fatalf("token list row %v has %d fields, want 5", row, len(row))
			}
			notes[row[1]] = row
		}
		if len(notes) != 2 || notes["keep"] == nil || notes["lifecycle"] == nil {
			t.Fatalf("token list rows = %v, want notes keep and lifecycle", rows[1:])
		}
		if notes["keep"][3] != "never" || notes["lifecycle"][3] == "never" {
			t.Fatalf("EXPIRES column wrong: %v", rows[1:])
		}
		listed := h.protobay(t, "token", "list", "--user", "dave")
		for _, plaintext := range []string{keepToken, revokeToken} {
			if strings.Contains(listed, plaintext) {
				t.Fatal("token list leaked a plaintext token")
			}
		}
		revokeID = notes["lifecycle"][0]
	})

	dave := h.newProfile(t, "dave")
	modDir := h.writeModuleDir(t, "dave", "notes")

	t.Run("02_token_works_before_revoke", func(t *testing.T) {
		dave.login(t, revokeToken)
		res := dave.mustRun(t, dave.home, "registry", "whoami", h.host)
		if !strings.Contains(res.stdout, "dave") {
			t.Fatalf("whoami output does not mention dave: %s", res)
		}
		res = dave.mustRun(t, modDir, "push", "--create")
		pushedCommitID(t, h, res, "dave", "notes")

		rows := tsvRows(h.protobay(t, "token", "list", "--user", "dave"))
		for _, row := range rows[1:] {
			if row[0] == revokeID && row[4] == "never" {
				t.Fatalf("LAST_USED not updated after use: %v", row)
			}
		}
	})

	t.Run("03_revoke", func(t *testing.T) {
		res := h.runProtobay(t, "", "token", "revoke", revokeID, "--user", "other")
		if res.err == nil || !strings.Contains(res.stderr, "does not belong to user") {
			t.Fatalf("revoke with the wrong --user must fail: %s", res)
		}
		res = h.runProtobay(t, "", "token", "revoke", "does-not-exist")
		if res.err == nil || !strings.Contains(res.stderr, "not found") {
			t.Fatalf("revoke of an unknown id must fail: %s", res)
		}
		if out := h.protobay(t, "token", "revoke", revokeID, "--user", "dave"); out != "revoked token "+revokeID {
			t.Fatalf("unexpected revoke output: %q", out)
		}
		listed := h.protobay(t, "token", "list", "--user", "dave")
		if strings.Contains(listed, revokeID) || !strings.Contains(listed, "\tkeep\t") {
			t.Fatalf("token list after revoke should only show the kept token:\n%s", listed)
		}
	})

	t.Run("04_revoked_token_rejected_by_buf", func(t *testing.T) {
		// buf reports an Unauthenticated whoami as "Not currently logged in".
		res := dave.mustFail(t, dave.home, "registry", "whoami", h.host)
		if !strings.Contains(res.stderr, "Not currently logged in") {
			t.Fatalf("whoami with a revoked token should fail as unauthenticated: %s", res)
		}
		writeFile(t, modDir, moduleProtoPath("dave", "notes"), readFile(t, modDir, moduleProtoPath("dave", "notes"))+"\nmessage AfterRevoke {}\n")
		// buf reports an Unauthenticated RPC as an invalid token.
		res = dave.mustFail(t, modDir, "push")
		if !strings.Contains(res.stderr, "Buf API token for "+h.host+" is invalid") {
			t.Fatalf("push with a revoked token should fail as unauthenticated: %s", res)
		}
		modules := modulev1connect.NewModuleServiceClient(h.httpClient, h.baseURL, bearer(revokeToken))
		_, err := modules.ListModules(context.Background(), connect.NewRequest(&modulev1.ListModulesRequest{}))
		if connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("ListModules with a revoked token: err=%v, want Unauthenticated", err)
		}

		// The other token of the same user keeps working.
		dave.login(t, keepToken)
		res = dave.mustRun(t, modDir, "push")
		pushedCommitID(t, h, res, "dave", "notes")
	})
}
