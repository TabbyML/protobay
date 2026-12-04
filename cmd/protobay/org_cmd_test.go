package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestOrgCLI exercises `protobay org create` and `protobay org member add|remove|list`
// against a real sqlite database.
func TestOrgCLI(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "protobay.yaml")
	if err := os.WriteFile(configPath, []byte("storage:\n  data_dir: "+filepath.Join(dir, "data")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PROTOBAY_STORAGE_SQLITE_PATH", "")

	c := defaultCLI()
	exec := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := c.run(context.Background(), append(args, "--config", configPath), &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}
	mustRun := func(args ...string) string {
		t.Helper()
		code, out, errOut := exec(args...)
		if code != 0 {
			t.Fatalf("protobay %s: exit %d, stderr %q", strings.Join(args, " "), code, errOut)
		}
		return out
	}

	mustRun("user", "create", "alice")
	mustRun("user", "create", "bob")
	mustRun("user", "create", "carol")

	out := mustRun("org", "create", "acme", "--owner", "alice", "--description", "ACME Corp")
	if !strings.HasPrefix(out, "created organization acme (id=") || !strings.Contains(out, "owner=alice") {
		t.Fatalf("org create stdout = %q", out)
	}
	if out := mustRun("org", "create", "solo"); !strings.HasPrefix(out, "created organization solo (id=") {
		t.Fatalf("org create (no owner) stdout = %q", out)
	}

	if out := mustRun("org", "member", "add", "acme", "bob"); out != "bob is now member of acme\n" {
		t.Fatalf("member add stdout = %q", out)
	}
	if out := mustRun("org", "member", "add", "acme", "bob", "--role", "owner"); out != "bob is now owner of acme\n" {
		t.Fatalf("member add --role owner stdout = %q", out)
	}
	if out := mustRun("org", "member", "add", "acme", "carol", "--role", "viewer"); out != "carol is now viewer of acme\n" {
		t.Fatalf("member add --role viewer stdout = %q", out)
	}

	out = mustRun("org", "member", "list", "acme")
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 4 || lines[0] != "USERNAME\tROLE\tADDED" ||
		!strings.HasPrefix(lines[1], "alice\towner\t") ||
		!strings.HasPrefix(lines[2], "bob\towner\t") ||
		!strings.HasPrefix(lines[3], "carol\tviewer\t") {
		t.Fatalf("member list stdout = %q", out)
	}

	if out := mustRun("org", "member", "remove", "acme", "alice"); out != "removed alice from acme\n" {
		t.Fatalf("member remove stdout = %q", out)
	}
	out = mustRun("org", "member", "list", "acme")
	if strings.Contains(out, "alice") || !strings.Contains(out, "bob\towner\t") {
		t.Fatalf("member list after remove = %q", out)
	}

	// Error cases: exit 1 for domain errors, 2 for usage errors.
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"org", "create", "acme"}, 1},                       // already exists
		{[]string{"org", "create", "alice"}, 1},                      // name taken by user
		{[]string{"org", "create", "api"}, 1},                        // reserved
		{[]string{"org", "create", "other", "--owner", "nobody"}, 1}, // unknown owner
		{[]string{"org", "member", "add", "acme", "nobody"}, 1},      // unknown user
		{[]string{"org", "member", "add", "alice", "bob"}, 1},        // not an org
		{[]string{"org", "member", "remove", "acme", "alice"}, 1},    // not a member
		{[]string{"org", "member", "list", "missing"}, 1},            // unknown org
		{[]string{"org", "member", "add", "acme", "bob", "--role", "x"}, 2},
		{[]string{"org", "member", "add", "acme"}, 2},
		{[]string{"org", "member", "frob", "acme"}, 2},
		{[]string{"org", "create"}, 2},
		{[]string{"org"}, 2},
	} {
		if code, _, _ := exec(tc.args...); code != tc.code {
			t.Errorf("protobay %s: exit %d, want %d", strings.Join(tc.args, " "), code, tc.code)
		}
	}
}
