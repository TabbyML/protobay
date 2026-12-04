package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TabbyML/protobay/internal/storage"
	"github.com/TabbyML/protobay/internal/storage/sqlite"
)

func TestWebhookCLI(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	configPath := filepath.Join(dir, "protobay.yaml")
	if err := os.WriteFile(configPath, []byte("storage:\n  data_dir: "+dataDir+"\n"), 0o600); err != nil {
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
	mustRun("org", "create", "acme", "--owner", "alice")

	// Create a module under acme so we can test --module scoping.
	ctx := context.Background()
	meta, err := sqlite.Open(ctx, filepath.Join(dataDir, "protobay.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	acme, err := meta.GetOwnerByName(ctx, "acme")
	if err != nil {
		t.Fatalf("GetOwnerByName: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	mod := storage.Module{
		ID:               storage.NewID(),
		OwnerID:          acme.ID,
		Name:             "payments",
		Visibility:       storage.VisibilityPublic,
		State:            storage.ModuleStateActive,
		DefaultLabelName: "main",
		CreateTime:       now,
		UpdateTime:       now,
	}
	if err := meta.CreateModule(ctx, mod); err != nil {
		t.Fatalf("CreateModule: %v", err)
	}
	if err := meta.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// 1. Create an org-wide webhook with default events.
	out := mustRun("webhook", "create", "--owner", "acme", "--url", "https://hooks.example.com/org")
	if !strings.HasPrefix(out, "created webhook ") ||
		!strings.Contains(out, "owner=acme") ||
		!strings.Contains(out, "events=commit.pushed,label.updated") {
		t.Fatalf("webhook create (org) stdout = %q", out)
	}
	orgHookID := strings.Fields(out)[2]

	// 2. Create a module-scoped webhook with secret and custom event.
	const secret = "super-secret-value"
	out = mustRun("webhook", "create",
		"--owner", "acme",
		"--module", "payments",
		"--url", "https://hooks.example.com/payments",
		"--secret", secret,
		"--events", "commit.pushed",
	)
	if !strings.HasPrefix(out, "created webhook ") ||
		!strings.Contains(out, "module=payments") ||
		!strings.Contains(out, "events=commit.pushed") {
		t.Fatalf("webhook create (module) stdout = %q", out)
	}
	if strings.Contains(out, secret) {
		t.Fatalf("webhook create leaked secret to stdout: %q", out)
	}
	modHookID := strings.Fields(out)[2]

	// Verify secret persisted in DB.
	meta, err = sqlite.Open(ctx, filepath.Join(dataDir, "protobay.db"))
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	stored, err := meta.GetWebhook(ctx, modHookID)
	if err != nil {
		t.Fatalf("GetWebhook: %v", err)
	}
	if stored.Secret != secret || stored.ModuleID != mod.ID || stored.Events != "commit.pushed" {
		t.Fatalf("stored webhook = %+v", stored)
	}
	_ = meta.Close()

	// 3. List all webhooks for acme.
	out = mustRun("webhook", "list", "--owner", "acme")
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 3 || lines[0] != "ID\tMODULE\tEVENTS\tACTIVE\tURL\tCREATED" {
		t.Fatalf("webhook list stdout = %q", out)
	}
	if !strings.HasPrefix(lines[1], orgHookID+"\t-\tcommit.pushed,label.updated\ttrue\thttps://hooks.example.com/org\t") {
		t.Fatalf("webhook list line 1 = %q", lines[1])
	}
	if !strings.HasPrefix(lines[2], modHookID+"\tpayments\tcommit.pushed\ttrue\thttps://hooks.example.com/payments\t") {
		t.Fatalf("webhook list line 2 = %q", lines[2])
	}

	// 4. List webhooks filtered by --module payments.
	out = mustRun("webhook", "list", "--owner", "acme", "--module", "payments")
	lines = strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[1], modHookID+"\tpayments\t") {
		t.Fatalf("webhook list --module stdout = %q", out)
	}

	// 5. Delete org webhook and confirm list only has modHookID.
	out = mustRun("webhook", "delete", orgHookID)
	if out != "deleted webhook "+orgHookID+"\n" {
		t.Fatalf("webhook delete stdout = %q", out)
	}
	out = mustRun("webhook", "list", "--owner", "acme")
	if strings.Contains(out, orgHookID) || !strings.Contains(out, modHookID) {
		t.Fatalf("webhook list after delete = %q", out)
	}

	// 6. Error cases: exit 1 for domain errors, 2 for usage/validation errors.
	for _, tc := range []struct {
		args []string
		code int
	}{
		{[]string{"webhook"}, 2},
		{[]string{"webhook", "unknown"}, 2},
		{[]string{"webhook", "create", "--owner", "acme"}, 2},                                           // missing --url
		{[]string{"webhook", "create", "--url", "https://example.com"}, 2},                              // missing --owner
		{[]string{"webhook", "create", "--owner", "acme", "--url", "ftp://example.com"}, 2},             // invalid scheme
		{[]string{"webhook", "create", "--owner", "acme", "--url", "https://example.com", "--events", "bad"}, 2},
		{[]string{"webhook", "create", "--owner", "nobody", "--url", "https://example.com"}, 1},         // unknown owner
		{[]string{"webhook", "create", "--owner", "acme", "--module", "missing", "--url", "https://example.com"}, 1},
		{[]string{"webhook", "list"}, 2},                                                                // missing --owner
		{[]string{"webhook", "list", "--owner", "nobody"}, 1},                                           // unknown owner
		{[]string{"webhook", "list", "--owner", "acme", "--module", "missing"}, 1},                      // unknown module
		{[]string{"webhook", "delete"}, 2},                                                              // missing id
		{[]string{"webhook", "delete", orgHookID}, 1},                                                   // already deleted
	} {
		if code, _, errOut := exec(tc.args...); code != tc.code {
			t.Errorf("protobay %s: exit %d, want %d (stderr=%q)", strings.Join(tc.args, " "), code, tc.code, errOut)
		}
	}
}
