package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/icycodes/protobay/internal/digest"
	"github.com/icycodes/protobay/internal/storage"
	"github.com/icycodes/protobay/internal/storage/blobfs"
	"github.com/icycodes/protobay/internal/storage/sqlite"
)

// gcFixture is a throwaway SQLite + filesystem store seeded with one commit.
type gcFixture struct {
	configPath string
	blobRoot   string
	referenced []string // blob keys referenced by metadata
	orphan     string   // unreferenced, backdated past the grace window
	recent     string   // unreferenced, freshly written (protected by grace)
}

// newGCFixture creates the store, records a commit that references the proto
// and synthesized buf.yaml blobs, and writes an old orphan plus a fresh orphan.
func newGCFixture(t *testing.T) gcFixture {
	t.Helper()
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	configPath := filepath.Join(dir, "protobay.yaml")
	if err := os.WriteFile(configPath, []byte("storage:\n  data_dir: "+dataDir+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Pin storage settings so ambient PROTOBAY_* variables cannot redirect it.
	t.Setenv("PROTOBAY_STORAGE_DATA_DIR", dataDir)
	t.Setenv("PROTOBAY_STORAGE_SQLITE_PATH", "")
	t.Setenv("PROTOBAY_STORAGE_BLOBS_BACKEND", "fs")
	t.Setenv("PROTOBAY_STORAGE_METADATA_BACKEND", "sqlite")

	ctx := context.Background()
	meta, err := sqlite.Open(ctx, filepath.Join(dataDir, "protobay.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer meta.Close()

	blobRoot := filepath.Join(dataDir, "blobs")
	blobs, err := blobfs.New(blobRoot)
	if err != nil {
		t.Fatalf("open blobs: %v", err)
	}

	now := time.Now().UTC()
	owner := storage.Owner{ID: storage.NewID(), Name: "acme", Kind: storage.OwnerKindOrganization,
		CreateTime: now, UpdateTime: now}
	if err := meta.CreateOwner(ctx, owner); err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	mod := storage.Module{ID: storage.NewID(), OwnerID: owner.ID, Name: "weather",
		Visibility: storage.VisibilityPublic, State: storage.ModuleStateActive,
		DefaultLabelName: "main", CreateTime: now, UpdateTime: now}
	if err := meta.CreateModule(ctx, mod); err != nil {
		t.Fatalf("CreateModule: %v", err)
	}

	protoContent := []byte("syntax = \"proto3\";\npackage acme.weather.v1;\n")
	yamlContent := []byte("version: v1\nname: bsr.test/acme/weather\n")
	commit := storage.Commit{
		ID: storage.NewID(), OwnerID: owner.ID, ModuleID: mod.ID,
		B5Digest: digest.Shake256([]byte("b5")), B4Digest: digest.Shake256([]byte("b4")),
		V1BufYAMLDigest: digest.Shake256(yamlContent), CreateTime: now,
		Files: []storage.CommitFile{{Path: "weather.proto", Type: storage.FileTypeProto,
			Digest: digest.Shake256(protoContent)}},
	}
	if err := meta.CreateCommit(ctx, commit); err != nil {
		t.Fatalf("CreateCommit: %v", err)
	}

	put := func(content []byte) string {
		key := hex.EncodeToString(digest.Shake256(content))
		if err := blobs.Put(ctx, key, content); err != nil {
			t.Fatalf("Put: %v", err)
		}
		return key
	}
	protoKey := put(protoContent)
	yamlKey := put(yamlContent)
	orphan := put([]byte("orphaned content"))
	recent := put([]byte("recent orphan"))

	old := now.Add(-48 * time.Hour)
	if err := os.Chtimes(filepath.Join(blobRoot, "shake256", orphan[:2], orphan), old, old); err != nil {
		t.Fatalf("Chtimes orphan: %v", err)
	}

	return gcFixture{
		configPath: configPath,
		blobRoot:   blobRoot,
		referenced: []string{protoKey, yamlKey},
		orphan:     orphan,
		recent:     recent,
	}
}

func (f gcFixture) exists(t *testing.T, key string) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(f.blobRoot, "shake256", key[:2], key))
	return err == nil
}

func TestBlobGCDryRunDeletesNothing(t *testing.T) {
	f := newGCFixture(t)
	var stdout, stderr bytes.Buffer
	if code := run([]string{"blob", "gc", "--config", f.configPath, "--dry-run"}, &stdout, &stderr); code != 0 {
		t.Fatalf("dry-run exit=%d stderr=%q", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, f.orphan) {
		t.Fatalf("dry-run output missing orphan %s:\n%s", f.orphan, out)
	}
	if strings.Contains(out, f.recent) {
		t.Fatalf("dry-run listed recent orphan %s:\n%s", f.recent, out)
	}
	for _, key := range f.referenced {
		if strings.Contains(out, key) {
			t.Fatalf("dry-run listed referenced blob %s:\n%s", key, out)
		}
	}
	if !strings.Contains(out, "dry-run: 1 blobs") {
		t.Fatalf("dry-run summary = %q, want 1 blob", out)
	}
	for _, key := range append(append([]string{}, f.referenced...), f.orphan, f.recent) {
		if !f.exists(t, key) {
			t.Fatalf("dry-run deleted %s", key)
		}
	}
}

func TestBlobGCDeletesOnlyOldOrphans(t *testing.T) {
	f := newGCFixture(t)
	var stdout, stderr bytes.Buffer
	if code := run([]string{"blob", "gc", "--config", f.configPath, "--yes", "--grace", "1h"}, &stdout, &stderr); code != 0 {
		t.Fatalf("gc exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "deleted 1 blobs") {
		t.Fatalf("gc output = %q, want \"deleted 1 blobs\"", stdout.String())
	}
	if f.exists(t, f.orphan) {
		t.Fatal("orphan blob was not deleted")
	}
	if !f.exists(t, f.recent) {
		t.Fatal("recent orphan was deleted despite the grace window")
	}
	for _, key := range f.referenced {
		if !f.exists(t, key) {
			t.Fatalf("referenced blob %s was deleted", key)
		}
	}
}

func TestBlobGCInteractiveConfirmation(t *testing.T) {
	f := newGCFixture(t)
	c := defaultCLI()
	c.stdin = strings.NewReader("y\n")
	var stdout, stderr bytes.Buffer
	if code := c.run(context.Background(), []string{"blob", "gc", "--config", f.configPath, "--grace", "1h"}, &stdout, &stderr); code != 0 {
		t.Fatalf("gc exit=%d stderr=%q", code, stderr.String())
	}
	if f.exists(t, f.orphan) {
		t.Fatal("orphan not deleted after interactive confirmation")
	}
	if !f.exists(t, f.recent) {
		t.Fatal("recent orphan deleted after interactive confirmation")
	}
}

func TestBlobGCAbortsWithoutConfirmation(t *testing.T) {
	f := newGCFixture(t)
	c := defaultCLI()
	c.stdin = strings.NewReader("n\n")
	var stdout, stderr bytes.Buffer
	if code := c.run(context.Background(), []string{"blob", "gc", "--config", f.configPath, "--grace", "1h"}, &stdout, &stderr); code != 1 {
		t.Fatalf("aborted gc exit=%d, want 1; stderr=%q", code, stderr.String())
	}
	if !f.exists(t, f.orphan) {
		t.Fatal("orphan deleted after abort")
	}
}

func TestBlobUsage(t *testing.T) {
	for _, args := range [][]string{{"blob"}, {"blob", "bogus"}} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 2 {
			t.Fatalf("run(%v) exit=%d, want 2", args, code)
		}
		if !strings.Contains(stderr.String(), "blob gc") {
			t.Fatalf("run(%v) usage = %q, want blob gc", args, stderr.String())
		}
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"blob", "gc", "--grace", "-1s"}, &stdout, &stderr); code != 2 {
		t.Fatalf("negative grace exit=%d, want 2", code)
	}
}

func TestPlanBlobGC(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	blobs := []storage.BlobInfo{
		{Key: "old", Size: 10, ModTime: now.Add(-2 * time.Hour)},
		{Key: "fresh", Size: 20, ModTime: now.Add(-time.Minute)},
		{Key: "referenced", Size: 30, ModTime: now.Add(-72 * time.Hour)},
	}
	referenced := map[string]struct{}{"referenced": {}}

	plan := planBlobGC(blobs, referenced, now, time.Hour)
	if len(plan) != 1 || plan[0].Key != "old" {
		t.Fatalf("plan(grace=1h) = %+v, want only old", plan)
	}
	plan = planBlobGC(blobs, referenced, now, 0)
	if len(plan) != 2 {
		t.Fatalf("plan(grace=0) = %+v, want old and fresh", plan)
	}
}
