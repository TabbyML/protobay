package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunMigrateCreatesDatabase(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	configPath := filepath.Join(dir, "pbsr.yaml")
	if err := os.WriteFile(configPath, []byte("storage:\n  data_dir: "+dataDir+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PBSR_STORAGE_SQLITE_PATH", "")

	for i := 0; i < 2; i++ { // second run is a no-op
		var stdout, stderr bytes.Buffer
		if code := run([]string{"migrate", "--config", configPath}, &stdout, &stderr); code != 0 {
			t.Fatalf("migrate run %d exit = %d, stderr: %s", i, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), filepath.Join(dataDir, "pbsr.db")) {
			t.Fatalf("migrate stdout = %q", stdout.String())
		}
	}
	if _, err := os.Stat(filepath.Join(dataDir, "pbsr.db")); err != nil {
		t.Fatalf("database not created: %v", err)
	}
}
