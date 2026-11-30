package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeConfig(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pbsr.yaml")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestDefaultMatchesSpec(t *testing.T) {
	cfg := Default()

	if got, want := cfg.Server.Addr, ":8080"; got != want {
		t.Errorf("server.addr = %q, want %q", got, want)
	}
	if got, want := cfg.Server.PublicHost, "localhost:8080"; got != want {
		t.Errorf("server.public_host = %q, want %q", got, want)
	}
	if !cfg.Server.H2C {
		t.Error("server.h2c = false, want true")
	}
	if cfg.Server.TLS.CertFile != "" || cfg.Server.TLS.KeyFile != "" {
		t.Errorf("server.tls = %+v, want empty", cfg.Server.TLS)
	}
	if got, want := time.Duration(cfg.Server.ShutdownTimeout), 15*time.Second; got != want {
		t.Errorf("server.shutdown_timeout = %s, want %s", got, want)
	}
	if got, want := cfg.Server.MaxRequestBytes, int64(67108864); got != want {
		t.Errorf("server.max_request_bytes = %d, want %d", got, want)
	}
	if got, want := cfg.Storage.DataDir, "./data"; got != want {
		t.Errorf("storage.data_dir = %q, want %q", got, want)
	}
	if got, want := cfg.Storage.SQLitePath, ""; got != want {
		t.Errorf("storage.sqlite_path = %q, want %q", got, want)
	}
	if got, want := cfg.Auth.AdminUsername, "admin"; got != want {
		t.Errorf("auth.admin_username = %q, want %q", got, want)
	}
	if got, want := cfg.Auth.AdminToken, ""; got != want {
		t.Errorf("auth.admin_token = %q, want %q", got, want)
	}
	if !cfg.Auth.AllowAnonymousRead {
		t.Error("auth.allow_anonymous_read = false, want true")
	}
	if cfg.Registry.ValidateOnUpload {
		t.Error("registry.validate_on_upload = true, want false")
	}
	if got, want := cfg.Log.Level, "info"; got != want {
		t.Errorf("log.level = %q, want %q", got, want)
	}
	if got, want := cfg.Log.Format, "text"; got != want {
		t.Errorf("log.format = %q, want %q", got, want)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("default config failed Validate: %v", err)
	}
}

func TestLoadFileOverridesDefaults(t *testing.T) {
	path := writeConfig(t, `
server:
  addr: ":9090"
  public_host: "example.com:9090"
  h2c: false
  shutdown_timeout: 30s
  max_request_bytes: 1024
storage:
  data_dir: "/tmp/pbsr-data"
  sqlite_path: "/tmp/pbsr-data/custom.db"
auth:
  allow_anonymous_read: false
log:
  level: "debug"
  format: "json"
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if got, want := cfg.Server.Addr, ":9090"; got != want {
		t.Errorf("server.addr = %q, want %q", got, want)
	}
	if got, want := cfg.Server.PublicHost, "example.com:9090"; got != want {
		t.Errorf("server.public_host = %q, want %q", got, want)
	}
	if cfg.Server.H2C {
		t.Error("server.h2c = true, want false")
	}
	if got, want := time.Duration(cfg.Server.ShutdownTimeout), 30*time.Second; got != want {
		t.Errorf("server.shutdown_timeout = %s, want %s", got, want)
	}
	if got, want := cfg.Server.MaxRequestBytes, int64(1024); got != want {
		t.Errorf("server.max_request_bytes = %d, want %d", got, want)
	}
	if got, want := cfg.Storage.DataDir, "/tmp/pbsr-data"; got != want {
		t.Errorf("storage.data_dir = %q, want %q", got, want)
	}
	if got, want := cfg.Storage.SQLitePath, "/tmp/pbsr-data/custom.db"; got != want {
		t.Errorf("storage.sqlite_path = %q, want %q", got, want)
	}
	if cfg.Auth.AllowAnonymousRead {
		t.Error("auth.allow_anonymous_read = true, want false")
	}
	if got, want := cfg.Log.Level, "debug"; got != want {
		t.Errorf("log.level = %q, want %q", got, want)
	}
	if got, want := cfg.Log.Format, "json"; got != want {
		t.Errorf("log.format = %q, want %q", got, want)
	}
	// Untouched keys keep their defaults.
	if got, want := cfg.Auth.AdminUsername, "admin"; got != want {
		t.Errorf("auth.admin_username = %q, want default %q", got, want)
	}
}

func TestEnvOverridesFile(t *testing.T) {
	path := writeConfig(t, "server:\n  addr: \":9090\"\n")
	t.Setenv("PBSR_SERVER_ADDR", "127.0.0.1:1234")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got, want := cfg.Server.Addr, "127.0.0.1:1234"; got != want {
		t.Errorf("server.addr = %q, want env override %q", got, want)
	}
}

func TestEnvOverridesDefaults(t *testing.T) {
	t.Setenv("PBSR_SERVER_H2C", "false")
	t.Setenv("PBSR_SERVER_MAX_REQUEST_BYTES", "4096")
	t.Setenv("PBSR_SERVER_SHUTDOWN_TIMEOUT", "3s")
	t.Setenv("PBSR_STORAGE_DATA_DIR", "/var/lib/pbsr")
	t.Setenv("PBSR_ADMIN_TOKEN", "secret-token")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.H2C {
		t.Error("server.h2c = true, want false from env")
	}
	if got, want := cfg.Server.MaxRequestBytes, int64(4096); got != want {
		t.Errorf("server.max_request_bytes = %d, want %d", got, want)
	}
	if got, want := time.Duration(cfg.Server.ShutdownTimeout), 3*time.Second; got != want {
		t.Errorf("server.shutdown_timeout = %s, want %s", got, want)
	}
	if got, want := cfg.Storage.DataDir, "/var/lib/pbsr"; got != want {
		t.Errorf("storage.data_dir = %q, want %q", got, want)
	}
	if got, want := cfg.Auth.AdminToken, "secret-token"; got != want {
		t.Errorf("auth.admin_token = %q, want %q", got, want)
	}
}

func TestValidateRejectsPartialTLS(t *testing.T) {
	certOnly := Default()
	certOnly.Server.TLS.CertFile = "cert.pem"
	if err := certOnly.Validate(); err == nil {
		t.Error("Validate accepted cert_file without key_file")
	}

	keyOnly := Default()
	keyOnly.Server.TLS.KeyFile = "key.pem"
	if err := keyOnly.Validate(); err == nil {
		t.Error("Validate accepted key_file without cert_file")
	}

	both := Default()
	both.Server.TLS.CertFile = "cert.pem"
	both.Server.TLS.KeyFile = "key.pem"
	if err := both.Validate(); err != nil {
		t.Errorf("Validate rejected complete TLS config: %v", err)
	}
}

func TestValidateRejectsNonPositiveSizes(t *testing.T) {
	noBytes := Default()
	noBytes.Server.MaxRequestBytes = 0
	if err := noBytes.Validate(); err == nil {
		t.Error("Validate accepted max_request_bytes = 0")
	}

	noTimeout := Default()
	noTimeout.Server.ShutdownTimeout = 0
	if err := noTimeout.Validate(); err == nil {
		t.Error("Validate accepted shutdown_timeout = 0")
	}
}

func TestLoadRejectsInvalidFile(t *testing.T) {
	path := writeConfig(t, "server:\n  addr: \":8080\"\n  tls:\n    cert_file: \"cert.pem\"\n")
	if _, err := Load(path); err == nil {
		t.Error("Load accepted config with cert_file but no key_file")
	}
}
