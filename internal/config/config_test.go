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
	// T011:
	if got, want := cfg.Storage.Blobs.Backend, "fs"; got != want {
		t.Errorf("storage.blobs.backend = %q, want %q", got, want)
	}
	if got, want := cfg.Storage.Blobs.S3.Region, "us-east-1"; got != want {
		t.Errorf("storage.blobs.s3.region = %q, want %q", got, want)
	}
	if cfg.Storage.Blobs.S3.UsePathStyle {
		t.Error("storage.blobs.s3.use_path_style = true, want false")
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

// T011:
func TestLoadBlobsS3FromYAML(t *testing.T) {
	path := writeConfig(t, `
storage:
  data_dir: ""
  sqlite_path: "/var/lib/pbsr/pbsr.db"
  blobs:
    backend: "s3"
    s3:
      bucket: "proto-blobs"
      region: "auto"
      endpoint: "https://acct.r2.cloudflarestorage.com"
      use_path_style: true
      prefix: "registry/blobs"
      access_key_id: "AKIA123"
      secret_access_key: "SECRET456"
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got, want := cfg.Storage.Blobs.Backend, "s3"; got != want {
		t.Errorf("backend = %q, want %q", got, want)
	}
	s3 := cfg.Storage.Blobs.S3
	if s3.Bucket != "proto-blobs" || s3.Region != "auto" ||
		s3.Endpoint != "https://acct.r2.cloudflarestorage.com" ||
		!s3.UsePathStyle || s3.Prefix != "registry/blobs" ||
		s3.AccessKeyID != "AKIA123" || s3.SecretAccessKey != "SECRET456" {
		t.Errorf("unexpected s3 config: %+v", s3)
	}
}

func TestEnvOverridesBlobsS3(t *testing.T) {
	path := writeConfig(t, `
storage:
  blobs:
    backend: "fs"
    s3:
      bucket: "from-yaml"
      region: "eu-west-1"
      endpoint: "http://yaml:9000"
      use_path_style: false
      prefix: "yaml-prefix"
      access_key_id: "YAMLKEY"
      secret_access_key: "YAMLSECRET"
`)
	t.Setenv("PBSR_STORAGE_BLOBS_BACKEND", "s3")
	t.Setenv("PBSR_STORAGE_BLOBS_S3_BUCKET", "from-env")
	t.Setenv("PBSR_STORAGE_BLOBS_S3_REGION", "ap-southeast-1")
	t.Setenv("PBSR_STORAGE_BLOBS_S3_ENDPOINT", "http://127.0.0.1:9000")
	t.Setenv("PBSR_STORAGE_BLOBS_S3_USE_PATH_STYLE", "true")
	t.Setenv("PBSR_STORAGE_BLOBS_S3_PREFIX", "env-prefix/")
	t.Setenv("PBSR_STORAGE_BLOBS_S3_ACCESS_KEY_ID", "ENVKEY")
	t.Setenv("PBSR_STORAGE_BLOBS_S3_SECRET_ACCESS_KEY", "ENVSECRET")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got, want := cfg.Storage.Blobs.Backend, "s3"; got != want {
		t.Errorf("backend = %q, want %q", got, want)
	}
	s3 := cfg.Storage.Blobs.S3
	if s3.Bucket != "from-env" || s3.Region != "ap-southeast-1" ||
		s3.Endpoint != "http://127.0.0.1:9000" || !s3.UsePathStyle ||
		s3.Prefix != "env-prefix/" || s3.AccessKeyID != "ENVKEY" ||
		s3.SecretAccessKey != "ENVSECRET" {
		t.Errorf("unexpected s3 env config: %+v", s3)
	}
}

func TestEnvInvalidBlobsUsePathStyle(t *testing.T) {
	t.Setenv("PBSR_STORAGE_BLOBS_S3_USE_PATH_STYLE", "not-a-bool")
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted invalid PBSR_STORAGE_BLOBS_S3_USE_PATH_STYLE")
	}
}

func TestValidateBlobsConfig(t *testing.T) {
	// s3 without bucket => error
	noBucket := Default()
	noBucket.Storage.Blobs.Backend = "s3"
	if err := noBucket.Validate(); err == nil {
		t.Error("Validate accepted backend=s3 without bucket")
	}

	// unknown backend => error
	badBackend := Default()
	badBackend.Storage.Blobs.Backend = "gcs"
	if err := badBackend.Validate(); err == nil {
		t.Error("Validate accepted unknown backend=gcs")
	}

	// empty backend => error
	emptyBackend := Default()
	emptyBackend.Storage.Blobs.Backend = ""
	if err := emptyBackend.Validate(); err == nil {
		t.Error("Validate accepted empty backend")
	}

	// partial static credentials => error
	keyOnly := Default()
	keyOnly.Storage.Blobs.Backend = "s3"
	keyOnly.Storage.Blobs.S3.Bucket = "b"
	keyOnly.Storage.Blobs.S3.AccessKeyID = "AKIA"
	if err := keyOnly.Validate(); err == nil {
		t.Error("Validate accepted access_key_id without secret_access_key")
	}

	// data_dir empty allowed only when blobs=s3 and sqlite_path is set
	fsNoDataDir := Default()
	fsNoDataDir.Storage.DataDir = ""
	fsNoDataDir.Storage.SQLitePath = "/tmp/pbsr.db"
	if err := fsNoDataDir.Validate(); err == nil {
		t.Error("Validate accepted empty data_dir with blobs.backend=fs")
	}

	s3NoSQLiteNoDataDir := Default()
	s3NoSQLiteNoDataDir.Storage.DataDir = ""
	s3NoSQLiteNoDataDir.Storage.Blobs.Backend = "s3"
	s3NoSQLiteNoDataDir.Storage.Blobs.S3.Bucket = "b"
	if err := s3NoSQLiteNoDataDir.Validate(); err == nil {
		t.Error("Validate accepted empty data_dir with sqlite_path empty")
	}

	s3WithSQLiteNoDataDir := Default()
	s3WithSQLiteNoDataDir.Storage.DataDir = ""
	s3WithSQLiteNoDataDir.Storage.SQLitePath = "/tmp/pbsr.db"
	s3WithSQLiteNoDataDir.Storage.Blobs.Backend = "s3"
	s3WithSQLiteNoDataDir.Storage.Blobs.S3.Bucket = "b"
	if err := s3WithSQLiteNoDataDir.Validate(); err != nil {
		t.Errorf("Validate rejected empty data_dir when blobs=s3 and sqlite_path is set: %v", err)
	}
}

// T012:
func TestDefaultMetadataBackendIsSQLite(t *testing.T) {
	cfg := Default()
	if got, want := cfg.Storage.Metadata.Backend, "sqlite"; got != want {
		t.Errorf("storage.metadata.backend = %q, want %q", got, want)
	}
	if cfg.Storage.Metadata.DSN != "" {
		t.Errorf("storage.metadata.dsn = %q, want empty", cfg.Storage.Metadata.DSN)
	}
}

func TestPhase1StorageConfigKeepsSQLiteMetadata(t *testing.T) {
	path := writeConfig(t, `
storage:
  data_dir: "/tmp/pbsr-data"
  sqlite_path: "/tmp/pbsr-data/custom.db"
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Storage.Metadata.Backend != "sqlite" || cfg.Storage.Metadata.DSN != "" {
		t.Errorf("storage.metadata = %+v, want sqlite with empty dsn", cfg.Storage.Metadata)
	}
	if cfg.Storage.DataDir != "/tmp/pbsr-data" || cfg.Storage.SQLitePath != "/tmp/pbsr-data/custom.db" {
		t.Errorf("storage = %+v", cfg.Storage)
	}
}

func TestLoadMetadataPostgresFromYAML(t *testing.T) {
	path := writeConfig(t, `
storage:
  metadata:
    backend: "postgres"
    dsn: "postgres://pbsr:secret@db.internal:5432/pbsr?pool_max_conns=8"
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got, want := cfg.Storage.Metadata.Backend, "postgres"; got != want {
		t.Errorf("storage.metadata.backend = %q, want %q", got, want)
	}
	if got, want := cfg.Storage.Metadata.DSN, "postgres://pbsr:secret@db.internal:5432/pbsr?pool_max_conns=8"; got != want {
		t.Errorf("storage.metadata.dsn = %q, want %q", got, want)
	}
}

func TestEnvOverridesMetadata(t *testing.T) {
	path := writeConfig(t, `
storage:
  metadata:
    backend: "sqlite"
    dsn: "postgres://yaml/db"
`)
	t.Setenv("PBSR_STORAGE_METADATA_BACKEND", "postgres")
	t.Setenv("PBSR_STORAGE_METADATA_DSN", "postgres://env:pw@127.0.0.1:5432/pbsr")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Storage.Metadata.Backend != "postgres" || cfg.Storage.Metadata.DSN != "postgres://env:pw@127.0.0.1:5432/pbsr" {
		t.Errorf("storage.metadata = %+v, want env overrides", cfg.Storage.Metadata)
	}
}

func TestValidateMetadataConfig(t *testing.T) {
	noDSN := Default()
	noDSN.Storage.Metadata.Backend = "postgres"
	if err := noDSN.Validate(); err == nil {
		t.Error("Validate accepted backend=postgres without dsn")
	}

	badBackend := Default()
	badBackend.Storage.Metadata.Backend = "mysql"
	if err := badBackend.Validate(); err == nil {
		t.Error("Validate accepted unknown metadata backend=mysql")
	}

	emptyBackend := Default()
	emptyBackend.Storage.Metadata.Backend = ""
	if err := emptyBackend.Validate(); err == nil {
		t.Error("Validate accepted empty metadata backend")
	}

	// data_dir may be empty only when neither blobs (fs) nor metadata (sqlite without path) need it.
	pgS3NoDataDir := Default()
	pgS3NoDataDir.Storage.DataDir = ""
	pgS3NoDataDir.Storage.Blobs.Backend = "s3"
	pgS3NoDataDir.Storage.Blobs.S3.Bucket = "b"
	pgS3NoDataDir.Storage.Metadata.Backend = "postgres"
	pgS3NoDataDir.Storage.Metadata.DSN = "postgres://localhost/pbsr"
	if err := pgS3NoDataDir.Validate(); err != nil {
		t.Errorf("Validate rejected empty data_dir with postgres + s3: %v", err)
	}

	pgFSNoDataDir := pgS3NoDataDir
	pgFSNoDataDir.Storage.Blobs.Backend = "fs"
	if err := pgFSNoDataDir.Validate(); err == nil {
		t.Error("Validate accepted empty data_dir with postgres + fs blobs")
	}
}
