package config

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func writeConfig(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "protobay.yaml")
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
	if cfg.Auth.DisablePasswordLogin {
		t.Error("auth.disable_password_login = true, want false")
	}
	if cfg.Registry.ValidateOnUpload {
		t.Error("registry.validate_on_upload = true, want false")
	}
	if cfg.Registry.RestrictPublicToAdmins {
		t.Error("registry.restrict_public_to_admins = true, want false")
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
  data_dir: "/tmp/protobay-data"
  sqlite_path: "/tmp/protobay-data/custom.db"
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
	if got, want := cfg.Storage.DataDir, "/tmp/protobay-data"; got != want {
		t.Errorf("storage.data_dir = %q, want %q", got, want)
	}
	if got, want := cfg.Storage.SQLitePath, "/tmp/protobay-data/custom.db"; got != want {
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
	t.Setenv("PROTOBAY_SERVER_ADDR", "127.0.0.1:1234")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got, want := cfg.Server.Addr, "127.0.0.1:1234"; got != want {
		t.Errorf("server.addr = %q, want env override %q", got, want)
	}
}

func TestEnvOverridesDefaults(t *testing.T) {
	t.Setenv("PROTOBAY_SERVER_H2C", "false")
	t.Setenv("PROTOBAY_SERVER_MAX_REQUEST_BYTES", "4096")
	t.Setenv("PROTOBAY_SERVER_SHUTDOWN_TIMEOUT", "3s")
	t.Setenv("PROTOBAY_STORAGE_DATA_DIR", "/var/lib/protobay")
	t.Setenv("PROTOBAY_ADMIN_TOKEN", "secret-token")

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
	if got, want := cfg.Storage.DataDir, "/var/lib/protobay"; got != want {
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
  sqlite_path: "/var/lib/protobay/protobay.db"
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
	t.Setenv("PROTOBAY_STORAGE_BLOBS_BACKEND", "s3")
	t.Setenv("PROTOBAY_STORAGE_BLOBS_S3_BUCKET", "from-env")
	t.Setenv("PROTOBAY_STORAGE_BLOBS_S3_REGION", "ap-southeast-1")
	t.Setenv("PROTOBAY_STORAGE_BLOBS_S3_ENDPOINT", "http://127.0.0.1:9000")
	t.Setenv("PROTOBAY_STORAGE_BLOBS_S3_USE_PATH_STYLE", "true")
	t.Setenv("PROTOBAY_STORAGE_BLOBS_S3_PREFIX", "env-prefix/")
	t.Setenv("PROTOBAY_STORAGE_BLOBS_S3_ACCESS_KEY_ID", "ENVKEY")
	t.Setenv("PROTOBAY_STORAGE_BLOBS_S3_SECRET_ACCESS_KEY", "ENVSECRET")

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
	t.Setenv("PROTOBAY_STORAGE_BLOBS_S3_USE_PATH_STYLE", "not-a-bool")
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted invalid PROTOBAY_STORAGE_BLOBS_S3_USE_PATH_STYLE")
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
	fsNoDataDir.Storage.SQLitePath = "/tmp/protobay.db"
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
	s3WithSQLiteNoDataDir.Storage.SQLitePath = "/tmp/protobay.db"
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
  data_dir: "/tmp/protobay-data"
  sqlite_path: "/tmp/protobay-data/custom.db"
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Storage.Metadata.Backend != "sqlite" || cfg.Storage.Metadata.DSN != "" {
		t.Errorf("storage.metadata = %+v, want sqlite with empty dsn", cfg.Storage.Metadata)
	}
	if cfg.Storage.DataDir != "/tmp/protobay-data" || cfg.Storage.SQLitePath != "/tmp/protobay-data/custom.db" {
		t.Errorf("storage = %+v", cfg.Storage)
	}
}

func TestLoadMetadataPostgresFromYAML(t *testing.T) {
	path := writeConfig(t, `
storage:
  metadata:
    backend: "postgres"
    dsn: "postgres://protobay:secret@db.internal:5432/protobay?pool_max_conns=8"
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got, want := cfg.Storage.Metadata.Backend, "postgres"; got != want {
		t.Errorf("storage.metadata.backend = %q, want %q", got, want)
	}
	if got, want := cfg.Storage.Metadata.DSN, "postgres://protobay:secret@db.internal:5432/protobay?pool_max_conns=8"; got != want {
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
	t.Setenv("PROTOBAY_STORAGE_METADATA_BACKEND", "postgres")
	t.Setenv("PROTOBAY_STORAGE_METADATA_DSN", "postgres://env:pw@127.0.0.1:5432/protobay")

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Storage.Metadata.Backend != "postgres" || cfg.Storage.Metadata.DSN != "postgres://env:pw@127.0.0.1:5432/protobay" {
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
	pgS3NoDataDir.Storage.Metadata.DSN = "postgres://localhost/protobay"
	if err := pgS3NoDataDir.Validate(); err != nil {
		t.Errorf("Validate rejected empty data_dir with postgres + s3: %v", err)
	}

	pgFSNoDataDir := pgS3NoDataDir
	pgFSNoDataDir.Storage.Blobs.Backend = "fs"
	if err := pgFSNoDataDir.Validate(); err == nil {
		t.Error("Validate accepted empty data_dir with postgres + fs blobs")
	}
}

// T013:
func TestDefaultDeviceFlowAndOIDC(t *testing.T) {
	cfg := Default()
	if !cfg.Auth.DeviceFlow.Enabled {
		t.Error("auth.device_flow.enabled = false, want true")
	}
	if got, want := time.Duration(cfg.Auth.DeviceFlow.CodeTTL), 10*time.Minute; got != want {
		t.Errorf("auth.device_flow.code_ttl = %s, want %s", got, want)
	}
	if got, want := time.Duration(cfg.Auth.DeviceFlow.PollInterval), 5*time.Second; got != want {
		t.Errorf("auth.device_flow.poll_interval = %s, want %s", got, want)
	}
	if got, want := time.Duration(cfg.Auth.DeviceFlow.TokenTTL), 2160*time.Hour; got != want {
		t.Errorf("auth.device_flow.token_ttl = %s, want %s", got, want)
	}
	if cfg.Auth.OIDC.Issuer != "" {
		t.Errorf("auth.oidc.issuer = %q, want empty", cfg.Auth.OIDC.Issuer)
	}
	if got, want := cfg.Auth.OIDC.UsernameClaim, "preferred_username"; got != want {
		t.Errorf("auth.oidc.username_claim = %q, want %q", got, want)
	}
	if cfg.Auth.OIDC.AutoCreateUsers {
		t.Error("auth.oidc.auto_create_users = true, want false")
	}
}

func TestLoadDeviceFlowAndOIDCFromYAML(t *testing.T) {
	path := writeConfig(t, `
auth:
  device_flow:
    enabled: false
    code_ttl: 5m
    poll_interval: 2s
    token_ttl: 0s
  oidc:
    issuer: "https://idp.example.com"
    client_id: "protobay-client"
    client_secret: "super-secret"
    redirect_url: "https://bsr.example.com/oauth2/device/oidc/callback"
    username_claim: "nickname"
    auto_create_users: true
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	df := cfg.Auth.DeviceFlow
	if df.Enabled {
		t.Error("device_flow.enabled = true, want false")
	}
	if time.Duration(df.CodeTTL) != 5*time.Minute ||
		time.Duration(df.PollInterval) != 2*time.Second ||
		time.Duration(df.TokenTTL) != 0 {
		t.Errorf("unexpected device_flow config: %+v", df)
	}
	oidc := cfg.Auth.OIDC
	if oidc.Issuer != "https://idp.example.com" ||
		oidc.ClientID != "protobay-client" ||
		oidc.ClientSecret != "super-secret" ||
		oidc.RedirectURL != "https://bsr.example.com/oauth2/device/oidc/callback" ||
		oidc.UsernameClaim != "nickname" ||
		!oidc.AutoCreateUsers {
		t.Errorf("unexpected oidc config: %+v", oidc)
	}
}

func TestEnvOverridesDeviceFlowAndOIDC(t *testing.T) {
	t.Setenv("PROTOBAY_AUTH_DEVICE_FLOW_ENABLED", "false")
	t.Setenv("PROTOBAY_AUTH_DEVICE_FLOW_CODE_TTL", "15m")
	t.Setenv("PROTOBAY_AUTH_DEVICE_FLOW_POLL_INTERVAL", "3s")
	t.Setenv("PROTOBAY_AUTH_DEVICE_FLOW_TOKEN_TTL", "720h")
	t.Setenv("PROTOBAY_AUTH_OIDC_ISSUER", "http://127.0.0.1:8081")
	t.Setenv("PROTOBAY_AUTH_OIDC_CLIENT_ID", "env-client")
	t.Setenv("PROTOBAY_AUTH_OIDC_CLIENT_SECRET", "env-secret")
	t.Setenv("PROTOBAY_AUTH_OIDC_REDIRECT_URL", "http://127.0.0.1:8080/oauth2/device/oidc/callback")
	t.Setenv("PROTOBAY_AUTH_OIDC_USERNAME_CLAIM", "sub")
	t.Setenv("PROTOBAY_AUTH_OIDC_AUTO_CREATE_USERS", "true")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	df := cfg.Auth.DeviceFlow
	if df.Enabled ||
		time.Duration(df.CodeTTL) != 15*time.Minute ||
		time.Duration(df.PollInterval) != 3*time.Second ||
		time.Duration(df.TokenTTL) != 720*time.Hour {
		t.Errorf("unexpected device_flow env config: %+v", df)
	}
	oidc := cfg.Auth.OIDC
	if oidc.Issuer != "http://127.0.0.1:8081" ||
		oidc.ClientID != "env-client" ||
		oidc.ClientSecret != "env-secret" ||
		oidc.RedirectURL != "http://127.0.0.1:8080/oauth2/device/oidc/callback" ||
		oidc.UsernameClaim != "sub" ||
		!oidc.AutoCreateUsers {
		t.Errorf("unexpected oidc env config: %+v", oidc)
	}
}

func TestValidateDeviceFlowAndOIDC(t *testing.T) {
	badCodeTTL := Default()
	badCodeTTL.Auth.DeviceFlow.CodeTTL = 0
	if err := badCodeTTL.Validate(); err == nil {
		t.Error("Validate accepted code_ttl = 0")
	}

	badPoll := Default()
	badPoll.Auth.DeviceFlow.PollInterval = Duration(-time.Second)
	if err := badPoll.Validate(); err == nil {
		t.Error("Validate accepted negative poll_interval")
	}

	badTokenTTL := Default()
	badTokenTTL.Auth.DeviceFlow.TokenTTL = Duration(-time.Minute)
	if err := badTokenTTL.Validate(); err == nil {
		t.Error("Validate accepted negative token_ttl")
	}

	zeroTokenTTL := Default()
	zeroTokenTTL.Auth.DeviceFlow.TokenTTL = 0
	if err := zeroTokenTTL.Validate(); err != nil {
		t.Errorf("Validate rejected token_ttl = 0: %v", err)
	}

	// OIDC missing client_id
	noClientID := Default()
	noClientID.Auth.OIDC.Issuer = "https://idp.example.com"
	noClientID.Auth.OIDC.ClientSecret = "s"
	if err := noClientID.Validate(); err == nil {
		t.Error("Validate accepted oidc without client_id")
	}

	// OIDC missing client_secret
	noClientSecret := Default()
	noClientSecret.Auth.OIDC.Issuer = "https://idp.example.com"
	noClientSecret.Auth.OIDC.ClientID = "c"
	if err := noClientSecret.Validate(); err == nil {
		t.Error("Validate accepted oidc without client_secret")
	}

	// OIDC non-HTTPS non-loopback rejected
	httpRemote := Default()
	httpRemote.Auth.OIDC.Issuer = "http://idp.example.com"
	httpRemote.Auth.OIDC.ClientID = "c"
	httpRemote.Auth.OIDC.ClientSecret = "s"
	if err := httpRemote.Validate(); err == nil {
		t.Error("Validate accepted http:// non-loopback issuer")
	}

	// OIDC http://localhost allowed for tests
	httpLocalhost := Default()
	httpLocalhost.Auth.OIDC.Issuer = "http://localhost:9999"
	httpLocalhost.Auth.OIDC.ClientID = "c"
	httpLocalhost.Auth.OIDC.ClientSecret = "s"
	if err := httpLocalhost.Validate(); err != nil {
		t.Errorf("Validate rejected http://localhost issuer: %v", err)
	}

	// OIDC http://127.0.0.1 allowed for tests
	httpLoopback := Default()
	httpLoopback.Auth.OIDC.Issuer = "http://127.0.0.1:9999"
	httpLoopback.Auth.OIDC.ClientID = "c"
	httpLoopback.Auth.OIDC.ClientSecret = "s"
	if err := httpLoopback.Validate(); err != nil {
		t.Errorf("Validate rejected http://127.0.0.1 issuer: %v", err)
	}

	// OIDC empty username_claim rejected when issuer set
	emptyClaim := Default()
	emptyClaim.Auth.OIDC.Issuer = "https://idp.example.com"
	emptyClaim.Auth.OIDC.ClientID = "c"
	emptyClaim.Auth.OIDC.ClientSecret = "s"
	emptyClaim.Auth.OIDC.UsernameClaim = ""
	if err := emptyClaim.Validate(); err == nil {
		t.Error("Validate accepted empty username_claim when issuer is set")
	}

	// OIDC invalid redirect_url rejected
	badRedirect := Default()
	badRedirect.Auth.OIDC.Issuer = "https://idp.example.com"
	badRedirect.Auth.OIDC.ClientID = "c"
	badRedirect.Auth.OIDC.ClientSecret = "s"
	badRedirect.Auth.OIDC.RedirectURL = "ftp://example.com/cb"
	if err := badRedirect.Validate(); err == nil {
		t.Error("Validate accepted invalid redirect_url")
	}
}

// T014:
func TestWebUIConfig(t *testing.T) {
	cfg := Default()
	if !cfg.WebUI.Enabled || cfg.WebUI.Title != "protobay" {
		t.Fatalf("default webui = %+v, want enabled with title protobay", cfg.WebUI)
	}

	path := writeConfig(t, `
webui:
  enabled: false
  title: "Acme Registry"
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.WebUI.Enabled || cfg.WebUI.Title != "Acme Registry" {
		t.Fatalf("yaml webui = %+v", cfg.WebUI)
	}

	t.Setenv("PROTOBAY_WEBUI_ENABLED", "true")
	t.Setenv("PROTOBAY_WEBUI_TITLE", "Env Registry")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.WebUI.Enabled || cfg.WebUI.Title != "Env Registry" {
		t.Fatalf("env webui = %+v", cfg.WebUI)
	}

	t.Setenv("PROTOBAY_WEBUI_ENABLED", "not-a-bool")
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted invalid PROTOBAY_WEBUI_ENABLED")
	}
}

// T016:
func TestWebUISessionConfig(t *testing.T) {
	cfg := Default()
	if time.Duration(cfg.WebUI.SessionTTL) != 12*time.Hour || cfg.WebUI.SessionSecret != "" {
		t.Fatalf("default webui session = %s %q, want 12h and an empty secret", time.Duration(cfg.WebUI.SessionTTL), cfg.WebUI.SessionSecret)
	}
	secret := strings.Repeat("s", MinSessionSecretBytes)
	path := writeConfig(t, "webui:\n  session_ttl: 30m\n  session_secret: \""+secret+"\"\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if time.Duration(cfg.WebUI.SessionTTL) != 30*time.Minute || cfg.WebUI.SessionSecret != secret {
		t.Fatalf("yaml webui session = %+v", cfg.WebUI)
	}
	envSecret := strings.Repeat("e", 40)
	t.Setenv("PROTOBAY_WEBUI_SESSION_TTL", "2h")
	t.Setenv("PROTOBAY_WEBUI_SESSION_SECRET", envSecret)
	if cfg, err = Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if time.Duration(cfg.WebUI.SessionTTL) != 2*time.Hour || cfg.WebUI.SessionSecret != envSecret {
		t.Fatalf("env webui session = %+v", cfg.WebUI)
	}
	t.Setenv("PROTOBAY_WEBUI_SESSION_TTL", "soon")
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted invalid PROTOBAY_WEBUI_SESSION_TTL")
	}

	for name, mutate := range map[string]func(*Config){
		"zero ttl":     func(c *Config) { c.WebUI.SessionTTL = 0 },
		"negative ttl": func(c *Config) { c.WebUI.SessionTTL = Duration(-time.Minute) },
		"short secret": func(c *Config) { c.WebUI.SessionSecret = strings.Repeat("s", MinSessionSecretBytes-1) },
	} {
		c := Default()
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("Validate accepted %s", name)
		}
	}
}

// TestConfigExampleMatchesDefaults loads config.example.yaml (strictly, so a
// misspelled key fails), checks that it documents every Config key, and that
// every value it shows is the built-in default.
func TestConfigExampleMatchesDefaults(t *testing.T) {
	const examplePath = "../../config.example.yaml"
	data, err := os.ReadFile(examplePath)
	if err != nil {
		t.Fatal(err)
	}

	var strict Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&strict); err != nil {
		t.Fatalf("decode %s strictly: %v", examplePath, err)
	}

	var tree map[string]any
	if err := yaml.Unmarshal(data, &tree); err != nil {
		t.Fatal(err)
	}
	for _, key := range yamlKeys(reflect.TypeFor[Config](), "") {
		if !hasYAMLPath(tree, strings.Split(key, ".")) {
			t.Errorf("%s does not document %s", examplePath, key)
		}
	}

	for _, env := range os.Environ() {
		if name, _, _ := strings.Cut(env, "="); strings.HasPrefix(name, "PROTOBAY_") {
			t.Setenv(name, "")
			os.Unsetenv(name)
		}
	}
	cfg, err := Load(examplePath)
	if err != nil {
		t.Fatalf("Load(%s): %v", examplePath, err)
	}
	if !reflect.DeepEqual(cfg, Default()) {
		t.Fatalf("%s values differ from Default():\n got: %+v\nwant: %+v", examplePath, cfg, Default())
	}
}

// yamlKeys lists the dotted yaml paths of every leaf field of struct type t.
func yamlKeys(t reflect.Type, prefix string) []string {
	var keys []string
	for i := range t.NumField() {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		path := prefix + name
		if f.Type.Kind() == reflect.Struct {
			keys = append(keys, yamlKeys(f.Type, path+".")...)
			continue
		}
		keys = append(keys, path)
	}
	return keys
}

// hasYAMLPath reports whether the decoded YAML mapping contains path.
func hasYAMLPath(node map[string]any, path []string) bool {
	v, ok := node[path[0]]
	if !ok {
		return false
	}
	if len(path) == 1 {
		return true
	}
	child, ok := v.(map[string]any)
	return ok && hasYAMLPath(child, path[1:])
}

func TestDefaultOAuth2Providers(t *testing.T) {
	cfg := Default()
	if cfg.Auth.OAuth2 == nil || len(cfg.Auth.OAuth2) != 0 {
		t.Errorf("auth.oauth2 = %#v, want empty non-nil list", cfg.Auth.OAuth2)
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("default config failed Validate: %v", err)
	}
}

func TestLoadOAuth2GitHubPresetFromYAML(t *testing.T) {
	path := writeConfig(t, `
auth:
  oauth2:
    - id: github
      client_id: "gh-client"
      client_secret: "gh-secret"
      auto_create_users: true
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Auth.OAuth2) != 1 {
		t.Fatalf("providers = %+v, want 1", cfg.Auth.OAuth2)
	}
	got := cfg.Auth.OAuth2[0]
	if got.Name != "GitHub" ||
		got.AuthorizationEndpoint != "https://github.com/login/oauth/authorize" ||
		got.TokenEndpoint != "https://github.com/login/oauth/access_token" ||
		got.UserinfoEndpoint != "https://api.github.com/user" ||
		got.UsernameClaim != "login" ||
		got.SubjectClaim != "id" ||
		len(got.Scopes) != 1 || got.Scopes[0] != "read:user" ||
		got.PKCE || !got.AutoCreateUsers {
		t.Errorf("github preset = %+v", got)
	}
}

func TestLoadOAuth2GenericFromYAML(t *testing.T) {
	path := writeConfig(t, `
auth:
  oauth2:
    - id: gitea
      name: Gitea
      client_id: "c"
      client_secret: "s"
      authorization_endpoint: "https://gitea.example.com/login/oauth/authorize"
      token_endpoint: "https://gitea.example.com/login/oauth/access_token"
      userinfo_endpoint: "https://gitea.example.com/api/v1/user"
      scopes: ["user:read"]
      username_claim: "login"
      subject_claim: "id"
      pkce: true
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got := cfg.Auth.OAuth2[0]
	if got.Name != "Gitea" || got.UsernameClaim != "login" || !got.PKCE || got.Scopes[0] != "user:read" {
		t.Errorf("generic provider = %+v", got)
	}
}

func TestValidateOAuth2Providers(t *testing.T) {
	base := func() Config {
		c := Default()
		c.Auth.OAuth2 = []OAuth2Provider{{
			ID: "github", Name: "GitHub", ClientID: "c", ClientSecret: "s",
			AuthorizationEndpoint: "https://github.com/login/oauth/authorize",
			TokenEndpoint:         "https://github.com/login/oauth/access_token",
			UserinfoEndpoint:      "https://api.github.com/user",
			UsernameClaim:         "login", SubjectClaim: "id",
		}}
		return c
	}
	if err := base().Validate(); err != nil {
		t.Errorf("Validate rejected a valid provider: %v", err)
	}

	// A preset-only provider (just id + client credentials) validates.
	presetOnly := Default()
	presetOnly.Auth.OAuth2 = []OAuth2Provider{{ID: "github", ClientID: "c", ClientSecret: "s"}}
	if err := presetOnly.Validate(); err != nil {
		t.Errorf("Validate rejected preset-only github: %v", err)
	}

	noID := base()
	noID.Auth.OAuth2[0].ID = ""
	if err := noID.Validate(); err == nil {
		t.Error("Validate accepted empty provider id")
	}
	badID := base()
	badID.Auth.OAuth2[0].ID = "not/a/segment"
	if err := badID.Validate(); err == nil {
		t.Error("Validate accepted non-URL-safe provider id")
	}
	dup := base()
	dup.Auth.OAuth2 = append(dup.Auth.OAuth2, base().Auth.OAuth2[0])
	if err := dup.Validate(); err == nil {
		t.Error("Validate accepted duplicate provider ids")
	}
	noClient := base()
	noClient.Auth.OAuth2[0].ClientID = ""
	if err := noClient.Validate(); err == nil {
		t.Error("Validate accepted provider without client_id")
	}
	noSecret := base()
	noSecret.Auth.OAuth2[0].ClientSecret = ""
	if err := noSecret.Validate(); err == nil {
		t.Error("Validate accepted provider without client_secret")
	}
	httpRemote := base()
	httpRemote.Auth.OAuth2[0].TokenEndpoint = "http://idp.example.com/token"
	if err := httpRemote.Validate(); err == nil {
		t.Error("Validate accepted http:// non-loopback endpoint")
	}
	httpLoopback := base()
	httpLoopback.Auth.OAuth2[0].AuthorizationEndpoint = "http://127.0.0.1:9999/authorize"
	if err := httpLoopback.Validate(); err != nil {
		t.Errorf("Validate rejected http://127.0.0.1 endpoint: %v", err)
	}
	missingEndpoint := base()
	missingEndpoint.Auth.OAuth2[0].ID = "custom"
	missingEndpoint.Auth.OAuth2[0].UserinfoEndpoint = ""
	if err := missingEndpoint.Validate(); err == nil {
		t.Error("Validate accepted provider without userinfo_endpoint")
	}
}

// T025:
func TestWriteRateLimitConfig(t *testing.T) {
	def := Default()
	if def.Registry.WriteRateLimit.Requests != 0 {
		t.Errorf("default write_rate_limit.requests = %d, want 0 (disabled)", def.Registry.WriteRateLimit.Requests)
	}
	if got := time.Duration(def.Registry.WriteRateLimit.Window); got != time.Minute {
		t.Errorf("default write_rate_limit.window = %v, want 1m", got)
	}

	path := writeConfig(t, `
registry:
  write_rate_limit:
    requests: 30
    window: 2m
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load yaml: %v", err)
	}
	if cfg.Registry.WriteRateLimit.Requests != 30 || time.Duration(cfg.Registry.WriteRateLimit.Window) != 2*time.Minute {
		t.Fatalf("yaml write_rate_limit = %+v", cfg.Registry.WriteRateLimit)
	}

	t.Setenv("PROTOBAY_REGISTRY_WRITE_RATE_LIMIT_REQUESTS", "10")
	t.Setenv("PROTOBAY_REGISTRY_WRITE_RATE_LIMIT_WINDOW", "30s")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load env: %v", err)
	}
	if cfg.Registry.WriteRateLimit.Requests != 10 || time.Duration(cfg.Registry.WriteRateLimit.Window) != 30*time.Second {
		t.Fatalf("env write_rate_limit = %+v", cfg.Registry.WriteRateLimit)
	}

	t.Setenv("PROTOBAY_REGISTRY_WRITE_RATE_LIMIT_REQUESTS", "not-an-int")
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted non-integer PROTOBAY_REGISTRY_WRITE_RATE_LIMIT_REQUESTS")
	}
	t.Setenv("PROTOBAY_REGISTRY_WRITE_RATE_LIMIT_REQUESTS", "10")
	t.Setenv("PROTOBAY_REGISTRY_WRITE_RATE_LIMIT_WINDOW", "not-a-duration")
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted invalid PROTOBAY_REGISTRY_WRITE_RATE_LIMIT_WINDOW")
	}

	// Valid disabled configuration with zero window.
	zeroDisabled := Default()
	zeroDisabled.Registry.WriteRateLimit = WriteRateLimit{Requests: 0, Window: 0}
	if err := zeroDisabled.Validate(); err != nil {
		t.Errorf("Validate rejected disabled write_rate_limit with 0 window: %v", err)
	}

	for name, mutate := range map[string]func(*Config){
		"negative requests": func(c *Config) { c.Registry.WriteRateLimit.Requests = -1 },
		"negative window":   func(c *Config) { c.Registry.WriteRateLimit.Window = Duration(-time.Second) },
		"zero window when enabled": func(c *Config) {
			c.Registry.WriteRateLimit = WriteRateLimit{Requests: 5, Window: 0}
		},
		"negative window when enabled": func(c *Config) {
			c.Registry.WriteRateLimit = WriteRateLimit{Requests: 5, Window: Duration(-time.Minute)}
		},
	} {
		c := Default()
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("Validate accepted %s", name)
		}
	}
}

// T029:
func TestStorageGCConfig(t *testing.T) {
	cfg := Default()
	if time.Duration(cfg.Storage.GCInterval) != 0 {
		t.Errorf("default storage.gc_interval = %s, want 0", time.Duration(cfg.Storage.GCInterval))
	}
	if time.Duration(cfg.Storage.GCGrace) != 24*time.Hour {
		t.Errorf("default storage.gc_grace = %s, want 24h", time.Duration(cfg.Storage.GCGrace))
	}

	path := writeConfig(t, `
storage:
  gc_interval: 6h
  gc_grace: 12h
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if time.Duration(cfg.Storage.GCInterval) != 6*time.Hour {
		t.Errorf("yaml storage.gc_interval = %s, want 6h", time.Duration(cfg.Storage.GCInterval))
	}
	if time.Duration(cfg.Storage.GCGrace) != 12*time.Hour {
		t.Errorf("yaml storage.gc_grace = %s, want 12h", time.Duration(cfg.Storage.GCGrace))
	}

	t.Setenv("PROTOBAY_STORAGE_GC_INTERVAL", "30m")
	t.Setenv("PROTOBAY_STORAGE_GC_GRACE", "48h")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load with env: %v", err)
	}
	if time.Duration(cfg.Storage.GCInterval) != 30*time.Minute {
		t.Errorf("env storage.gc_interval = %s, want 30m", time.Duration(cfg.Storage.GCInterval))
	}
	if time.Duration(cfg.Storage.GCGrace) != 48*time.Hour {
		t.Errorf("env storage.gc_grace = %s, want 48h", time.Duration(cfg.Storage.GCGrace))
	}

	// Zero values are valid (0 interval = disabled, 0 grace = delete immediately).
	zeroCfg := Default()
	zeroCfg.Storage.GCInterval = 0
	zeroCfg.Storage.GCGrace = 0
	if err := zeroCfg.Validate(); err != nil {
		t.Errorf("Validate rejected zero gc_interval/gc_grace: %v", err)
	}

	// Negative values are rejected.
	negInterval := Default()
	negInterval.Storage.GCInterval = Duration(-time.Second)
	if err := negInterval.Validate(); err == nil {
		t.Error("Validate accepted negative storage.gc_interval")
	}

	negGrace := Default()
	negGrace.Storage.GCGrace = Duration(-time.Second)
	if err := negGrace.Validate(); err == nil {
		t.Error("Validate accepted negative storage.gc_grace")
	}

	// Invalid env durations are rejected.
	t.Setenv("PROTOBAY_STORAGE_GC_INTERVAL", "not-a-duration")
	if _, err := Load(""); err == nil {
		t.Error("Load accepted invalid PROTOBAY_STORAGE_GC_INTERVAL")
	}
	t.Setenv("PROTOBAY_STORAGE_GC_INTERVAL", "0s")
	t.Setenv("PROTOBAY_STORAGE_GC_GRACE", "not-a-duration")
	if _, err := Load(""); err == nil {
		t.Error("Load accepted invalid PROTOBAY_STORAGE_GC_GRACE")
	}
}

// T026:
func TestQuotasConfig(t *testing.T) {
	def := Default()
	if def.Registry.Quotas.MaxModulesPerUser != 0 {
		t.Errorf("default quotas.max_modules_per_user = %d, want 0 (unlimited)", def.Registry.Quotas.MaxModulesPerUser)
	}
	if def.Registry.Quotas.MaxStoredBytesPerUser != 0 {
		t.Errorf("default quotas.max_stored_bytes_per_user = %d, want 0 (unlimited)", def.Registry.Quotas.MaxStoredBytesPerUser)
	}

	path := writeConfig(t, `
registry:
  quotas:
    max_modules_per_user: 25
    max_stored_bytes_per_user: 10485760
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load yaml: %v", err)
	}
	if cfg.Registry.Quotas.MaxModulesPerUser != 25 || cfg.Registry.Quotas.MaxStoredBytesPerUser != 10485760 {
		t.Fatalf("yaml quotas = %+v", cfg.Registry.Quotas)
	}

	t.Setenv("PROTOBAY_REGISTRY_QUOTAS_MAX_MODULES_PER_USER", "5")
	t.Setenv("PROTOBAY_REGISTRY_QUOTAS_MAX_STORED_BYTES_PER_USER", "2097152")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load env: %v", err)
	}
	if cfg.Registry.Quotas.MaxModulesPerUser != 5 || cfg.Registry.Quotas.MaxStoredBytesPerUser != 2097152 {
		t.Fatalf("env quotas = %+v", cfg.Registry.Quotas)
	}

	t.Setenv("PROTOBAY_REGISTRY_QUOTAS_MAX_MODULES_PER_USER", "not-an-int")
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted non-integer PROTOBAY_REGISTRY_QUOTAS_MAX_MODULES_PER_USER")
	}
	t.Setenv("PROTOBAY_REGISTRY_QUOTAS_MAX_MODULES_PER_USER", "5")
	t.Setenv("PROTOBAY_REGISTRY_QUOTAS_MAX_STORED_BYTES_PER_USER", "not-an-int64")
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted non-integer PROTOBAY_REGISTRY_QUOTAS_MAX_STORED_BYTES_PER_USER")
	}

	for name, mutate := range map[string]func(*Config){
		"negative max_modules_per_user": func(c *Config) {
			c.Registry.Quotas.MaxModulesPerUser = -1
		},
		"negative max_stored_bytes_per_user": func(c *Config) {
			c.Registry.Quotas.MaxStoredBytesPerUser = -1
		},
	} {
		c := Default()
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("Validate accepted %s", name)
		}
	}
}

// T032:
func TestRestrictPublicToAdminsConfig(t *testing.T) {
	def := Default()
	if def.Registry.RestrictPublicToAdmins {
		t.Error("default registry.restrict_public_to_admins = true, want false")
	}

	path := writeConfig(t, `
registry:
  restrict_public_to_admins: true
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load yaml: %v", err)
	}
	if !cfg.Registry.RestrictPublicToAdmins {
		t.Error("yaml registry.restrict_public_to_admins = false, want true")
	}

	// Env overrides YAML true -> false.
	t.Setenv("PROTOBAY_REGISTRY_RESTRICT_PUBLIC_TO_ADMINS", "false")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load env false: %v", err)
	}
	if cfg.Registry.RestrictPublicToAdmins {
		t.Error("env false registry.restrict_public_to_admins = true, want false")
	}

	// Env overrides default false -> true.
	t.Setenv("PROTOBAY_REGISTRY_RESTRICT_PUBLIC_TO_ADMINS", "true")
	cfg, err = Load("")
	if err != nil {
		t.Fatalf("Load env true: %v", err)
	}
	if !cfg.Registry.RestrictPublicToAdmins {
		t.Error("env true registry.restrict_public_to_admins = false, want true")
	}

	t.Setenv("PROTOBAY_REGISTRY_RESTRICT_PUBLIC_TO_ADMINS", "not-a-bool")
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted invalid PROTOBAY_REGISTRY_RESTRICT_PUBLIC_TO_ADMINS")
	}
}

// T023:
func TestUpstreamsConfig(t *testing.T) {
	def := Default()
	u := def.Registry.Upstreams
	if u.Enabled || u.AllowPrivateIPs || u.Offline {
		t.Errorf("default upstreams flags = %+v, want all false", u)
	}
	if got, want := time.Duration(u.FetchTimeout), 30*time.Second; got != want {
		t.Errorf("default upstreams.fetch_timeout = %s, want %s", got, want)
	}
	if got, want := u.MaxCommitBytes, int64(33554432); got != want {
		t.Errorf("default upstreams.max_commit_bytes = %d, want %d", got, want)
	}
	if got, want := u.MaxDepDepth, 16; got != want {
		t.Errorf("default upstreams.max_dep_depth = %d, want %d", got, want)
	}
	if u.Registries == nil || len(u.Registries) != 0 {
		t.Errorf("default upstreams.registries = %#v, want empty non-nil slice", u.Registries)
	}

	path := writeConfig(t, `
registry:
  upstreams:
    enabled: true
    allow_private_ips: true
    fetch_timeout: 45s
    max_commit_bytes: 1048576
    max_dep_depth: 8
    offline: true
    registries:
      - host: "  BUF.BUILD  "
        token_env: "BUF_TOKEN"
      - host: "BSR.Internal:8443"
        scheme: "http"
        token: "secret"
        insecure_skip_verify: true
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load yaml: %v", err)
	}
	u = cfg.Registry.Upstreams
	if !u.Enabled || !u.AllowPrivateIPs || !u.Offline ||
		time.Duration(u.FetchTimeout) != 45*time.Second ||
		u.MaxCommitBytes != 1048576 || u.MaxDepDepth != 8 {
		t.Fatalf("yaml upstreams = %+v", u)
	}
	if len(u.Registries) != 2 {
		t.Fatalf("yaml registries len = %d, want 2", len(u.Registries))
	}
	if got := u.Registries[0]; got.Host != "buf.build" || got.Scheme != "https" || got.TokenEnv != "BUF_TOKEN" || got.Token != "" || got.InsecureSkipVerify {
		t.Errorf("registries[0] = %+v, want normalized host buf.build and default scheme https", got)
	}
	if got := u.Registries[1]; got.Host != "bsr.internal:8443" || got.Scheme != "http" || got.Token != "secret" || !got.InsecureSkipVerify {
		t.Errorf("registries[1] = %+v", got)
	}

	// Env overrides scalar upstream knobs.
	t.Setenv("PROTOBAY_REGISTRY_UPSTREAMS_ENABLED", "false")
	t.Setenv("PROTOBAY_REGISTRY_UPSTREAMS_ALLOW_PRIVATE_IPS", "false")
	t.Setenv("PROTOBAY_REGISTRY_UPSTREAMS_FETCH_TIMEOUT", "10s")
	t.Setenv("PROTOBAY_REGISTRY_UPSTREAMS_MAX_COMMIT_BYTES", "2048")
	t.Setenv("PROTOBAY_REGISTRY_UPSTREAMS_MAX_DEP_DEPTH", "4")
	t.Setenv("PROTOBAY_REGISTRY_UPSTREAMS_OFFLINE", "false")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load env: %v", err)
	}
	u = cfg.Registry.Upstreams
	if u.Enabled || u.AllowPrivateIPs || u.Offline ||
		time.Duration(u.FetchTimeout) != 10*time.Second ||
		u.MaxCommitBytes != 2048 || u.MaxDepDepth != 4 {
		t.Fatalf("env upstreams = %+v", u)
	}

	// Invalid env values fail Load.
	t.Setenv("PROTOBAY_REGISTRY_UPSTREAMS_MAX_DEP_DEPTH", "not-an-int")
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted invalid PROTOBAY_REGISTRY_UPSTREAMS_MAX_DEP_DEPTH")
	}
}

func TestValidateUpstreamsConfig(t *testing.T) {
	// Empty scheme is allowed by Validate directly (Load defaults it to "https").
	valid := Default()
	valid.Registry.Upstreams.Registries = []UpstreamRegistry{
		{Host: "buf.build"},
		{Host: "localhost:8080", Scheme: "http"},
		{Host: "[::1]:9443", Scheme: "https"},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("Validate rejected valid upstreams: %v", err)
	}

	for name, mutate := range map[string]func(*Config){
		"zero fetch_timeout":        func(c *Config) { c.Registry.Upstreams.FetchTimeout = 0 },
		"negative fetch_timeout":    func(c *Config) { c.Registry.Upstreams.FetchTimeout = Duration(-time.Second) },
		"zero max_commit_bytes":     func(c *Config) { c.Registry.Upstreams.MaxCommitBytes = 0 },
		"negative max_commit_bytes": func(c *Config) { c.Registry.Upstreams.MaxCommitBytes = -1 },
		"zero max_dep_depth":        func(c *Config) { c.Registry.Upstreams.MaxDepDepth = 0 },
		"negative max_dep_depth":    func(c *Config) { c.Registry.Upstreams.MaxDepDepth = -1 },
		"empty host": func(c *Config) {
			c.Registry.Upstreams.Registries = []UpstreamRegistry{{Host: ""}}
		},
		"whitespace host": func(c *Config) {
			c.Registry.Upstreams.Registries = []UpstreamRegistry{{Host: "   "}}
		},
		"host with https scheme": func(c *Config) {
			c.Registry.Upstreams.Registries = []UpstreamRegistry{{Host: "https://buf.build"}}
		},
		"host with http scheme": func(c *Config) {
			c.Registry.Upstreams.Registries = []UpstreamRegistry{{Host: "http://buf.build"}}
		},
		"host with path": func(c *Config) {
			c.Registry.Upstreams.Registries = []UpstreamRegistry{{Host: "buf.build/acme"}}
		},
		"host with trailing slash": func(c *Config) {
			c.Registry.Upstreams.Registries = []UpstreamRegistry{{Host: "buf.build/"}}
		},
		"host with query": func(c *Config) {
			c.Registry.Upstreams.Registries = []UpstreamRegistry{{Host: "buf.build?a=1"}}
		},
		"host with fragment": func(c *Config) {
			c.Registry.Upstreams.Registries = []UpstreamRegistry{{Host: "buf.build#top"}}
		},
		"host with userinfo": func(c *Config) {
			c.Registry.Upstreams.Registries = []UpstreamRegistry{{Host: "user@buf.build"}}
		},
		"host with inner space": func(c *Config) {
			c.Registry.Upstreams.Registries = []UpstreamRegistry{{Host: "buf .build"}}
		},
		"host with empty port": func(c *Config) {
			c.Registry.Upstreams.Registries = []UpstreamRegistry{{Host: "buf.build:"}}
		},
		"host with non-numeric port": func(c *Config) {
			c.Registry.Upstreams.Registries = []UpstreamRegistry{{Host: "buf.build:abc"}}
		},
		"only port no host": func(c *Config) {
			c.Registry.Upstreams.Registries = []UpstreamRegistry{{Host: ":8080"}}
		},
		"duplicate hosts exact": func(c *Config) {
			c.Registry.Upstreams.Registries = []UpstreamRegistry{{Host: "buf.build"}, {Host: "buf.build"}}
		},
		"duplicate hosts case-insensitive": func(c *Config) {
			c.Registry.Upstreams.Registries = []UpstreamRegistry{{Host: "buf.build"}, {Host: "BUF.BUILD"}}
		},
		"invalid scheme ftp": func(c *Config) {
			c.Registry.Upstreams.Registries = []UpstreamRegistry{{Host: "buf.build", Scheme: "ftp"}}
		},
		"invalid scheme uppercase": func(c *Config) {
			c.Registry.Upstreams.Registries = []UpstreamRegistry{{Host: "buf.build", Scheme: "HTTPS"}}
		},
	} {
		c := Default()
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("Validate accepted %s", name)
		}
	}
}

// T045:
func TestDisablePasswordLoginConfig(t *testing.T) {
	def := Default()
	if def.Auth.DisablePasswordLogin {
		t.Error("default auth.disable_password_login = true, want false")
	}

	path := writeConfig(t, `
auth:
  disable_password_login: true
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load yaml: %v", err)
	}
	if !cfg.Auth.DisablePasswordLogin {
		t.Error("yaml auth.disable_password_login = false, want true")
	}

	// Env overrides YAML true -> false.
	t.Setenv("PROTOBAY_AUTH_DISABLE_PASSWORD_LOGIN", "false")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load env false: %v", err)
	}
	if cfg.Auth.DisablePasswordLogin {
		t.Error("env false auth.disable_password_login = true, want false")
	}

	// Env overrides default false -> true.
	t.Setenv("PROTOBAY_AUTH_DISABLE_PASSWORD_LOGIN", "true")
	cfg, err = Load("")
	if err != nil {
		t.Fatalf("Load env true: %v", err)
	}
	if !cfg.Auth.DisablePasswordLogin {
		t.Error("env true auth.disable_password_login = false, want true")
	}

	t.Setenv("PROTOBAY_AUTH_DISABLE_PASSWORD_LOGIN", "not-a-bool")
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted invalid PROTOBAY_AUTH_DISABLE_PASSWORD_LOGIN")
	}
}

// T037:
func TestMetricsConfig(t *testing.T) {
	def := Default()
	if def.Server.MetricsEnabled {
		t.Error("default server.metrics_enabled = true, want false")
	}
	if def.Server.MetricsAddr != "" {
		t.Errorf("default server.metrics_addr = %q, want empty", def.Server.MetricsAddr)
	}

	path := writeConfig(t, `
server:
  metrics_enabled: true
  metrics_addr: "127.0.0.1:9090"
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load yaml: %v", err)
	}
	if !cfg.Server.MetricsEnabled {
		t.Error("yaml server.metrics_enabled = false, want true")
	}
	if got, want := cfg.Server.MetricsAddr, "127.0.0.1:9090"; got != want {
		t.Errorf("yaml server.metrics_addr = %q, want %q", got, want)
	}

	// Env overrides YAML values.
	t.Setenv("PROTOBAY_SERVER_METRICS_ENABLED", "false")
	t.Setenv("PROTOBAY_SERVER_METRICS_ADDR", "127.0.0.1:9191")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load env override yaml: %v", err)
	}
	if cfg.Server.MetricsEnabled {
		t.Error("env server.metrics_enabled = true, want false")
	}
	if got, want := cfg.Server.MetricsAddr, "127.0.0.1:9191"; got != want {
		t.Errorf("env server.metrics_addr = %q, want %q", got, want)
	}

	// Env overrides defaults.
	t.Setenv("PROTOBAY_SERVER_METRICS_ENABLED", "true")
	t.Setenv("PROTOBAY_SERVER_METRICS_ADDR", ":9091")
	cfg, err = Load("")
	if err != nil {
		t.Fatalf("Load env override defaults: %v", err)
	}
	if !cfg.Server.MetricsEnabled {
		t.Error("env server.metrics_enabled = false, want true")
	}
	if got, want := cfg.Server.MetricsAddr, ":9091"; got != want {
		t.Errorf("env server.metrics_addr = %q, want %q", got, want)
	}

	t.Setenv("PROTOBAY_SERVER_METRICS_ENABLED", "not-a-bool")
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted invalid PROTOBAY_SERVER_METRICS_ENABLED")
	}
}

// T042:
func TestGroupSyncConfigDefaultsYAMLAndEnv(t *testing.T) {
	def := Default()
	if def.Auth.OIDC.GroupsClaim != "" {
		t.Errorf("default oidc.groups_claim = %q, want empty", def.Auth.OIDC.GroupsClaim)
	}
	if len(def.Auth.OIDC.AdminGroups) != 0 {
		t.Errorf("default oidc.admin_groups = %v, want empty", def.Auth.OIDC.AdminGroups)
	}
	if len(def.Auth.OIDC.OrgGroupMap) != 0 {
		t.Errorf("default oidc.org_group_map = %v, want empty", def.Auth.OIDC.OrgGroupMap)
	}
	if def.Auth.OIDC.SyncRemoveUnlisted {
		t.Error("default oidc.sync_remove_unlisted = true, want false")
	}

	path := writeConfig(t, `
auth:
  oidc:
    issuer: "https://idp.example.com"
    client_id: "c1"
    client_secret: "s1"
    groups_claim: "groups"
    admin_groups: ["protobay-admins", "sre"]
    org_group_map:
      eng-all: "acme:viewer"
      eng-devs: "acme:member"
      eng-platform: "acme:owner"
    sync_remove_unlisted: true
  oauth2:
    - id: github
      client_id: "gh-id"
      client_secret: "gh-secret"
      groups_claim: "github_orgs"
      admin_groups: ["my-admin-org"]
      org_group_map:
        my-org: "acme:member"
      sync_remove_unlisted: true
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	o := cfg.Auth.OIDC
	if o.GroupsClaim != "groups" || !o.SyncRemoveUnlisted ||
		!reflect.DeepEqual(o.AdminGroups, []string{"protobay-admins", "sre"}) ||
		!reflect.DeepEqual(o.OrgGroupMap, map[string]string{
			"eng-all":      "acme:viewer",
			"eng-devs":     "acme:member",
			"eng-platform": "acme:owner",
		}) {
		t.Errorf("unexpected oidc group sync config: %+v", o)
	}
	if len(cfg.Auth.OAuth2) != 1 {
		t.Fatalf("oauth2 len = %d, want 1", len(cfg.Auth.OAuth2))
	}
	gh := cfg.Auth.OAuth2[0]
	if gh.GroupsClaim != "github_orgs" || !gh.SyncRemoveUnlisted ||
		!reflect.DeepEqual(gh.AdminGroups, []string{"my-admin-org"}) ||
		!reflect.DeepEqual(gh.OrgGroupMap, map[string]string{"my-org": "acme:member"}) {
		t.Errorf("unexpected github oauth2 group sync config: %+v", gh)
	}
	// GitHub preset adds read:org when groups_claim is github_orgs and scopes are unset.
	if !reflect.DeepEqual(gh.Scopes, []string{"read:user", "read:org"}) {
		t.Errorf("github scopes with github_orgs = %v, want [read:user read:org]", gh.Scopes)
	}

	// Env overrides scalar OIDC group sync fields.
	t.Setenv("PROTOBAY_AUTH_OIDC_GROUPS_CLAIM", "roles")
	t.Setenv("PROTOBAY_AUTH_OIDC_SYNC_REMOVE_UNLISTED", "false")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load with env: %v", err)
	}
	if cfg.Auth.OIDC.GroupsClaim != "roles" || cfg.Auth.OIDC.SyncRemoveUnlisted {
		t.Errorf("env oidc group sync = (%q, %v), want (roles, false)", cfg.Auth.OIDC.GroupsClaim, cfg.Auth.OIDC.SyncRemoveUnlisted)
	}

	t.Setenv("PROTOBAY_AUTH_OIDC_SYNC_REMOVE_UNLISTED", "not-a-bool")
	if _, err := Load(""); err == nil {
		t.Fatal("Load accepted invalid PROTOBAY_AUTH_OIDC_SYNC_REMOVE_UNLISTED")
	}
}

func TestValidateOrgGroupMap(t *testing.T) {
	validMap := map[string]string{
		"g-view":  "acme:viewer",
		"g-mem":   "acme:member",
		"g-own":   "acme:owner",
		"g-other": "beta-team:member",
	}

	// Valid on OIDC.
	validOIDC := Default()
	validOIDC.Auth.OIDC.OrgGroupMap = validMap
	if err := validOIDC.Validate(); err != nil {
		t.Errorf("Validate rejected valid OIDC org_group_map: %v", err)
	}

	// Valid on OAuth2.
	validOAuth2 := Default()
	validOAuth2.Auth.OAuth2 = []OAuth2Provider{{
		ID: "github", ClientID: "c", ClientSecret: "s",
		OrgGroupMap: validMap,
	}}
	if err := validOAuth2.Validate(); err != nil {
		t.Errorf("Validate rejected valid OAuth2 org_group_map: %v", err)
	}

	badMaps := map[string]map[string]string{
		"missing colon":     {"eng": "acme"},
		"empty org":         {"eng": ":viewer"},
		"whitespace org":    {"eng": "  :member"},
		"org with spaces":   {"eng": "ac me:member"},
		"empty role":        {"eng": "acme:"},
		"invalid role":      {"eng": "acme:admin"},
		"uppercase role":    {"eng": "acme:OWNER"},
		"extra colon":       {"eng": "acme:member:extra"},
		"empty group name":  {"": "acme:member"},
		"blank group name":  {"   ": "acme:viewer"},
	}

	for name, m := range badMaps {
		c := Default()
		c.Auth.OIDC.OrgGroupMap = m
		if err := c.Validate(); err == nil {
			t.Errorf("Validate accepted invalid OIDC org_group_map (%s): %v", name, m)
		}

		c2 := Default()
		c2.Auth.OAuth2 = []OAuth2Provider{{
			ID: "github", ClientID: "c", ClientSecret: "s",
			OrgGroupMap: m,
		}}
		if err := c2.Validate(); err == nil {
			t.Errorf("Validate accepted invalid OAuth2 org_group_map (%s): %v", name, m)
		}
	}
}

func TestWebhooksConfig(t *testing.T) {
	def := Default()
	if def.Webhooks.AllowPrivateIPs {
		t.Error("default webhooks.allow_private_ips = true, want false")
	}
	if got, want := time.Duration(def.Webhooks.Timeout), 10*time.Second; got != want {
		t.Errorf("default webhooks.timeout = %s, want %s", got, want)
	}

	path := writeConfig(t, `
webhooks:
  allow_private_ips: true
  timeout: 5s
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load yaml: %v", err)
	}
	if !cfg.Webhooks.AllowPrivateIPs {
		t.Error("yaml webhooks.allow_private_ips = false, want true")
	}
	if got, want := time.Duration(cfg.Webhooks.Timeout), 5*time.Second; got != want {
		t.Errorf("yaml webhooks.timeout = %s, want %s", got, want)
	}

	t.Setenv("PROTOBAY_WEBHOOKS_ALLOW_PRIVATE_IPS", "false")
	t.Setenv("PROTOBAY_WEBHOOKS_TIMEOUT", "15s")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load env override: %v", err)
	}
	if cfg.Webhooks.AllowPrivateIPs {
		t.Error("env webhooks.allow_private_ips = true, want false")
	}
	if got, want := time.Duration(cfg.Webhooks.Timeout), 15*time.Second; got != want {
		t.Errorf("env webhooks.timeout = %s, want %s", got, want)
	}

	bad := Default()
	bad.Webhooks.Timeout = 0
	if err := bad.Validate(); err == nil {
		t.Fatal("Validate accepted zero webhooks.timeout")
	}
}
