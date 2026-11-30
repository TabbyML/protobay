// Package config loads the pbsr server configuration. Precedence is
// defaults < YAML file < PBSR_* environment variables, then Validate.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration is a time.Duration that unmarshals from Go duration strings ("15s").
type Duration time.Duration

// UnmarshalYAML parses a duration string such as "15s" or "1m30s".
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return fmt.Errorf("config: invalid duration %q: %w", value.Value, err)
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("config: invalid duration %q: %w", s, err)
	}
	*d = Duration(parsed)
	return nil
}

// Config is the full server configuration (architecture spec §8).
type Config struct {
	Server   Server   `yaml:"server"`
	Storage  Storage  `yaml:"storage"`
	Auth     Auth     `yaml:"auth"`
	Registry Registry `yaml:"registry"`
	Log      Log      `yaml:"log"`
}

type Server struct {
	Addr            string   `yaml:"addr"`
	PublicHost      string   `yaml:"public_host"`
	H2C             bool     `yaml:"h2c"`
	TLS             TLS      `yaml:"tls"`
	ShutdownTimeout Duration `yaml:"shutdown_timeout"`
	MaxRequestBytes int64    `yaml:"max_request_bytes"`
}

type TLS struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

type Storage struct {
	DataDir    string `yaml:"data_dir"`
	SQLitePath string `yaml:"sqlite_path"`
	// T011:
	Blobs BlobStorage `yaml:"blobs"`
	// T012:
	Metadata MetadataStorage `yaml:"metadata"`
}

// T012: MetadataStorage selects and configures the metadata store backend.
// Postgres pool settings are passed as pgx DSN parameters (e.g. pool_max_conns=10).
type MetadataStorage struct {
	Backend string `yaml:"backend"`
	DSN     string `yaml:"dsn"`
}

// T011: BlobStorage selects and configures the blob store backend.
type BlobStorage struct {
	Backend string   `yaml:"backend"`
	S3      S3Config `yaml:"s3"`
}

// T011: S3Config configures the S3-compatible blob store backend.
type S3Config struct {
	Bucket          string `yaml:"bucket"`
	Region          string `yaml:"region"`
	Endpoint        string `yaml:"endpoint"`
	UsePathStyle    bool   `yaml:"use_path_style"`
	Prefix          string `yaml:"prefix"`
	AccessKeyID     string `yaml:"access_key_id"`
	SecretAccessKey string `yaml:"secret_access_key"`
}

type Auth struct {
	AdminUsername      string `yaml:"admin_username"`
	AdminToken         string `yaml:"admin_token"`
	AllowAnonymousRead bool   `yaml:"allow_anonymous_read"`
}

type Registry struct {
	ValidateOnUpload bool `yaml:"validate_on_upload"`
}

type Log struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

// Default returns the built-in configuration (architecture spec §8).
func Default() Config {
	return Config{
		Server: Server{
			Addr:            ":8080",
			PublicHost:      "localhost:8080",
			H2C:             true,
			ShutdownTimeout: Duration(15 * time.Second),
			MaxRequestBytes: 67108864,
		},
		Storage: Storage{
			DataDir: "./data",
			// T011:
			Blobs: BlobStorage{
				Backend: "fs",
				S3: S3Config{
					Region: "us-east-1",
				},
			},
			// T012:
			Metadata: MetadataStorage{
				Backend: "sqlite",
			},
		},
		Auth: Auth{
			AdminUsername:      "admin",
			AllowAnonymousRead: true,
		},
		Log: Log{
			Level:  "info",
			Format: "text",
		},
	}
}

// Load builds the configuration from defaults, then the YAML file at path
// (skipped when path is empty), then PBSR_* environment overrides, and
// finally validates the result.
func Load(path string) (Config, error) {
	cfg := Default()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("config: read %s: %w", path, err)
		}
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return Config{}, fmt.Errorf("config: parse %s: %w", path, err)
		}
	}
	if err := applyEnv(&cfg); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate rejects configurations the server cannot run with.
func (c Config) Validate() error {
	if c.Server.Addr == "" {
		return errors.New("config: server.addr must not be empty")
	}
	certSet := c.Server.TLS.CertFile != ""
	keySet := c.Server.TLS.KeyFile != ""
	if certSet != keySet {
		return errors.New("config: server.tls.cert_file and server.tls.key_file must be set together")
	}
	if c.Server.MaxRequestBytes <= 0 {
		return fmt.Errorf("config: server.max_request_bytes must be positive, got %d", c.Server.MaxRequestBytes)
	}
	if c.Server.ShutdownTimeout <= 0 {
		return errors.New("config: server.shutdown_timeout must be positive")
	}
	// T011:
	switch c.Storage.Blobs.Backend {
	case "fs":
	case "s3":
		if c.Storage.Blobs.S3.Bucket == "" {
			return errors.New("config: storage.blobs.s3.bucket must not be empty when storage.blobs.backend is \"s3\"")
		}
		accessKeySet := c.Storage.Blobs.S3.AccessKeyID != ""
		secretKeySet := c.Storage.Blobs.S3.SecretAccessKey != ""
		if accessKeySet != secretKeySet {
			return errors.New("config: storage.blobs.s3.access_key_id and storage.blobs.s3.secret_access_key must be set together")
		}
	default:
		return fmt.Errorf("config: storage.blobs.backend %q must be one of fs, s3", c.Storage.Blobs.Backend)
	}
	// T012:
	switch c.Storage.Metadata.Backend {
	case "sqlite":
	case "postgres":
		if c.Storage.Metadata.DSN == "" {
			return errors.New("config: storage.metadata.dsn must not be empty when storage.metadata.backend is \"postgres\"")
		}
	default:
		return fmt.Errorf("config: storage.metadata.backend %q must be one of sqlite, postgres", c.Storage.Metadata.Backend)
	}
	if c.Storage.DataDir == "" && (c.Storage.Blobs.Backend == "fs" ||
		(c.Storage.Metadata.Backend == "sqlite" && c.Storage.SQLitePath == "")) {
		return errors.New("config: storage.data_dir must not be empty")
	}
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("config: log.level %q must be one of debug, info, warn, error", c.Log.Level)
	}
	switch c.Log.Format {
	case "text", "json":
	default:
		return fmt.Errorf("config: log.format %q must be one of text, json", c.Log.Format)
	}
	return nil
}

// applyEnv overlays PBSR_<SECTION>_<KEY> environment variables (plus the
// shorthand PBSR_ADMIN_TOKEN) onto cfg.
func applyEnv(cfg *Config) error {
	envString(&cfg.Server.Addr, "PBSR_SERVER_ADDR")
	envString(&cfg.Server.PublicHost, "PBSR_SERVER_PUBLIC_HOST")
	envString(&cfg.Server.TLS.CertFile, "PBSR_SERVER_TLS_CERT_FILE")
	envString(&cfg.Server.TLS.KeyFile, "PBSR_SERVER_TLS_KEY_FILE")
	envString(&cfg.Storage.DataDir, "PBSR_STORAGE_DATA_DIR")
	envString(&cfg.Storage.SQLitePath, "PBSR_STORAGE_SQLITE_PATH")
	// T011:
	envString(&cfg.Storage.Blobs.Backend, "PBSR_STORAGE_BLOBS_BACKEND")
	envString(&cfg.Storage.Blobs.S3.Bucket, "PBSR_STORAGE_BLOBS_S3_BUCKET")
	envString(&cfg.Storage.Blobs.S3.Region, "PBSR_STORAGE_BLOBS_S3_REGION")
	envString(&cfg.Storage.Blobs.S3.Endpoint, "PBSR_STORAGE_BLOBS_S3_ENDPOINT")
	envString(&cfg.Storage.Blobs.S3.Prefix, "PBSR_STORAGE_BLOBS_S3_PREFIX")
	envString(&cfg.Storage.Blobs.S3.AccessKeyID, "PBSR_STORAGE_BLOBS_S3_ACCESS_KEY_ID")
	envString(&cfg.Storage.Blobs.S3.SecretAccessKey, "PBSR_STORAGE_BLOBS_S3_SECRET_ACCESS_KEY")
	// T012:
	envString(&cfg.Storage.Metadata.Backend, "PBSR_STORAGE_METADATA_BACKEND")
	envString(&cfg.Storage.Metadata.DSN, "PBSR_STORAGE_METADATA_DSN")
	envString(&cfg.Auth.AdminUsername, "PBSR_AUTH_ADMIN_USERNAME")
	envString(&cfg.Auth.AdminToken, "PBSR_ADMIN_TOKEN")
	envString(&cfg.Log.Level, "PBSR_LOG_LEVEL")
	envString(&cfg.Log.Format, "PBSR_LOG_FORMAT")

	for _, override := range []error{
		envBool(&cfg.Server.H2C, "PBSR_SERVER_H2C"),
		envBool(&cfg.Auth.AllowAnonymousRead, "PBSR_AUTH_ALLOW_ANONYMOUS_READ"),
		envBool(&cfg.Registry.ValidateOnUpload, "PBSR_REGISTRY_VALIDATE_ON_UPLOAD"),
		envInt64(&cfg.Server.MaxRequestBytes, "PBSR_SERVER_MAX_REQUEST_BYTES"),
		envDuration(&cfg.Server.ShutdownTimeout, "PBSR_SERVER_SHUTDOWN_TIMEOUT"),
		// T011:
		envBool(&cfg.Storage.Blobs.S3.UsePathStyle, "PBSR_STORAGE_BLOBS_S3_USE_PATH_STYLE"),
	} {
		if override != nil {
			return override
		}
	}
	return nil
}

func envString(dst *string, key string) {
	if v, ok := os.LookupEnv(key); ok {
		*dst = v
	}
}

func envBool(dst *bool, key string) error {
	v, ok := os.LookupEnv(key)
	if !ok {
		return nil
	}
	parsed, err := strconv.ParseBool(v)
	if err != nil {
		return fmt.Errorf("config: %s: %w", key, err)
	}
	*dst = parsed
	return nil
}

func envInt64(dst *int64, key string) error {
	v, ok := os.LookupEnv(key)
	if !ok {
		return nil
	}
	parsed, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return fmt.Errorf("config: %s: %w", key, err)
	}
	*dst = parsed
	return nil
}

func envDuration(dst *Duration, key string) error {
	v, ok := os.LookupEnv(key)
	if !ok {
		return nil
	}
	parsed, err := time.ParseDuration(v)
	if err != nil {
		return fmt.Errorf("config: %s: %w", key, err)
	}
	*dst = Duration(parsed)
	return nil
}
