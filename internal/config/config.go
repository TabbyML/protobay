// Package config loads the protobay server configuration. Precedence is
// defaults < YAML file < PROTOBAY_* environment variables, then Validate.
package config

import (
	"errors"
	"fmt"
	"net/url"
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
	// T014:
	WebUI WebUI `yaml:"webui"`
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
	// T013:
	DeviceFlow DeviceFlowConfig `yaml:"device_flow"`
	OIDC       OIDCConfig       `yaml:"oidc"`
}

// T013: DeviceFlowConfig configures the RFC 8628 OAuth2 device authorization flow.
type DeviceFlowConfig struct {
	Enabled      bool     `yaml:"enabled"`
	CodeTTL      Duration `yaml:"code_ttl"`
	PollInterval Duration `yaml:"poll_interval"`
	TokenTTL     Duration `yaml:"token_ttl"`
}

// T013: OIDCConfig configures optional OpenID Connect sign-in on the device verify page.
type OIDCConfig struct {
	Issuer          string `yaml:"issuer"`
	ClientID        string `yaml:"client_id"`
	ClientSecret    string `yaml:"client_secret"`
	RedirectURL     string `yaml:"redirect_url"`
	UsernameClaim   string `yaml:"username_claim"`
	AutoCreateUsers bool   `yaml:"auto_create_users"`
}

type Registry struct {
	ValidateOnUpload bool `yaml:"validate_on_upload"`
}

// T014: WebUI configures the embedded read-only Web UI mounted at "/".
type WebUI struct {
	Enabled bool   `yaml:"enabled"`
	Title   string `yaml:"title"`
	// T016: SessionTTL is the lifetime of a browser sign-in session cookie.
	SessionTTL Duration `yaml:"session_ttl"`
	// T016: SessionSecret is the HMAC key for session and CSRF tokens; empty
	// generates a random key at startup (sessions end on restart).
	SessionSecret string `yaml:"session_secret"`
}

// T016: MinSessionSecretBytes is the minimum length of webui.session_secret.
const MinSessionSecretBytes = 32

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
			// T013:
			DeviceFlow: DeviceFlowConfig{
				Enabled:      true,
				CodeTTL:      Duration(10 * time.Minute),
				PollInterval: Duration(5 * time.Second),
				TokenTTL:     Duration(2160 * time.Hour),
			},
			OIDC: OIDCConfig{
				UsernameClaim: "preferred_username",
			},
		},
		Log: Log{
			Level:  "info",
			Format: "text",
		},
		// T014:
		WebUI: WebUI{
			Enabled: true,
			Title:   "protobay",
			// T016:
			SessionTTL: Duration(12 * time.Hour),
		},
	}
}

// Load builds the configuration from defaults, then the YAML file at path
// (skipped when path is empty), then PROTOBAY_* environment overrides, and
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
	// T013:
	if c.Auth.DeviceFlow.CodeTTL <= 0 {
		return errors.New("config: auth.device_flow.code_ttl must be positive")
	}
	if c.Auth.DeviceFlow.PollInterval <= 0 {
		return errors.New("config: auth.device_flow.poll_interval must be positive")
	}
	if c.Auth.DeviceFlow.TokenTTL < 0 {
		return errors.New("config: auth.device_flow.token_ttl must not be negative")
	}
	if c.Auth.OIDC.Issuer != "" {
		if err := validateOIDCIssuer(c.Auth.OIDC.Issuer); err != nil {
			return err
		}
		if c.Auth.OIDC.ClientID == "" {
			return errors.New("config: auth.oidc.client_id must not be empty when auth.oidc.issuer is set")
		}
		if c.Auth.OIDC.ClientSecret == "" {
			return errors.New("config: auth.oidc.client_secret must not be empty when auth.oidc.issuer is set")
		}
		if c.Auth.OIDC.UsernameClaim == "" {
			return errors.New("config: auth.oidc.username_claim must not be empty when auth.oidc.issuer is set")
		}
		if c.Auth.OIDC.RedirectURL != "" {
			u, err := url.Parse(c.Auth.OIDC.RedirectURL)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				return fmt.Errorf("config: auth.oidc.redirect_url %q must be a valid http(s) URL", c.Auth.OIDC.RedirectURL)
			}
		}
	}
	// T016:
	if c.WebUI.SessionTTL <= 0 {
		return errors.New("config: webui.session_ttl must be positive")
	}
	if c.WebUI.SessionSecret != "" && len(c.WebUI.SessionSecret) < MinSessionSecretBytes {
		return fmt.Errorf("config: webui.session_secret must be at least %d bytes", MinSessionSecretBytes)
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

// applyEnv overlays PROTOBAY_<SECTION>_<KEY> environment variables (plus the
// shorthand PROTOBAY_ADMIN_TOKEN) onto cfg.
func applyEnv(cfg *Config) error {
	envString(&cfg.Server.Addr, "PROTOBAY_SERVER_ADDR")
	envString(&cfg.Server.PublicHost, "PROTOBAY_SERVER_PUBLIC_HOST")
	envString(&cfg.Server.TLS.CertFile, "PROTOBAY_SERVER_TLS_CERT_FILE")
	envString(&cfg.Server.TLS.KeyFile, "PROTOBAY_SERVER_TLS_KEY_FILE")
	envString(&cfg.Storage.DataDir, "PROTOBAY_STORAGE_DATA_DIR")
	envString(&cfg.Storage.SQLitePath, "PROTOBAY_STORAGE_SQLITE_PATH")
	// T011:
	envString(&cfg.Storage.Blobs.Backend, "PROTOBAY_STORAGE_BLOBS_BACKEND")
	envString(&cfg.Storage.Blobs.S3.Bucket, "PROTOBAY_STORAGE_BLOBS_S3_BUCKET")
	envString(&cfg.Storage.Blobs.S3.Region, "PROTOBAY_STORAGE_BLOBS_S3_REGION")
	envString(&cfg.Storage.Blobs.S3.Endpoint, "PROTOBAY_STORAGE_BLOBS_S3_ENDPOINT")
	envString(&cfg.Storage.Blobs.S3.Prefix, "PROTOBAY_STORAGE_BLOBS_S3_PREFIX")
	envString(&cfg.Storage.Blobs.S3.AccessKeyID, "PROTOBAY_STORAGE_BLOBS_S3_ACCESS_KEY_ID")
	envString(&cfg.Storage.Blobs.S3.SecretAccessKey, "PROTOBAY_STORAGE_BLOBS_S3_SECRET_ACCESS_KEY")
	// T012:
	envString(&cfg.Storage.Metadata.Backend, "PROTOBAY_STORAGE_METADATA_BACKEND")
	envString(&cfg.Storage.Metadata.DSN, "PROTOBAY_STORAGE_METADATA_DSN")
	envString(&cfg.Auth.AdminUsername, "PROTOBAY_AUTH_ADMIN_USERNAME")
	envString(&cfg.Auth.AdminToken, "PROTOBAY_ADMIN_TOKEN")
	// T013:
	envString(&cfg.Auth.OIDC.Issuer, "PROTOBAY_AUTH_OIDC_ISSUER")
	envString(&cfg.Auth.OIDC.ClientID, "PROTOBAY_AUTH_OIDC_CLIENT_ID")
	envString(&cfg.Auth.OIDC.ClientSecret, "PROTOBAY_AUTH_OIDC_CLIENT_SECRET")
	envString(&cfg.Auth.OIDC.RedirectURL, "PROTOBAY_AUTH_OIDC_REDIRECT_URL")
	envString(&cfg.Auth.OIDC.UsernameClaim, "PROTOBAY_AUTH_OIDC_USERNAME_CLAIM")
	envString(&cfg.Log.Level, "PROTOBAY_LOG_LEVEL")
	envString(&cfg.Log.Format, "PROTOBAY_LOG_FORMAT")
	// T014:
	envString(&cfg.WebUI.Title, "PROTOBAY_WEBUI_TITLE")
	// T016:
	envString(&cfg.WebUI.SessionSecret, "PROTOBAY_WEBUI_SESSION_SECRET")

	for _, override := range []error{
		envBool(&cfg.Server.H2C, "PROTOBAY_SERVER_H2C"),
		envBool(&cfg.Auth.AllowAnonymousRead, "PROTOBAY_AUTH_ALLOW_ANONYMOUS_READ"),
		envBool(&cfg.Registry.ValidateOnUpload, "PROTOBAY_REGISTRY_VALIDATE_ON_UPLOAD"),
		envInt64(&cfg.Server.MaxRequestBytes, "PROTOBAY_SERVER_MAX_REQUEST_BYTES"),
		envDuration(&cfg.Server.ShutdownTimeout, "PROTOBAY_SERVER_SHUTDOWN_TIMEOUT"),
		// T011:
		envBool(&cfg.Storage.Blobs.S3.UsePathStyle, "PROTOBAY_STORAGE_BLOBS_S3_USE_PATH_STYLE"),
		// T013:
		envBool(&cfg.Auth.DeviceFlow.Enabled, "PROTOBAY_AUTH_DEVICE_FLOW_ENABLED"),
		envDuration(&cfg.Auth.DeviceFlow.CodeTTL, "PROTOBAY_AUTH_DEVICE_FLOW_CODE_TTL"),
		envDuration(&cfg.Auth.DeviceFlow.PollInterval, "PROTOBAY_AUTH_DEVICE_FLOW_POLL_INTERVAL"),
		envDuration(&cfg.Auth.DeviceFlow.TokenTTL, "PROTOBAY_AUTH_DEVICE_FLOW_TOKEN_TTL"),
		envBool(&cfg.Auth.OIDC.AutoCreateUsers, "PROTOBAY_AUTH_OIDC_AUTO_CREATE_USERS"),
		// T014:
		envBool(&cfg.WebUI.Enabled, "PROTOBAY_WEBUI_ENABLED"),
		// T016:
		envDuration(&cfg.WebUI.SessionTTL, "PROTOBAY_WEBUI_SESSION_TTL"),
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

// T013: validateOIDCIssuer enforces https:// for OIDC issuers, permitting
// http:// only for loopback hosts (127.0.0.1 and localhost) for tests.
func validateOIDCIssuer(issuer string) error {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return fmt.Errorf("config: auth.oidc.issuer %q must be a valid URL", issuer)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if host == "127.0.0.1" || host == "localhost" {
			return nil
		}
		return fmt.Errorf("config: auth.oidc.issuer %q must use https:// (http:// is only allowed for localhost/127.0.0.1)", issuer)
	default:
		return fmt.Errorf("config: auth.oidc.issuer %q must use https://", issuer)
	}
}
