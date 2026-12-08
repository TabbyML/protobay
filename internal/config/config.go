// Package config loads the protobay server configuration. Precedence is
// defaults < YAML file < PROTOBAY_* environment variables, then Validate.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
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
	// T039:
	Webhooks Webhooks `yaml:"webhooks"`
}

type Server struct {
	Addr            string   `yaml:"addr"`
	PublicHost      string   `yaml:"public_host"`
	H2C             bool     `yaml:"h2c"`
	TLS             TLS      `yaml:"tls"`
	ShutdownTimeout Duration `yaml:"shutdown_timeout"`
	MaxRequestBytes int64    `yaml:"max_request_bytes"`
	// T037: optional Prometheus /metrics endpoint.
	MetricsEnabled bool   `yaml:"metrics_enabled"`
	MetricsAddr    string `yaml:"metrics_addr"`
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
	// T029: scheduled blob garbage collection in `protobay serve`.
	GCInterval Duration `yaml:"gc_interval"`
	GCGrace    Duration `yaml:"gc_grace"`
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
	AdminUsername        string `yaml:"admin_username"`
	AdminToken           string `yaml:"admin_token"`
	AllowAnonymousRead   bool   `yaml:"allow_anonymous_read"`
	// T045: disable username/password sign-in on /login and /oauth2/device/verify (OAuth-only mode).
	DisablePasswordLogin bool `yaml:"disable_password_login"`
	// T013:
	DeviceFlow DeviceFlowConfig `yaml:"device_flow"`
	OIDC       OIDCConfig       `yaml:"oidc"`
	// T030: generic OAuth2 authorization-code providers (a list, GitHub preset by id).
	OAuth2 []OAuth2Provider `yaml:"oauth2"`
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
	Issuer             string            `yaml:"issuer"`
	ClientID           string            `yaml:"client_id"`
	ClientSecret       string            `yaml:"client_secret"`
	RedirectURL        string            `yaml:"redirect_url"`
	UsernameClaim      string            `yaml:"username_claim"`
	AutoCreateUsers    bool              `yaml:"auto_create_users"`
	// T042: optional IdP group-to-org & admin role synchronization on sign-in.
	GroupsClaim        string            `yaml:"groups_claim"`
	AdminGroups        []string          `yaml:"admin_groups"`
	OrgGroupMap        map[string]string `yaml:"org_group_map"`
	SyncRemoveUnlisted bool              `yaml:"sync_remove_unlisted"`
}

// T030: OAuth2Provider configures one generic OAuth2 authorization-code
// provider for the Web UI (a provider with no OIDC discovery: GitHub, GitLab,
// Gitea, ...). The provider is selected by ID, which is also the URL segment
// in /login/oauth2/<id>/start; known IDs are pre-filled from oauth2Presets.
type OAuth2Provider struct {
	ID                    string            `yaml:"id"`
	Name                  string            `yaml:"name"`
	ClientID              string            `yaml:"client_id"`
	ClientSecret          string            `yaml:"client_secret"`
	AuthorizationEndpoint string            `yaml:"authorization_endpoint"`
	TokenEndpoint         string            `yaml:"token_endpoint"`
	UserinfoEndpoint      string            `yaml:"userinfo_endpoint"`
	Scopes                []string          `yaml:"scopes"`
	UsernameClaim         string            `yaml:"username_claim"`
	SubjectClaim          string            `yaml:"subject_claim"`
	PKCE                  bool              `yaml:"pkce"`
	AutoCreateUsers       bool              `yaml:"auto_create_users"`
	// T042: optional IdP group-to-org & admin role synchronization on sign-in.
	GroupsClaim           string            `yaml:"groups_claim"`
	AdminGroups           []string          `yaml:"admin_groups"`
	OrgGroupMap           map[string]string `yaml:"org_group_map"`
	SyncRemoveUnlisted    bool              `yaml:"sync_remove_unlisted"`
}

// oauth2IDPattern constrains provider IDs to a URL-safe path segment.
var oauth2IDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// oauth2Presets are the built-in provider presets, keyed by lower-case ID.
// GitHub is the reference plain-OAuth2 provider: it exposes no OIDC discovery
// and its GET https://api.github.com/user JSON carries "login" (the username)
// and "id" (the numeric, stable account id used as the subject).
var oauth2Presets = map[string]OAuth2Provider{
	"github": {
		Name:                  "GitHub",
		AuthorizationEndpoint: "https://github.com/login/oauth/authorize",
		TokenEndpoint:         "https://github.com/login/oauth/access_token",
		UserinfoEndpoint:      "https://api.github.com/user",
		Scopes:                []string{"read:user"},
		UsernameClaim:         "login",
		SubjectClaim:          "id",
	},
}

// applyPreset fills unset fields from the preset registered for p.ID. Explicit
// values win, so a preset can be partially overridden (for example a GitHub
// Enterprise host). Unknown IDs are left untouched.
func (p *OAuth2Provider) applyPreset() {
	preset, ok := oauth2Presets[strings.ToLower(strings.TrimSpace(p.ID))]
	if !ok {
		return
	}
	if p.Name == "" {
		p.Name = preset.Name
	}
	if p.AuthorizationEndpoint == "" {
		p.AuthorizationEndpoint = preset.AuthorizationEndpoint
	}
	if p.TokenEndpoint == "" {
		p.TokenEndpoint = preset.TokenEndpoint
	}
	if p.UserinfoEndpoint == "" {
		p.UserinfoEndpoint = preset.UserinfoEndpoint
	}
	if len(p.Scopes) == 0 {
		p.Scopes = append([]string(nil), preset.Scopes...)
		if strings.EqualFold(strings.TrimSpace(p.ID), "github") &&
			(p.GroupsClaim == "github_orgs" || p.GroupsClaim == "teams") {
			p.Scopes = append(p.Scopes, "read:org")
		}
	}
	if p.UsernameClaim == "" {
		p.UsernameClaim = preset.UsernameClaim
	}
	if p.SubjectClaim == "" {
		p.SubjectClaim = preset.SubjectClaim
	}
}

type Registry struct {
	ValidateOnUpload bool `yaml:"validate_on_upload"`
	// T032: restrict creating or publishing public modules to admins.
	RestrictPublicToAdmins bool `yaml:"restrict_public_to_admins"`
	// T025: per-user write/upload rate limit.
	WriteRateLimit WriteRateLimit `yaml:"write_rate_limit"`
	// T026: per-account resource quotas for user-owned modules and stored bytes.
	Quotas Quotas `yaml:"quotas"`
	// T023: cross-registry upstream fetch and caching.
	Upstreams UpstreamsConfig `yaml:"upstreams"`
}

// T023: UpstreamsConfig configures fetching and caching external dependencies
// from upstream BSR-compatible registries.
type UpstreamsConfig struct {
	Enabled         bool               `yaml:"enabled"`
	AllowPrivateIPs bool               `yaml:"allow_private_ips"`
	FetchTimeout    Duration           `yaml:"fetch_timeout"`
	MaxCommitBytes  int64              `yaml:"max_commit_bytes"`
	MaxDepDepth     int                `yaml:"max_dep_depth"`
	Offline         bool               `yaml:"offline"`
	Registries      []UpstreamRegistry `yaml:"registries"`
}

// T023: UpstreamRegistry configures one upstream BSR-compatible registry host.
type UpstreamRegistry struct {
	Host               string `yaml:"host"`
	Scheme             string `yaml:"scheme"`
	Token              string `yaml:"token"`
	TokenEnv           string `yaml:"token_env"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify"`
}

func (u *UpstreamsConfig) normalize() {
	for i := range u.Registries {
		u.Registries[i].Host = strings.ToLower(strings.TrimSpace(u.Registries[i].Host))
		if u.Registries[i].Scheme == "" {
			u.Registries[i].Scheme = "https"
		}
	}
}

// T025: WriteRateLimit configures the per-user fixed-window rate limit for
// mutating registry operations. Requests == 0 disables the limit.
type WriteRateLimit struct {
	Requests int      `yaml:"requests"`
	Window   Duration `yaml:"window"`
}

// T026: Quotas configures per-account resource quotas for user-owned resources.
// Zero disables a limit (unlimited). Organization-owned resources are unaffected.
type Quotas struct {
	MaxModulesPerUser     int   `yaml:"max_modules_per_user"`
	MaxStoredBytesPerUser int64 `yaml:"max_stored_bytes_per_user"`
}

// T014: WebUI configures the embedded read-only Web UI mounted at "/".
type WebUI struct {
	Enabled bool   `yaml:"enabled"`
	Title   string `yaml:"title"`
	// Notice is optional free text shown as a banner at the top of every Web UI
	// page when non-empty (for example to explain a public demo deployment).
	Notice string `yaml:"notice"`
	// FooterNote is optional free text appended to the Web UI footer sentence
	// when non-empty; "" appends nothing.
	FooterNote string `yaml:"footer_note"`
	// T016: SessionTTL is the lifetime of a browser sign-in session cookie.
	SessionTTL Duration `yaml:"session_ttl"`
	// T016: SessionSecret is the HMAC key for session and CSRF tokens; empty
	// generates a random key at startup (sessions end on restart).
	SessionSecret string `yaml:"session_secret"`
}

// T016: MinSessionSecretBytes is the minimum length of webui.session_secret.
const MinSessionSecretBytes = 32

// T039: Webhooks configures asynchronous push webhook delivery.
type Webhooks struct {
	AllowPrivateIPs bool     `yaml:"allow_private_ips"`
	Timeout         Duration `yaml:"timeout"`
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
			// T029:
			GCInterval: 0,
			GCGrace:    Duration(24 * time.Hour),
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
				AdminGroups:   []string{},
				OrgGroupMap:   map[string]string{},
			},
			// T030: empty non-nil list so the example file's `oauth2: []` compares equal.
			OAuth2: []OAuth2Provider{},
		},
		Registry: Registry{
			// T025:
			WriteRateLimit: WriteRateLimit{
				Requests: 0,
				Window:   Duration(time.Minute),
			},
			// T026:
			Quotas: Quotas{
				MaxModulesPerUser:     0,
				MaxStoredBytesPerUser: 0,
			},
			// T023: empty non-nil Registries so config.example.yaml's `registries: []` compares equal.
			Upstreams: UpstreamsConfig{
				Enabled:         false,
				AllowPrivateIPs: false,
				FetchTimeout:    Duration(30 * time.Second),
				MaxCommitBytes:  33554432, // 32 MiB
				MaxDepDepth:     16,
				Offline:         false,
				Registries:      []UpstreamRegistry{},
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
		// T039:
		Webhooks: Webhooks{
			AllowPrivateIPs: false,
			Timeout:         Duration(10 * time.Second),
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
	// T030: fill provider fields left to a built-in preset (e.g. GitHub).
	for i := range cfg.Auth.OAuth2 {
		cfg.Auth.OAuth2[i].applyPreset()
	}
	// T023: normalize upstream hosts and default scheme.
	cfg.Registry.Upstreams.normalize()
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
	// T029:
	if c.Storage.GCInterval < 0 {
		return errors.New("config: storage.gc_interval must not be negative")
	}
	if c.Storage.GCGrace < 0 {
		return errors.New("config: storage.gc_grace must not be negative")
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
	// T042: validate OIDC org_group_map syntax.
	if err := validateOrgGroupMap("auth.oidc.org_group_map", c.Auth.OIDC.OrgGroupMap); err != nil {
		return err
	}
	// T030: generic OAuth2 providers. Validate a preset-applied copy so a
	// provider given as just `id` + client credentials is accepted here too.
	providers := append([]OAuth2Provider(nil), c.Auth.OAuth2...)
	for i := range providers {
		providers[i].applyPreset()
	}
	if err := validateOAuth2Providers(providers); err != nil {
		return err
	}
	// T025: per-user write/upload rate limit.
	if c.Registry.WriteRateLimit.Requests < 0 {
		return fmt.Errorf("config: registry.write_rate_limit.requests must not be negative, got %d", c.Registry.WriteRateLimit.Requests)
	}
	if c.Registry.WriteRateLimit.Window < 0 {
		return errors.New("config: registry.write_rate_limit.window must not be negative")
	}
	if c.Registry.WriteRateLimit.Requests > 0 && c.Registry.WriteRateLimit.Window <= 0 {
		return errors.New("config: registry.write_rate_limit.window must be positive when registry.write_rate_limit.requests > 0")
	}
	// T026: per-account quotas.
	if c.Registry.Quotas.MaxModulesPerUser < 0 {
		return fmt.Errorf("config: registry.quotas.max_modules_per_user must not be negative, got %d", c.Registry.Quotas.MaxModulesPerUser)
	}
	if c.Registry.Quotas.MaxStoredBytesPerUser < 0 {
		return fmt.Errorf("config: registry.quotas.max_stored_bytes_per_user must not be negative, got %d", c.Registry.Quotas.MaxStoredBytesPerUser)
	}
	// T023: cross-registry upstreams.
	if err := validateUpstreams(c.Registry.Upstreams); err != nil {
		return err
	}
	// T016:
	if c.WebUI.SessionTTL <= 0 {
		return errors.New("config: webui.session_ttl must be positive")
	}
	if c.WebUI.SessionSecret != "" && len(c.WebUI.SessionSecret) < MinSessionSecretBytes {
		return fmt.Errorf("config: webui.session_secret must be at least %d bytes", MinSessionSecretBytes)
	}
	// T039:
	if c.Webhooks.Timeout <= 0 {
		return errors.New("config: webhooks.timeout must be positive")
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
	// T037:
	envString(&cfg.Server.MetricsAddr, "PROTOBAY_SERVER_METRICS_ADDR")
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
	// T042:
	envString(&cfg.Auth.OIDC.GroupsClaim, "PROTOBAY_AUTH_OIDC_GROUPS_CLAIM")
	envString(&cfg.Log.Level, "PROTOBAY_LOG_LEVEL")
	envString(&cfg.Log.Format, "PROTOBAY_LOG_FORMAT")
	// T014:
	envString(&cfg.WebUI.Title, "PROTOBAY_WEBUI_TITLE")
	envString(&cfg.WebUI.Notice, "PROTOBAY_WEBUI_NOTICE")
	envString(&cfg.WebUI.FooterNote, "PROTOBAY_WEBUI_FOOTER_NOTE")
	// T016:
	envString(&cfg.WebUI.SessionSecret, "PROTOBAY_WEBUI_SESSION_SECRET")

	for _, override := range []error{
		envBool(&cfg.Server.H2C, "PROTOBAY_SERVER_H2C"),
		// T037:
		envBool(&cfg.Server.MetricsEnabled, "PROTOBAY_SERVER_METRICS_ENABLED"),
		envBool(&cfg.Auth.AllowAnonymousRead, "PROTOBAY_AUTH_ALLOW_ANONYMOUS_READ"),
		// T045:
		envBool(&cfg.Auth.DisablePasswordLogin, "PROTOBAY_AUTH_DISABLE_PASSWORD_LOGIN"),
		envBool(&cfg.Registry.ValidateOnUpload, "PROTOBAY_REGISTRY_VALIDATE_ON_UPLOAD"),
		// T032:
		envBool(&cfg.Registry.RestrictPublicToAdmins, "PROTOBAY_REGISTRY_RESTRICT_PUBLIC_TO_ADMINS"),
		envInt64(&cfg.Server.MaxRequestBytes, "PROTOBAY_SERVER_MAX_REQUEST_BYTES"),
		envDuration(&cfg.Server.ShutdownTimeout, "PROTOBAY_SERVER_SHUTDOWN_TIMEOUT"),
		// T011:
		envBool(&cfg.Storage.Blobs.S3.UsePathStyle, "PROTOBAY_STORAGE_BLOBS_S3_USE_PATH_STYLE"),
		// T029:
		envDuration(&cfg.Storage.GCInterval, "PROTOBAY_STORAGE_GC_INTERVAL"),
		envDuration(&cfg.Storage.GCGrace, "PROTOBAY_STORAGE_GC_GRACE"),
		// T013:
		envBool(&cfg.Auth.DeviceFlow.Enabled, "PROTOBAY_AUTH_DEVICE_FLOW_ENABLED"),
		envDuration(&cfg.Auth.DeviceFlow.CodeTTL, "PROTOBAY_AUTH_DEVICE_FLOW_CODE_TTL"),
		envDuration(&cfg.Auth.DeviceFlow.PollInterval, "PROTOBAY_AUTH_DEVICE_FLOW_POLL_INTERVAL"),
		envDuration(&cfg.Auth.DeviceFlow.TokenTTL, "PROTOBAY_AUTH_DEVICE_FLOW_TOKEN_TTL"),
		envBool(&cfg.Auth.OIDC.AutoCreateUsers, "PROTOBAY_AUTH_OIDC_AUTO_CREATE_USERS"),
		// T042:
		envBool(&cfg.Auth.OIDC.SyncRemoveUnlisted, "PROTOBAY_AUTH_OIDC_SYNC_REMOVE_UNLISTED"),
		// T014:
		envBool(&cfg.WebUI.Enabled, "PROTOBAY_WEBUI_ENABLED"),
		// T016:
		envDuration(&cfg.WebUI.SessionTTL, "PROTOBAY_WEBUI_SESSION_TTL"),
		// T025:
		envInt(&cfg.Registry.WriteRateLimit.Requests, "PROTOBAY_REGISTRY_WRITE_RATE_LIMIT_REQUESTS"),
		envDuration(&cfg.Registry.WriteRateLimit.Window, "PROTOBAY_REGISTRY_WRITE_RATE_LIMIT_WINDOW"),
		// T026:
		envInt(&cfg.Registry.Quotas.MaxModulesPerUser, "PROTOBAY_REGISTRY_QUOTAS_MAX_MODULES_PER_USER"),
		envInt64(&cfg.Registry.Quotas.MaxStoredBytesPerUser, "PROTOBAY_REGISTRY_QUOTAS_MAX_STORED_BYTES_PER_USER"),
		// T023:
		envBool(&cfg.Registry.Upstreams.Enabled, "PROTOBAY_REGISTRY_UPSTREAMS_ENABLED"),
		envBool(&cfg.Registry.Upstreams.AllowPrivateIPs, "PROTOBAY_REGISTRY_UPSTREAMS_ALLOW_PRIVATE_IPS"),
		envDuration(&cfg.Registry.Upstreams.FetchTimeout, "PROTOBAY_REGISTRY_UPSTREAMS_FETCH_TIMEOUT"),
		envInt64(&cfg.Registry.Upstreams.MaxCommitBytes, "PROTOBAY_REGISTRY_UPSTREAMS_MAX_COMMIT_BYTES"),
		envInt(&cfg.Registry.Upstreams.MaxDepDepth, "PROTOBAY_REGISTRY_UPSTREAMS_MAX_DEP_DEPTH"),
		envBool(&cfg.Registry.Upstreams.Offline, "PROTOBAY_REGISTRY_UPSTREAMS_OFFLINE"),
		// T039:
		envBool(&cfg.Webhooks.AllowPrivateIPs, "PROTOBAY_WEBHOOKS_ALLOW_PRIVATE_IPS"),
		envDuration(&cfg.Webhooks.Timeout, "PROTOBAY_WEBHOOKS_TIMEOUT"),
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

func envInt(dst *int, key string) error {
	v, ok := os.LookupEnv(key)
	if !ok {
		return nil
	}
	parsed, err := strconv.Atoi(v)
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

// T030: validateOAuth2Providers rejects providers the Web UI cannot run: empty
// or duplicated IDs, missing client credentials and non-https endpoints.
func validateOAuth2Providers(providers []OAuth2Provider) error {
	seen := make(map[string]bool, len(providers))
	for i, p := range providers {
		if p.ID == "" {
			return fmt.Errorf("config: auth.oauth2[%d].id must not be empty", i)
		}
		if !oauth2IDPattern.MatchString(p.ID) {
			return fmt.Errorf("config: auth.oauth2[%d].id %q must be URL-safe (letters, digits, '.', '_', '-')", i, p.ID)
		}
		key := strings.ToLower(p.ID)
		if seen[key] {
			return fmt.Errorf("config: auth.oauth2 provider id %q is duplicated", p.ID)
		}
		seen[key] = true
		if p.ClientID == "" {
			return fmt.Errorf("config: auth.oauth2[%d] (%s) client_id must not be empty", i, p.ID)
		}
		if p.ClientSecret == "" {
			return fmt.Errorf("config: auth.oauth2[%d] (%s) client_secret must not be empty", i, p.ID)
		}
		for _, ep := range []struct{ name, raw string }{
			{"authorization_endpoint", p.AuthorizationEndpoint},
			{"token_endpoint", p.TokenEndpoint},
			{"userinfo_endpoint", p.UserinfoEndpoint},
		} {
			if err := validateOAuth2Endpoint(ep.raw); err != nil {
				return fmt.Errorf("config: auth.oauth2[%d] (%s) %s: %w", i, p.ID, ep.name, err)
			}
		}
		// T042: validate org_group_map syntax.
		if err := validateOrgGroupMap(fmt.Sprintf("auth.oauth2[%d] (%s) org_group_map", i, p.ID), p.OrgGroupMap); err != nil {
			return err
		}
	}
	return nil
}

// T042: validateOrgGroupMap checks that every entry maps a non-empty group name
// to "<org>:<role>" where <org> is non-empty (no whitespace/colons) and <role>
// is one of viewer, member, or owner.
func validateOrgGroupMap(prefix string, m map[string]string) error {
	for group, target := range m {
		if strings.TrimSpace(group) == "" {
			return fmt.Errorf("config: %s contains an empty group name", prefix)
		}
		org, role, ok := strings.Cut(target, ":")
		if !ok {
			return fmt.Errorf("config: %s[%q] = %q must be in \"<org>:<role>\" format", prefix, group, target)
		}
		if org == "" || strings.TrimSpace(org) != org || strings.ContainsAny(org, " \t\r\n:") {
			return fmt.Errorf("config: %s[%q] = %q has an empty or invalid org name", prefix, group, target)
		}
		switch role {
		case "viewer", "member", "owner":
		default:
			return fmt.Errorf("config: %s[%q] = %q has invalid role %q (must be viewer, member, or owner)", prefix, group, target, role)
		}
	}
	return nil
}

// T030: validateOAuth2Endpoint requires an http(s) URL with a host, https
// except on loopback hosts (127.0.0.1/localhost) which the tests use.
func validateOAuth2Endpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%q must be a valid http(s) URL", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if host == "127.0.0.1" || host == "localhost" {
			return nil
		}
		return fmt.Errorf("%q must use https:// (http:// is only allowed for localhost/127.0.0.1)", raw)
	default:
		return fmt.Errorf("%q must use https://", raw)
	}
}

// T023: validateUpstreams checks upstream fetch limits and registry host entries.
func validateUpstreams(u UpstreamsConfig) error {
	if u.FetchTimeout <= 0 {
		return errors.New("config: registry.upstreams.fetch_timeout must be positive")
	}
	if u.MaxCommitBytes <= 0 {
		return fmt.Errorf("config: registry.upstreams.max_commit_bytes must be positive, got %d", u.MaxCommitBytes)
	}
	if u.MaxDepDepth <= 0 {
		return fmt.Errorf("config: registry.upstreams.max_dep_depth must be positive, got %d", u.MaxDepDepth)
	}
	seen := make(map[string]bool, len(u.Registries))
	for i, r := range u.Registries {
		host, err := normalizeUpstreamHost(r.Host)
		if err != nil {
			return fmt.Errorf("config: registry.upstreams.registries[%d].host: %w", i, err)
		}
		if seen[host] {
			return fmt.Errorf("config: registry.upstreams.registries host %q is duplicated", host)
		}
		seen[host] = true
		switch r.Scheme {
		case "", "https", "http":
		default:
			return fmt.Errorf("config: registry.upstreams.registries[%d].scheme %q must be one of https, http", i, r.Scheme)
		}
	}
	return nil
}

// T023: normalizeUpstreamHost trims and lowercases raw and rejects empty values,
// schemes, paths, queries, fragments, userinfo, whitespace, or invalid host:port.
func normalizeUpstreamHost(raw string) (string, error) {
	host := strings.ToLower(strings.TrimSpace(raw))
	if host == "" {
		return "", errors.New("must not be empty")
	}
	if strings.Contains(host, "://") {
		return "", fmt.Errorf("%q must not include a scheme", raw)
	}
	if strings.ContainsAny(host, `/\?#@`+" \t\r\n") {
		return "", fmt.Errorf("%q must be a bare host or host:port without path or whitespace", raw)
	}
	if strings.HasSuffix(host, ":") {
		return "", fmt.Errorf("%q must not have an empty port", raw)
	}
	u, err := url.Parse("https://" + host)
	if err != nil || u.Host != host || u.Hostname() == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", fmt.Errorf("%q must be a valid host or host:port", raw)
	}
	return host, nil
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
