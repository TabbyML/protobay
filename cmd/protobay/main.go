// Command protobay is the self-hosted protobuf registry server.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"connectrpc.com/connect"
	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/blobgc"
	"github.com/TabbyML/protobay/internal/compiler"
	"github.com/TabbyML/protobay/internal/config"
	"github.com/TabbyML/protobay/internal/connectapi"
	"github.com/TabbyML/protobay/internal/deviceflow"
	"github.com/TabbyML/protobay/internal/httpapi"
	"github.com/TabbyML/protobay/internal/loginthrottle"
	"github.com/TabbyML/protobay/internal/metrics"
	"github.com/TabbyML/protobay/internal/registry"
	"github.com/TabbyML/protobay/internal/server"
	"github.com/TabbyML/protobay/internal/storage"
	"github.com/TabbyML/protobay/internal/storage/blobfs"
	"github.com/TabbyML/protobay/internal/storage/blobs3"
	"github.com/TabbyML/protobay/internal/storage/postgres"
	"github.com/TabbyML/protobay/internal/storage/sqlite"
	"github.com/TabbyML/protobay/internal/upstream"
	"github.com/TabbyML/protobay/internal/webhooks"
	"github.com/TabbyML/protobay/internal/webui"
	"github.com/TabbyML/protobay/internal/writethrottle"
	"github.com/jackc/pgx/v5/pgconn"
)

// version is the binary version, overridable at build time with
// -ldflags "-X main.version=<value>".
var version = "dev"

const usage = `Usage: protobay <command> [flags]

Commands:
  serve    start the registry server
  migrate  apply database migrations
  user     manage users (user create|list|set-password|deactivate|activate|delete|reap)
  token    manage access tokens (token create|list|revoke)
  org      manage organizations (org create <name>, org member add|remove|list)
  webhook  manage push webhooks (webhook create|list|delete)
  blob     manage content-addressed blobs (blob gc [--dry-run] [--grace <duration>] [--yes])
  version  print the version
`

// cli holds injectable dependencies for subcommands (e.g., store opening).
type cli struct {
	openMeta  func(ctx context.Context, cfg config.Storage) (storage.MetadataStore, error)
	openBlobs func(cfg config.Storage) (storage.BlobStore, error)
	stdin     io.Reader
}

func defaultCLI() cli {
	return cli{
		openMeta:  openMetadataStore,
		openBlobs: openBlobStore,
		stdin:     os.Stdin,
	}
}

// openMetadataStore opens the metadata store selected by storage.metadata.backend.
func openMetadataStore(ctx context.Context, cfg config.Storage) (storage.MetadataStore, error) {
	switch cfg.Metadata.Backend {
	case "", "sqlite":
		return sqlite.Open(ctx, sqlitePath(cfg))
	case "postgres":
		return postgres.Open(ctx, cfg.Metadata.DSN)
	default:
		return nil, fmt.Errorf("unknown storage.metadata.backend %q", cfg.Metadata.Backend)
	}
}

// metadataStoreLabel describes the configured metadata store for CLI output:
// "sqlite <path>" or "postgres <host>/<db>". It never includes credentials.
func metadataStoreLabel(cfg config.Storage) string {
	if cfg.Metadata.Backend != "postgres" {
		return "sqlite " + sqlitePath(cfg)
	}
	pc, err := pgconn.ParseConfig(cfg.Metadata.DSN)
	if err != nil {
		return "postgres (unparsable dsn)"
	}
	return "postgres " + pc.Host + "/" + pc.Database
}

func openBlobStore(cfg config.Storage) (storage.BlobStore, error) {
	switch cfg.Blobs.Backend {
	case "", "fs":
		return blobfs.New(blobRoot(cfg))
	case "s3":
		return blobs3.New(context.Background(), blobs3.Options{
			Bucket:          cfg.Blobs.S3.Bucket,
			Region:          cfg.Blobs.S3.Region,
			Endpoint:        cfg.Blobs.S3.Endpoint,
			Prefix:          cfg.Blobs.S3.Prefix,
			UsePathStyle:    cfg.Blobs.S3.UsePathStyle,
			AccessKeyID:     cfg.Blobs.S3.AccessKeyID,
			SecretAccessKey: cfg.Blobs.S3.SecretAccessKey,
		})
	default:
		return nil, fmt.Errorf("unsupported blob backend %q", cfg.Blobs.Backend)
	}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run dispatches a subcommand and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return defaultCLI().run(ctx, args, stdout, stderr)
}

func (c cli) run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "serve":
		return c.runServe(ctx, args[1:], stderr)
	case "migrate":
		return c.runMigrate(ctx, args[1:], stdout, stderr)
	case "user":
		return c.runUser(ctx, args[1:], stdout, stderr)
	case "token":
		return c.runToken(ctx, args[1:], stdout, stderr)
	case "org":
		return c.runOrg(ctx, args[1:], stdout, stderr)
	case "webhook":
		return c.runWebhook(ctx, args[1:], stdout, stderr)
	case "blob":
		return c.runBlob(ctx, args[1:], stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, version)
		return 0
	default:
		fmt.Fprintf(stderr, "protobay: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func (c cli) runServe(ctx context.Context, args []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")
	if err := flags.Parse(args); err != nil {
		return 2
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: %v\n", err)
		return 1
	}

	logger := newLogger(cfg.Log, stderr)

	openMeta := c.openMeta
	if openMeta == nil {
		openMeta = openMetadataStore
	}
	meta, err := openMeta(ctx, cfg.Storage)
	if err != nil {
		logger.Error("open metadata store", "error", err)
		return 1
	}
	defer meta.Close()

	openBlobs := c.openBlobs
	if openBlobs == nil {
		openBlobs = openBlobStore
	}
	blobs, err := openBlobs(cfg.Storage)
	if err != nil {
		logger.Error("open blob store", "error", err)
		return 1
	}

	srv := server.New(cfg.Server, logger)
	srv.AddReadinessCheck("metadata", meta.Ping)
	srv.AddReadinessCheck("blobs", blobs.Ping)

	// T037: optional Prometheus /metrics endpoint.
	var regMetrics *metrics.Registry
	if cfg.Server.MetricsEnabled {
		regMetrics = metrics.New()
		srv.SetMetricsHandler(regMetrics.Handler())
	}

	// T039: asynchronous push webhook dispatcher. Drain queued deliveries on
	// shutdown before deferred meta.Close() runs.
	webhookDispatcher := webhooks.NewDispatcher(meta, webhooks.Options{
		AllowPrivateIPs: cfg.Webhooks.AllowPrivateIPs,
		Timeout:         time.Duration(cfg.Webhooks.Timeout),
		Logger:          logger,
	})
	defer func() {
		drainCtx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.Server.ShutdownTimeout))
		defer cancel()
		if err := webhookDispatcher.Close(drainCtx); err != nil {
			logger.Warn("webhook dispatcher shutdown did not finish draining", "error", err)
		}
	}()

	if err := wireServices(ctx, srv, cfg, meta, blobs, regMetrics, webhookDispatcher, logger); err != nil {
		logger.Error("failed to initialize auth services", "error", err)
		return 1
	}

	// T029: optional periodic blob garbage collection (single-writer assumption).
	// Cancel and wait before deferred meta.Close() runs so the loop never races
	// with store shutdown.
	gcCtx, cancelGC := context.WithCancel(ctx)
	var gcWG sync.WaitGroup
	defer func() {
		cancelGC()
		gcWG.Wait()
	}()
	if interval := time.Duration(cfg.Storage.GCInterval); interval > 0 {
		gcRunner := blobgc.New(meta, blobs)
		if regMetrics != nil {
			gcRunner.SetOnRun(func(outcome string, res blobgc.Result) {
				regMetrics.ObserveBlobGC(outcome, res.DeletedBytes)
			})
		}
		grace := time.Duration(cfg.Storage.GCGrace)
		gcWG.Add(1)
		go func() {
			defer gcWG.Done()
			gcRunner.RunLoop(gcCtx, interval, grace, logger)
		}()
	}

	if err := srv.Run(ctx); err != nil {
		logger.Error("server stopped with error", "error", err)
		return 1
	}
	return 0
}

func (c cli) runMigrate(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("migrate", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")
	if err := flags.Parse(args); err != nil {
		return 2
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: %v\n", err)
		return 1
	}
	openMeta := c.openMeta
	if openMeta == nil {
		openMeta = openMetadataStore
	}
	meta, err := openMeta(ctx, cfg.Storage)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: migrate: %v\n", err)
		return 1
	}
	if err := meta.Close(); err != nil {
		fmt.Fprintf(stderr, "protobay: migrate: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "migrated %s\n", metadataStoreLabel(cfg.Storage))
	return 0
}

// sqlitePath returns storage.sqlite_path, defaulting to <data_dir>/protobay.db.
func sqlitePath(cfg config.Storage) string {
	if cfg.SQLitePath != "" {
		return cfg.SQLitePath
	}
	return filepath.Join(cfg.DataDir, "protobay.db")
}

// blobRoot returns the blob store root, <data_dir>/blobs.
func blobRoot(cfg config.Storage) string {
	return filepath.Join(cfg.DataDir, "blobs")
}

// wireServices bootstraps the admin user when auth.admin_token is set,
// constructs the registry service, and registers ConnectRPC services with the
// auth interceptor and request size limit plus the /api/v1/ JSON API, and the
// Web UI at "/" when webui.enabled.
func wireServices(ctx context.Context, srv *server.Server, cfg config.Config, meta storage.MetadataStore, blobs storage.BlobStore, regMetrics *metrics.Registry, webhookEmitter registry.WebhookEmitter, logger *slog.Logger) error {
	if cfg.Auth.AdminToken != "" {
		if _, err := auth.EnsureAdmin(ctx, meta, cfg.Auth.AdminUsername); err != nil {
			return err
		}
	}

	authn := auth.NewAuthenticator(meta, auth.Config{
		AdminToken:    cfg.Auth.AdminToken,
		AdminUsername: cfg.Auth.AdminUsername,
		Logger:        logger,
	})
	// T025: optional per-user fixed-window write rate limiter.
	var writeThrottle *writethrottle.Throttle
	if cfg.Registry.WriteRateLimit.Requests > 0 {
		wtCfg := writethrottle.Config{
			Requests: cfg.Registry.WriteRateLimit.Requests,
			Window:   time.Duration(cfg.Registry.WriteRateLimit.Window),
		}
		if regMetrics != nil {
			wtCfg.OnReject = regMetrics.IncWriteRateLimited
		}
		writeThrottle = writethrottle.New(wtCfg)
	}
	var extFetcher registry.ExternalFetcher
	if cfg.Registry.Upstreams.Enabled {
		extFetcher = upstream.New(cfg.Registry.Upstreams, meta, blobs, logger)
	}
	reg := registry.New(meta, blobs, registry.Options{
		PublicHost:             cfg.Server.PublicHost,
		AllowAnonymousRead:     cfg.Auth.AllowAnonymousRead,
		ValidateOnUpload:       cfg.Registry.ValidateOnUpload,
		Compiler:               compiler.New(),
		WriteThrottle:          writeThrottle,
		RestrictPublicToAdmins: cfg.Registry.RestrictPublicToAdmins,
		ExternalFetcher:        extFetcher,
		Webhooks:               webhookEmitter,
		Logger:                 logger,
		Quotas: registry.Quotas{
			MaxModulesPerUser:     cfg.Registry.Quotas.MaxModulesPerUser,
			MaxStoredBytesPerUser: cfg.Registry.Quotas.MaxStoredBytesPerUser,
		},
	})
	connectapi.Register(
		srv,
		connectapi.Dependencies{Meta: meta, Registry: reg, Logger: logger, Metrics: regMetrics},
		connect.WithInterceptors(authn.Interceptor()),
		connect.WithReadMaxBytes(int(cfg.Server.MaxRequestBytes)),
	)
	srv.Handle(httpapi.Prefix, httpapi.New(reg, authn, logger))
	// T020: one in-process failed-login throttle shared by the Web UI sign-in
	// form and the device-flow verify page, so a lockout spans both surfaces.
	throttle := loginthrottle.New(loginthrottle.Config{})
	// T018: warn once at startup when the Web UI runs without a stable session key.
	if warn := sessionSecretWarning(cfg.WebUI); warn != "" {
		logger.Warn(warn)
	}
	// T014: embedded Web UI (catch-all "/"; least specific pattern on the mux).
	var (
		ui        *webui.Handler
		dfOptions = deviceflow.Options{
			DisablePasswordLogin: cfg.Auth.DisablePasswordLogin,
		}
	)
	if cfg.WebUI.Enabled {
		ui = webui.New(reg, meta, webui.Options{
			Title:      cfg.WebUI.Title,
			Notice:     cfg.WebUI.Notice,
			FooterNote: cfg.WebUI.FooterNote,
			PublicHost: cfg.Server.PublicHost,
			Logger:     logger,
			// T016: browser sign-in (password or API token) and session cookies.
			Authenticator: authn,
			SessionTTL:    time.Duration(cfg.WebUI.SessionTTL),
			SessionSecret: []byte(cfg.WebUI.SessionSecret),
			SecureCookies: cfg.Server.TLS.CertFile != "",
			Throttle:      throttle,
			// T022: "Sign in with SSO" on /login when auth.oidc is configured.
			OIDC: cfg.Auth.OIDC,
			// T030: "Sign in with <name>" on /login when auth.oauth2 is configured.
			OAuth2: cfg.Auth.OAuth2,
			// T045: OAuth-only login mode.
			DisablePasswordLogin: cfg.Auth.DisablePasswordLogin,
		})
		// T033: reuse the Web UI session and single OAuth2 callback on /oauth2/device/verify.
		dfOptions.SessionAuth = ui.AuthenticateSession
		for _, p := range cfg.Auth.OAuth2 {
			name := p.Name
			if name == "" {
				name = p.ID
			}
			dfOptions.OAuth2Providers = append(dfOptions.OAuth2Providers, deviceflow.OAuth2Link{
				ID:        p.ID,
				Name:      name,
				StartPath: "/login/oauth2/" + url.PathEscape(p.ID) + "/start",
			})
		}
	}
	// T013:
	if cfg.Auth.DeviceFlow.Enabled {
		deviceflow.New(meta, cfg, logger, throttle, dfOptions).Register(srv)
	} else {
		// Reserve /oauth2/ so catch-all Web UI does not intercept disabled device-flow requests with 405.
		srv.Handle(deviceflow.Prefix, http.NotFoundHandler())
	}
	if ui != nil {
		srv.Handle("/", ui)
	}
	return nil
}

// T018: sessionSecretWarning returns the startup warning for a Web UI enabled
// without webui.session_secret, or "" when a secret is configured or the UI is
// disabled. An empty secret makes each process generate a random key at startup.
func sessionSecretWarning(cfg config.WebUI) string {
	if !cfg.Enabled || cfg.SessionSecret != "" {
		return ""
	}
	return "webui.session_secret is not set; web UI sessions use a per-process random key " +
		"(sessions do not survive restarts and are not shared across replicas); " +
		"set webui.session_secret (>= 32 bytes)"
}

// newLogger builds a slog logger from the log configuration.
func newLogger(cfg config.Log, w io.Writer) *slog.Logger {
	level := slog.LevelInfo
	switch cfg.Level {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	opts := &slog.HandlerOptions{Level: level}
	if cfg.Format == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}
