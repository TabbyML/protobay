// Command pbsr is the self-hosted protobuf registry server.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"connectrpc.com/connect"
	"github.com/icycodes/protobuf-registry/internal/auth"
	"github.com/icycodes/protobuf-registry/internal/config"
	"github.com/icycodes/protobuf-registry/internal/connectapi"
	"github.com/icycodes/protobuf-registry/internal/server"
	"github.com/icycodes/protobuf-registry/internal/storage"
)

// version is the binary version, overridable at build time with
// -ldflags "-X main.version=<value>".
var version = "dev"

const usage = `Usage: pbsr <command> [flags]

Commands:
  serve    start the registry server
  user     manage users (user create <name> [--admin])
  token    manage access tokens (token create --user <name> [--note s] [--expires 720h])
  version  print the version
`

// cli holds injectable dependencies for subcommands (e.g., store opening).
type cli struct {
	openMeta func(ctx context.Context, cfg config.Storage) (storage.MetadataStore, error)
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run dispatches a subcommand and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return (cli{}).run(ctx, args, stdout, stderr)
}

func (c cli) run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "serve":
		return c.runServe(ctx, args[1:], stderr)
	case "user":
		return c.runUser(ctx, args[1:], stdout, stderr)
	case "token":
		return c.runToken(ctx, args[1:], stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, version)
		return 0
	default:
		fmt.Fprintf(stderr, "pbsr: unknown command %q\n\n%s", args[0], usage)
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
		fmt.Fprintf(stderr, "pbsr: %v\n", err)
		return 1
	}

	logger := newLogger(cfg.Log, stderr)
	srv := server.New(cfg.Server, logger)

	if c.openMeta != nil {
		meta, err := c.openMeta(ctx, cfg.Storage)
		if err != nil {
			logger.Error("failed to open metadata store", "error", err)
			return 1
		}
		defer meta.Close()

		if err := wireAuthServices(ctx, srv, cfg, meta, logger); err != nil {
			logger.Error("failed to initialize auth services", "error", err)
			return 1
		}
	}

	if err := srv.Run(ctx); err != nil {
		logger.Error("server stopped with error", "error", err)
		return 1
	}
	return 0
}

// wireAuthServices attaches metadata readiness, bootstraps the admin user when
// auth.admin_token is set, and registers ConnectRPC services with the auth
// interceptor and request size limit.
func wireAuthServices(ctx context.Context, srv *server.Server, cfg config.Config, meta storage.MetadataStore, logger *slog.Logger) error {
	srv.AddReadinessCheck("metadata", meta.Ping)

	if cfg.Auth.AdminToken != "" {
		if _, err := auth.EnsureAdmin(ctx, meta, cfg.Auth.AdminUsername); err != nil {
			return err
		}
	}

	authInterceptor := auth.NewInterceptor(meta, auth.Config{
		AdminToken:    cfg.Auth.AdminToken,
		AdminUsername: cfg.Auth.AdminUsername,
		Logger:        logger,
	})
	connectapi.Register(
		srv,
		connectapi.Dependencies{Meta: meta, Logger: logger},
		connect.WithInterceptors(authInterceptor),
		connect.WithReadMaxBytes(int(cfg.Server.MaxRequestBytes)),
	)
	return nil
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
