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
	"path/filepath"
	"syscall"

	"github.com/icycodes/protobuf-registry/internal/config"
	"github.com/icycodes/protobuf-registry/internal/server"
	"github.com/icycodes/protobuf-registry/internal/storage/blobfs"
	"github.com/icycodes/protobuf-registry/internal/storage/sqlite"
)

// version is the binary version, overridable at build time with
// -ldflags "-X main.version=<value>".
var version = "dev"

const usage = `Usage: pbsr <command> [flags]

Commands:
  serve    start the registry server
  migrate  apply database migrations
  version  print the version
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run dispatches a subcommand and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "serve":
		return runServe(args[1:], stderr)
	case "migrate":
		return runMigrate(args[1:], stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, version)
		return 0
	default:
		fmt.Fprintf(stderr, "pbsr: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func runServe(args []string, stderr io.Writer) int {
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
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	meta, err := sqlite.Open(ctx, sqlitePath(cfg.Storage))
	if err != nil {
		logger.Error("open metadata store", "error", err)
		return 1
	}
	defer meta.Close()
	blobs, err := blobfs.New(blobRoot(cfg.Storage))
	if err != nil {
		logger.Error("open blob store", "error", err)
		return 1
	}

	srv := server.New(cfg.Server, logger)
	srv.AddReadinessCheck("metadata", meta.Ping)
	srv.AddReadinessCheck("blobs", blobs.Ping)
	if err := srv.Run(ctx); err != nil {
		logger.Error("server stopped with error", "error", err)
		return 1
	}
	return 0
}

func runMigrate(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("migrate", flag.ContinueOnError)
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
	path := sqlitePath(cfg.Storage)
	meta, err := sqlite.Open(context.Background(), path)
	if err != nil {
		fmt.Fprintf(stderr, "pbsr: migrate: %v\n", err)
		return 1
	}
	if err := meta.Close(); err != nil {
		fmt.Fprintf(stderr, "pbsr: migrate: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "migrated %s\n", path)
	return 0
}

// sqlitePath returns storage.sqlite_path, defaulting to <data_dir>/pbsr.db.
func sqlitePath(cfg config.Storage) string {
	if cfg.SQLitePath != "" {
		return cfg.SQLitePath
	}
	return filepath.Join(cfg.DataDir, "pbsr.db")
}

// blobRoot returns the blob store root, <data_dir>/blobs.
func blobRoot(cfg config.Storage) string {
	return filepath.Join(cfg.DataDir, "blobs")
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
