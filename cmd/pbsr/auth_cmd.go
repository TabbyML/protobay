package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/icycodes/protobuf-registry/internal/auth"
	"github.com/icycodes/protobuf-registry/internal/config"
)

const (
	userUsage  = "Usage: pbsr user create <name> [--admin] [--config <path>]\n"
	tokenUsage = "Usage: pbsr token create --user <name> [--note <text>] [--expires <duration>] [--config <path>]\n"
)

func (c cli) runUser(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "create" {
		fmt.Fprint(stderr, userUsage)
		return 2
	}

	flags := flag.NewFlagSet("user create", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")
	admin := flags.Bool("admin", false, "grant admin privileges")

	pos, err := parseFlagsInterspersed(flags, args[1:])
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		fmt.Fprint(stderr, userUsage)
		return 2
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "pbsr: %v\n", err)
		return 1
	}
	if c.openMeta == nil {
		fmt.Fprintln(stderr, "pbsr: metadata store backend is not configured")
		return 1
	}
	meta, err := c.openMeta(ctx, cfg.Storage)
	if err != nil {
		fmt.Fprintf(stderr, "pbsr: open metadata store: %v\n", err)
		return 1
	}
	defer meta.Close()

	user, err := auth.CreateUser(ctx, meta, pos[0], *admin)
	if err != nil {
		fmt.Fprintf(stderr, "pbsr: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "created user %s (id=%s, admin=%t)\n", user.Username, user.ID, user.Admin)
	return 0
}

func (c cli) runToken(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "create" {
		fmt.Fprint(stderr, tokenUsage)
		return 2
	}

	flags := flag.NewFlagSet("token create", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")
	username := flags.String("user", "", "username to mint a token for")
	note := flags.String("note", "", "optional token description")
	expiresStr := flags.String("expires", "", "optional lifetime duration (e.g. 720h)")

	pos, err := parseFlagsInterspersed(flags, args[1:])
	if err != nil {
		return 2
	}
	if len(pos) != 0 || *username == "" {
		fmt.Fprint(stderr, tokenUsage)
		return 2
	}

	var expiresIn time.Duration
	if *expiresStr != "" {
		expiresIn, err = time.ParseDuration(*expiresStr)
		if err != nil || expiresIn <= 0 {
			fmt.Fprintf(stderr, "pbsr: invalid --expires duration %q\n", *expiresStr)
			return 2
		}
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "pbsr: %v\n", err)
		return 1
	}
	if c.openMeta == nil {
		fmt.Fprintln(stderr, "pbsr: metadata store backend is not configured")
		return 1
	}
	meta, err := c.openMeta(ctx, cfg.Storage)
	if err != nil {
		fmt.Fprintf(stderr, "pbsr: open metadata store: %v\n", err)
		return 1
	}
	defer meta.Close()

	plaintext, _, err := auth.CreateToken(ctx, meta, *username, *note, expiresIn)
	if err != nil {
		fmt.Fprintf(stderr, "pbsr: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, plaintext)
	return 0
}

// parseFlagsInterspersed parses flags even when interleaved with positional
// arguments (for example: "user create alice --admin").
func parseFlagsInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for len(args) > 0 {
		if args[0] == "--" {
			pos = append(pos, args[1:]...)
			break
		}
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rem := fs.Args()
		if len(rem) == 0 {
			break
		}
		consumed := len(args) - len(rem)
		if consumed > 0 && args[consumed-1] == "--" {
			pos = append(pos, rem...)
			break
		}
		pos = append(pos, rem[0])
		args = rem[1:]
	}
	return pos, nil
}
