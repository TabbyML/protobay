package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/icycodes/protobay/internal/blobgc"
	"github.com/icycodes/protobay/internal/config"
)

const blobUsage = `Usage:
  protobay blob gc [--dry-run] [--grace <duration>] [--yes] [--config <path>]
`

func (c cli) runBlob(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, blobUsage)
		return 2
	}
	switch args[0] {
	case "gc":
		return c.runBlobGC(ctx, args[1:], stdout, stderr)
	default:
		fmt.Fprint(stderr, blobUsage)
		return 2
	}
}

// runBlobGC deletes content-addressed blobs that no commit references and that
// are older than the grace window.
func (c cli) runBlobGC(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("blob gc", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")
	dryRun := flags.Bool("dry-run", false, "report unreferenced blobs without deleting them")
	grace := flags.Duration("grace", blobgc.DefaultGrace, "only delete unreferenced blobs older than this")
	yes := flags.Bool("yes", false, "delete without an interactive confirmation")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *grace < 0 {
		fmt.Fprintln(stderr, "protobay: --grace must not be negative")
		return 2
	}
	graceSet := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "grace" {
			graceSet = true
		}
	})

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: %v\n", err)
		return 1
	}
	effectiveGrace := time.Duration(cfg.Storage.GCGrace)
	if graceSet {
		effectiveGrace = *grace
	}

	openMeta := c.openMeta
	if openMeta == nil {
		openMeta = openMetadataStore
	}
	meta, err := openMeta(ctx, cfg.Storage)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: open metadata store: %v\n", err)
		return 1
	}
	defer meta.Close()

	openBlobs := c.openBlobs
	if openBlobs == nil {
		openBlobs = openBlobStore
	}
	blobs, err := openBlobs(cfg.Storage)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: open blob store: %v\n", err)
		return 1
	}

	runner := blobgc.New(meta, blobs)
	plan, err := runner.Plan(ctx, effectiveGrace)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "scanned %d blobs, %d referenced; %d unreferenced older than %s\n",
		plan.Scanned, plan.Referenced, len(plan.Candidates), effectiveGrace)
	for _, b := range plan.Candidates {
		fmt.Fprintf(stdout, "would delete %s (%d bytes)\n", b.Key, b.Size)
	}

	if *dryRun {
		fmt.Fprintf(stdout, "dry-run: %d blobs (%d bytes) would be deleted\n", len(plan.Candidates), plan.Bytes)
		return 0
	}
	if len(plan.Candidates) == 0 {
		fmt.Fprintln(stdout, "nothing to delete")
		return 0
	}

	in := c.stdin
	if in == nil {
		in = os.Stdin
	}
	if !*yes {
		ok, err := confirmBlobGC(stdout, in, len(plan.Candidates), plan.Bytes)
		if err != nil {
			fmt.Fprintf(stderr, "protobay: read confirmation: %v\n", err)
			return 1
		}
		if !ok {
			fmt.Fprintln(stdout, "aborted")
			return 1
		}
	}

	res := runner.Delete(ctx, plan)
	for _, de := range res.Errors {
		fmt.Fprintf(stderr, "protobay: delete %s: %v\n", de.Key, de.Err)
	}
	fmt.Fprintf(stdout, "deleted %d blobs (%d bytes); %d errors\n", res.Deleted, res.DeletedBytes, len(res.Errors))
	if len(res.Errors) > 0 {
		return 1
	}
	return 0
}

// confirmBlobGC prompts on out and reads one line from in, accepting only
// "y" or "yes" (case-insensitive).
func confirmBlobGC(out io.Writer, in io.Reader, count int, bytes int64) (bool, error) {
	fmt.Fprintf(out, "delete %d blobs (%d bytes)? [y/N] ", count, bytes)
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && err != io.EOF {
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	}
	return false, nil
}
