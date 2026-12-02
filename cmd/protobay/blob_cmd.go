package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/icycodes/protobay/internal/config"
	"github.com/icycodes/protobay/internal/storage"
)

const blobUsage = `Usage:
  protobay blob gc [--dry-run] [--grace <duration>] [--yes] [--config <path>]
`

// defaultBlobGrace is how old an unreferenced blob must be before blob gc
// deletes it. The window keeps blobs uploaded by a commit that has not yet been
// recorded in the metadata store.
const defaultBlobGrace = 24 * time.Hour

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
	grace := flags.Duration("grace", defaultBlobGrace, "only delete unreferenced blobs older than this")
	yes := flags.Bool("yes", false, "delete without an interactive confirmation")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if *grace < 0 {
		fmt.Fprintln(stderr, "protobay: --grace must not be negative")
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

	// List blobs first, then scan references. A blob uploaded after the list is
	// not a candidate at all; a commit recorded after the scan is protected by
	// the grace window.
	all, err := blobs.List(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: list blobs: %v\n", err)
		return 1
	}
	referenced := make(map[string]struct{})
	if err := meta.ScanBlobReferences(ctx, func(digest []byte) error {
		referenced[hex.EncodeToString(digest)] = struct{}{}
		return nil
	}); err != nil {
		fmt.Fprintf(stderr, "protobay: scan blob references: %v\n", err)
		return 1
	}

	plan := planBlobGC(all, referenced, time.Now(), *grace)
	var planBytes int64
	for _, b := range plan {
		planBytes += b.Size
	}
	fmt.Fprintf(stdout, "scanned %d blobs, %d referenced; %d unreferenced older than %s\n",
		len(all), len(referenced), len(plan), *grace)
	for _, b := range plan {
		fmt.Fprintf(stdout, "would delete %s (%d bytes)\n", b.Key, b.Size)
	}

	if *dryRun {
		fmt.Fprintf(stdout, "dry-run: %d blobs (%d bytes) would be deleted\n", len(plan), planBytes)
		return 0
	}
	if len(plan) == 0 {
		fmt.Fprintln(stdout, "nothing to delete")
		return 0
	}

	in := c.stdin
	if in == nil {
		in = os.Stdin
	}
	if !*yes {
		ok, err := confirmBlobGC(stdout, in, len(plan), planBytes)
		if err != nil {
			fmt.Fprintf(stderr, "protobay: read confirmation: %v\n", err)
			return 1
		}
		if !ok {
			fmt.Fprintln(stdout, "aborted")
			return 1
		}
	}

	var deleted int
	var deletedBytes int64
	var failures int
	for _, b := range plan {
		if err := blobs.Delete(ctx, b.Key); err != nil {
			fmt.Fprintf(stderr, "protobay: delete %s: %v\n", b.Key, err)
			failures++
			continue
		}
		deleted++
		deletedBytes += b.Size
	}
	fmt.Fprintf(stdout, "deleted %d blobs (%d bytes); %d errors\n", deleted, deletedBytes, failures)
	if failures > 0 {
		return 1
	}
	return 0
}

// planBlobGC returns the blobs that are not in referenced and whose modification
// time is older than grace.
func planBlobGC(blobs []storage.BlobInfo, referenced map[string]struct{}, now time.Time, grace time.Duration) []storage.BlobInfo {
	cutoff := now.Add(-grace)
	var out []storage.BlobInfo
	for _, b := range blobs {
		if _, ok := referenced[b.Key]; ok {
			continue
		}
		if !b.ModTime.Before(cutoff) {
			continue
		}
		out = append(out, b)
	}
	return out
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
