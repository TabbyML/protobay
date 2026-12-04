package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/TabbyML/protobay/internal/auth"
	"github.com/TabbyML/protobay/internal/blobgc"
	"github.com/TabbyML/protobay/internal/config"
	"github.com/TabbyML/protobay/internal/deviceflow"
	"github.com/TabbyML/protobay/internal/storage"
)

const (
	userUsage = `Usage:
  protobay user create <name> [--admin] [--config <path>]
  protobay user list [--json] [--config <path>]
  protobay user set-password <name> --password-stdin [--config <path>]
  protobay user deactivate <name> [--config <path>]
  protobay user activate <name> [--config <path>]
  protobay user delete <name> --yes [--config <path>]
  protobay user reap --older-than <duration> [--dry-run] [--yes] [--grace <duration>] [--config <path>]
`
	tokenUsage = `Usage:
  protobay token create --user <name> [--note <text>] [--expires <duration>] [--scope read|write] [--owner <owner-name>] [--config <path>]
  protobay token list --user <name> [--config <path>]
  protobay token revoke <token-id> [--user <name>] [--config <path>]
`
)

func (c cli) runUser(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, userUsage)
		return 2
	}
	switch args[0] {
	case "create":
		return c.runUserCreate(ctx, args[1:], stdout, stderr)
	case "list":
		return c.runUserList(ctx, args[1:], stdout, stderr)
	case "set-password":
		return c.runUserSetPassword(ctx, args[1:], stdout, stderr)
	case "deactivate":
		return c.runUserSetDeactivated(ctx, "user deactivate", args[1:], true, stdout, stderr)
	case "activate":
		return c.runUserSetDeactivated(ctx, "user activate", args[1:], false, stdout, stderr)
	case "delete":
		return c.runUserDelete(ctx, args[1:], stdout, stderr)
	case "reap":
		return c.runUserReap(ctx, args[1:], stdout, stderr)
	default:
		fmt.Fprint(stderr, userUsage)
		return 2
	}
}

func (c cli) runUserCreate(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("user create", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")
	admin := flags.Bool("admin", false, "grant admin privileges")

	pos, err := parseFlagsInterspersed(flags, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		fmt.Fprint(stderr, userUsage)
		return 2
	}

	meta, code := c.openMetaForCLI(ctx, *configPath, stderr)
	if meta == nil {
		return code
	}
	defer meta.Close()

	user, err := auth.CreateUser(ctx, meta, pos[0], *admin)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "created user %s (id=%s, admin=%t)\n", user.Username, user.ID, user.Admin)
	return 0
}

func (c cli) runUserSetPassword(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("user set-password", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")
	passwordStdin := flags.Bool("password-stdin", false, "read password from stdin")

	pos, err := parseFlagsInterspersed(flags, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 || !*passwordStdin {
		fmt.Fprint(stderr, userUsage)
		return 2
	}

	in := c.stdin
	if in == nil {
		in = os.Stdin
	}
	raw, err := io.ReadAll(io.LimitReader(in, 4096))
	if err != nil {
		fmt.Fprintf(stderr, "protobay: read password from stdin: %v\n", err)
		return 1
	}
	password := strings.TrimRight(string(raw), "\r\n")
	hash, err := deviceflow.HashPassword(password)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: %v\n", err)
		return 1
	}

	meta, code := c.openMetaForCLI(ctx, *configPath, stderr)
	if meta == nil {
		return code
	}
	defer meta.Close()

	user, err := meta.GetUserByUsername(ctx, pos[0])
	if err != nil {
		fmt.Fprintf(stderr, "protobay: lookup user %q: %v\n", pos[0], err)
		return 1
	}
	if err := meta.SetUserPasswordHash(ctx, user.ID, hash, time.Now().UTC()); err != nil {
		fmt.Fprintf(stderr, "protobay: set password for %q: %v\n", user.Username, err)
		return 1
	}
	if err := meta.DeleteUserWebSessions(ctx, user.ID); err != nil {
		fmt.Fprintf(stderr, "protobay: revoke sessions for %q: %v\n", user.Username, err)
		return 1
	}
	fmt.Fprintf(stdout, "updated password for user %s\n", user.Username)
	return 0
}

type userListJSON struct {
	ID          string    `json:"id"`
	Username    string    `json:"username"`
	Admin       bool      `json:"admin"`
	Deactivated bool      `json:"deactivated"`
	CreateTime  time.Time `json:"create_time"`
	UpdateTime  time.Time `json:"update_time"`
}

func (c cli) runUserList(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("user list", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")
	asJSON := flags.Bool("json", false, "output users as JSON")

	pos, err := parseFlagsInterspersed(flags, args)
	if err != nil {
		return 2
	}
	if len(pos) != 0 {
		fmt.Fprint(stderr, userUsage)
		return 2
	}

	meta, code := c.openMetaForCLI(ctx, *configPath, stderr)
	if meta == nil {
		return code
	}
	defer meta.Close()

	users, err := meta.ListUsers(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: list users: %v\n", err)
		return 1
	}

	if *asJSON {
		out := make([]userListJSON, 0, len(users))
		for _, u := range users {
			out = append(out, userListJSON{
				ID:          u.ID,
				Username:    u.Username,
				Admin:       u.Admin,
				Deactivated: u.Deactivated,
				CreateTime:  u.CreateTime.UTC(),
				UpdateTime:  u.UpdateTime.UTC(),
			})
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			fmt.Fprintf(stderr, "protobay: encode users json: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintln(stdout, "USERNAME\tID\tADMIN\tDEACTIVATED\tCREATED\tUPDATED")
	for _, u := range users {
		fmt.Fprintf(stdout, "%s\t%s\t%t\t%t\t%s\t%s\n",
			u.Username,
			u.ID,
			u.Admin,
			u.Deactivated,
			u.CreateTime.UTC().Format(time.RFC3339),
			u.UpdateTime.UTC().Format(time.RFC3339),
		)
	}
	return 0
}

func (c cli) runUserSetDeactivated(ctx context.Context, cmdName string, args []string, deactivated bool, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet(cmdName, flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")

	pos, err := parseFlagsInterspersed(flags, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		fmt.Fprint(stderr, userUsage)
		return 2
	}

	meta, code := c.openMetaForCLI(ctx, *configPath, stderr)
	if meta == nil {
		return code
	}
	defer meta.Close()

	user, err := meta.GetUserByUsername(ctx, pos[0])
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			fmt.Fprintf(stderr, "protobay: user %q not found\n", pos[0])
		} else {
			fmt.Fprintf(stderr, "protobay: lookup user %q: %v\n", pos[0], err)
		}
		return 1
	}

	user.Deactivated = deactivated
	user.UpdateTime = time.Now().UTC()
	if err := meta.UpdateUser(ctx, user); err != nil {
		fmt.Fprintf(stderr, "protobay: update user %q: %v\n", user.Username, err)
		return 1
	}
	if deactivated {
		fmt.Fprintf(stdout, "deactivated user %s\n", user.Username)
	} else {
		fmt.Fprintf(stdout, "activated user %s\n", user.Username)
	}
	return 0
}

func (c cli) runUserDelete(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("user delete", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")
	yes := flags.Bool("yes", false, "confirm deletion of the user and their owned data")

	pos, err := parseFlagsInterspersed(flags, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		fmt.Fprint(stderr, userUsage)
		return 2
	}
	if !*yes {
		fmt.Fprintf(stderr, "protobay: refusing to delete user %q without --yes (pass --yes to confirm deletion)\n", pos[0])
		return 2
	}

	meta, code := c.openMetaForCLI(ctx, *configPath, stderr)
	if meta == nil {
		return code
	}
	defer meta.Close()

	user, err := meta.GetUserByUsername(ctx, pos[0])
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			fmt.Fprintf(stderr, "protobay: user %q not found\n", pos[0])
		} else {
			fmt.Fprintf(stderr, "protobay: lookup user %q: %v\n", pos[0], err)
		}
		return 1
	}

	if err := meta.DeleteUser(ctx, user.ID); err != nil {
		switch {
		case errors.Is(err, storage.ErrNotFound):
			fmt.Fprintf(stderr, "protobay: user %q not found\n", pos[0])
		case errors.Is(err, storage.ErrInUse):
			fmt.Fprintf(stderr, "protobay: cannot delete user %q: commits in another owner's module depend on this user's modules\n", user.Username)
		default:
			fmt.Fprintf(stderr, "protobay: delete user %q: %v\n", user.Username, err)
		}
		return 1
	}
	fmt.Fprintf(stdout, "deleted user %s (id=%s)\n", user.Username, user.ID)
	return 0
}

// runUserReap finds non-admin users whose most recent activity is older than
// --older-than, deletes them transactionally (skipping users whose commits are
// depended on by another owner), and chains into blob GC to reclaim orphaned blobs.
func (c cli) runUserReap(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("user reap", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")
	olderThanStr := flags.String("older-than", "", "reap non-admin users inactive for longer than this duration (e.g. 720h, 30d)")
	dryRun := flags.Bool("dry-run", false, "list inactive users without deleting anything")
	yes := flags.Bool("yes", false, "confirm deletion of inactive users and their owned data")
	grace := flags.Duration("grace", blobgc.DefaultGrace, "only delete unreferenced blobs older than this during post-reap GC")

	pos, err := parseFlagsInterspersed(flags, args)
	if err != nil {
		return 2
	}
	if len(pos) != 0 {
		fmt.Fprint(stderr, userUsage)
		return 2
	}
	if *olderThanStr == "" {
		fmt.Fprintln(stderr, "protobay: --older-than is required")
		return 2
	}
	olderThan, err := parseAgeDuration(*olderThanStr)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: invalid --older-than duration %q: %v\n", *olderThanStr, err)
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
	if !*dryRun && !*yes {
		fmt.Fprintln(stderr, "protobay: refusing to reap users without --yes (pass --yes to confirm deletion, or --dry-run to preview)")
		return 2
	}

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

	var blobs storage.BlobStore
	if !*dryRun {
		openBlobs := c.openBlobs
		if openBlobs == nil {
			openBlobs = openBlobStore
		}
		blobs, err = openBlobs(cfg.Storage)
		if err != nil {
			fmt.Fprintf(stderr, "protobay: open blob store: %v\n", err)
			return 1
		}
	}

	cutoff := time.Now().UTC().Add(-olderThan)
	inactive, err := meta.ListInactiveUsers(ctx, cutoff)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: list inactive users: %v\n", err)
		return 1
	}

	if *dryRun {
		var totalModules, totalTokens int
		fmt.Fprintln(stdout, "USERNAME\tID\tLAST_ACTIVITY\tMODULES\tTOKENS")
		for _, u := range inactive {
			totalModules += u.ModuleCount
			totalTokens += u.TokenCount
			fmt.Fprintf(stdout, "%s\t%s\t%s\t%d\t%d\n",
				u.Username,
				u.ID,
				u.LastActivity.UTC().Format(time.RFC3339),
				u.ModuleCount,
				u.TokenCount,
			)
		}
		fmt.Fprintf(stdout, "dry-run: %d inactive users (%d modules, %d tokens) older than %s (cutoff %s) would be reaped\n",
			len(inactive), totalModules, totalTokens, *olderThanStr, cutoff.Format(time.RFC3339))
		return 0
	}

	var reaped, skipped, failed int
	for _, u := range inactive {
		if err := meta.DeleteUser(ctx, u.ID); err != nil {
			switch {
			case errors.Is(err, storage.ErrInUse):
				skipped++
				fmt.Fprintf(stderr, "protobay: skipped user %s (id=%s): commits in another owner's module depend on this user's modules\n", u.Username, u.ID)
			case errors.Is(err, storage.ErrNotFound):
				skipped++
				fmt.Fprintf(stderr, "protobay: skipped user %s (id=%s): user no longer exists\n", u.Username, u.ID)
			default:
				failed++
				fmt.Fprintf(stderr, "protobay: delete user %s (id=%s): %v\n", u.Username, u.ID, err)
			}
			continue
		}
		reaped++
		fmt.Fprintf(stdout, "reaped user %s (id=%s, last_activity=%s, modules=%d, tokens=%d)\n",
			u.Username, u.ID, u.LastActivity.UTC().Format(time.RFC3339), u.ModuleCount, u.TokenCount)
	}

	gcRes, gcErr := blobgc.New(meta, blobs).RunOnce(ctx, effectiveGrace)
	if gcErr != nil {
		fmt.Fprintf(stderr, "protobay: blob gc: %v\n", gcErr)
	}
	for _, de := range gcRes.Errors {
		fmt.Fprintf(stderr, "protobay: delete blob %s: %v\n", de.Key, de.Err)
	}
	fmt.Fprintf(stdout, "summary: reaped %d users, skipped %d users; reclaimed %d blobs (%d bytes)\n",
		reaped, skipped, gcRes.Deleted, gcRes.DeletedBytes)
	if failed > 0 || gcErr != nil || len(gcRes.Errors) > 0 {
		return 1
	}
	return 0
}

// parseAgeDuration parses a positive duration string for --older-than.
// It accepts standard Go durations (e.g. "720h", "30m") as well as a leading
// day component such as "30d" or "7d12h" (1d = 24h).
func parseAgeDuration(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("empty duration")
	}
	if d, err := time.ParseDuration(s); err == nil {
		if d <= 0 {
			return 0, errors.New("must be positive")
		}
		return d, nil
	}
	if idx := strings.IndexByte(s, 'd'); idx > 0 {
		days, err := strconv.ParseInt(s[:idx], 10, 64)
		if err != nil || days <= 0 {
			return 0, errors.New("must be a positive duration")
		}
		const maxDays = math.MaxInt64 / int64(24*time.Hour)
		if days > maxDays {
			return 0, errors.New("duration overflows")
		}
		total := time.Duration(days) * 24 * time.Hour
		rest := s[idx+1:]
		if rest != "" {
			if strings.HasPrefix(rest, "+") || strings.HasPrefix(rest, "-") {
				return 0, errors.New("invalid duration")
			}
			rem, err := time.ParseDuration(rest)
			if err != nil || rem < 0 {
				return 0, errors.New("invalid duration")
			}
			if total > math.MaxInt64-rem {
				return 0, errors.New("duration overflows")
			}
			total += rem
		}
		return total, nil
	}
	return 0, errors.New("invalid duration")
}

func (c cli) runToken(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, tokenUsage)
		return 2
	}
	switch args[0] {
	case "create":
		return c.runTokenCreate(ctx, args[1:], stdout, stderr)
	case "list":
		return c.runTokenList(ctx, args[1:], stdout, stderr)
	case "revoke":
		return c.runTokenRevoke(ctx, args[1:], stdout, stderr)
	default:
		fmt.Fprint(stderr, tokenUsage)
		return 2
	}
}

func (c cli) runTokenCreate(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("token create", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")
	username := flags.String("user", "", "username to mint a token for")
	note := flags.String("note", "", "optional token description")
	expiresStr := flags.String("expires", "", "optional lifetime duration (e.g. 720h)")
	scopeStr := flags.String("scope", storage.TokenScopeWrite, "token scope: read or write")
	ownerName := flags.String("owner", "", "optional owner name to restrict token access to")

	pos, err := parseFlagsInterspersed(flags, args)
	if err != nil {
		return 2
	}
	if len(pos) != 0 || *username == "" {
		fmt.Fprint(stderr, tokenUsage)
		return 2
	}

	scope, err := auth.ValidateTokenScope(*scopeStr)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: invalid --scope %q (must be \"read\" or \"write\")\n", *scopeStr)
		return 2
	}

	var expiresIn time.Duration
	if *expiresStr != "" {
		expiresIn, err = time.ParseDuration(*expiresStr)
		if err != nil || expiresIn <= 0 {
			fmt.Fprintf(stderr, "protobay: invalid --expires duration %q\n", *expiresStr)
			return 2
		}
	}

	meta, code := c.openMetaForCLI(ctx, *configPath, stderr)
	if meta == nil {
		return code
	}
	defer meta.Close()

	var ownerID string
	if trimmedOwner := strings.TrimSpace(*ownerName); trimmedOwner != "" {
		owner, err := meta.GetOwnerByName(ctx, trimmedOwner)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				fmt.Fprintf(stderr, "protobay: owner %q not found\n", trimmedOwner)
			} else {
				fmt.Fprintf(stderr, "protobay: lookup owner %q: %v\n", trimmedOwner, err)
			}
			return 1
		}
		ownerID = owner.ID
	}

	plaintext, _, err := auth.CreateTokenWithOptions(ctx, meta, *username, auth.TokenOptions{
		Note:      *note,
		ExpiresIn: expiresIn,
		Scope:     scope,
		OwnerID:   ownerID,
		Actor:     "cli",
		Logger:    slog.New(slog.DiscardHandler),
	})
	if err != nil {
		fmt.Fprintf(stderr, "protobay: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, plaintext)
	return 0
}

func (c cli) runTokenList(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("token list", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")
	username := flags.String("user", "", "username whose tokens to list")

	pos, err := parseFlagsInterspersed(flags, args)
	if err != nil {
		return 2
	}
	if len(pos) != 0 || *username == "" {
		fmt.Fprint(stderr, tokenUsage)
		return 2
	}

	meta, code := c.openMetaForCLI(ctx, *configPath, stderr)
	if meta == nil {
		return code
	}
	defer meta.Close()

	user, err := meta.GetUserByUsername(ctx, *username)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: lookup user %q: %v\n", *username, err)
		return 1
	}
	tokens, err := meta.ListTokensForUser(ctx, user.ID)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: list tokens for %q: %v\n", user.Username, err)
		return 1
	}

	ownerNames := make(map[string]string)
	fmt.Fprintln(stdout, "ID\tNOTE\tSCOPE\tCREATED\tEXPIRES\tLAST_USED")
	for _, tok := range tokens {
		note := tok.Note
		if note == "" {
			note = "-"
		}
		scope := tok.Scope
		if scope == "" {
			scope = storage.TokenScopeWrite
		}
		if tok.OwnerID != "" {
			ownerLabel, ok := ownerNames[tok.OwnerID]
			if !ok {
				o, err := meta.GetOwnerByID(ctx, tok.OwnerID)
				if err == nil {
					ownerLabel = o.Name
				} else if errors.Is(err, storage.ErrNotFound) {
					ownerLabel = tok.OwnerID
				} else {
					fmt.Fprintf(stderr, "protobay: lookup owner %q: %v\n", tok.OwnerID, err)
					return 1
				}
				ownerNames[tok.OwnerID] = ownerLabel
			}
			scope = fmt.Sprintf("%s (%s)", scope, ownerLabel)
		}
		expires := "never"
		if tok.ExpireTime != nil {
			expires = tok.ExpireTime.UTC().Format(time.RFC3339)
		}
		lastUsed := "never"
		if tok.LastUsedTime != nil {
			lastUsed = tok.LastUsedTime.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\t%s\t%s\n",
			tok.ID,
			note,
			scope,
			tok.CreateTime.UTC().Format(time.RFC3339),
			expires,
			lastUsed,
		)
	}
	return 0
}

func (c cli) runTokenRevoke(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("token revoke", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")
	username := flags.String("user", "", "optional username to verify token ownership")

	pos, err := parseFlagsInterspersed(flags, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		fmt.Fprint(stderr, tokenUsage)
		return 2
	}
	tokenID := pos[0]

	meta, code := c.openMetaForCLI(ctx, *configPath, stderr)
	if meta == nil {
		return code
	}
	defer meta.Close()

	tok, err := meta.GetTokenByID(ctx, tokenID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			fmt.Fprintf(stderr, "protobay: token %q not found\n", tokenID)
		} else {
			fmt.Fprintf(stderr, "protobay: lookup token %q: %v\n", tokenID, err)
		}
		return 1
	}
	if *username != "" {
		user, err := meta.GetUserByUsername(ctx, *username)
		if err != nil {
			fmt.Fprintf(stderr, "protobay: lookup user %q: %v\n", *username, err)
			return 1
		}
		if tok.UserID != user.ID {
			fmt.Fprintf(stderr, "protobay: token %q does not belong to user %q\n", tokenID, user.Username)
			return 1
		}
	}
	if err := auth.RevokeToken(ctx, meta, tok.ID, auth.RevokeTokenOptions{
		Actor:  "cli",
		Logger: slog.New(slog.DiscardHandler),
	}); err != nil {
		fmt.Fprintf(stderr, "protobay: revoke token %q: %v\n", tokenID, err)
		return 1
	}
	fmt.Fprintf(stdout, "revoked token %s\n", tok.ID)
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
