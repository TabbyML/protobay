package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/icycodes/protobay/internal/auth"
	"github.com/icycodes/protobay/internal/deviceflow"
	"github.com/icycodes/protobay/internal/storage"
)

const (
	userUsage = `Usage:
  protobay user create <name> [--admin] [--config <path>]
  protobay user list [--json] [--config <path>]
  protobay user set-password <name> --password-stdin [--config <path>]
  protobay user deactivate <name> [--config <path>]
  protobay user activate <name> [--config <path>]
  protobay user delete <name> --yes [--config <path>]
`
	tokenUsage = `Usage:
  protobay token create --user <name> [--note <text>] [--expires <duration>] [--config <path>]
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

	pos, err := parseFlagsInterspersed(flags, args)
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
			fmt.Fprintf(stderr, "protobay: invalid --expires duration %q\n", *expiresStr)
			return 2
		}
	}

	meta, code := c.openMetaForCLI(ctx, *configPath, stderr)
	if meta == nil {
		return code
	}
	defer meta.Close()

	plaintext, _, err := auth.CreateToken(ctx, meta, *username, *note, expiresIn)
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

	fmt.Fprintln(stdout, "ID\tNOTE\tCREATED\tEXPIRES\tLAST_USED")
	for _, tok := range tokens {
		note := tok.Note
		if note == "" {
			note = "-"
		}
		expires := "never"
		if tok.ExpireTime != nil {
			expires = tok.ExpireTime.UTC().Format(time.RFC3339)
		}
		lastUsed := "never"
		if tok.LastUsedTime != nil {
			lastUsed = tok.LastUsedTime.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\t%s\n",
			tok.ID,
			note,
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
	if err := meta.DeleteToken(ctx, tok.ID); err != nil {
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
