package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/icycodes/protobay/internal/config"
	"github.com/icycodes/protobay/internal/httpapi"
	"github.com/icycodes/protobay/internal/registry"
	"github.com/icycodes/protobay/internal/storage"
)

const orgUsage = `Usage:
  protobay org create <name> [--owner <username>] [--description <text>] [--config <path>]
  protobay org member add <org> <username> [--role viewer|member|owner] [--config <path>]
  protobay org member remove <org> <username> [--config <path>]
  protobay org member list <org> [--config <path>]
`

func (c cli) runOrg(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, orgUsage)
		return 2
	}
	switch args[0] {
	case "create":
		return c.runOrgCreate(ctx, args[1:], stdout, stderr)
	case "member":
		if len(args) < 2 {
			fmt.Fprint(stderr, orgUsage)
			return 2
		}
		switch args[1] {
		case "add":
			return c.runOrgMemberAdd(ctx, args[2:], stdout, stderr)
		case "remove":
			return c.runOrgMemberRemove(ctx, args[2:], stdout, stderr)
		case "list":
			return c.runOrgMemberList(ctx, args[2:], stdout, stderr)
		}
	}
	fmt.Fprint(stderr, orgUsage)
	return 2
}

// openMetaForCLI loads the config and opens the metadata store for a
// DB-direct subcommand. On failure it reports the error and returns exit code 1.
func (c cli) openMetaForCLI(ctx context.Context, configPath string, stderr io.Writer) (storage.MetadataStore, int) {
	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: %v\n", err)
		return nil, 1
	}
	if c.openMeta == nil {
		fmt.Fprintln(stderr, "protobay: metadata store backend is not configured")
		return nil, 1
	}
	meta, err := c.openMeta(ctx, cfg.Storage)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: open metadata store: %v\n", err)
		return nil, 1
	}
	return meta, 0
}

func (c cli) runOrgCreate(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("org create", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")
	owner := flags.String("owner", "", "username to add as the organization's owner")
	description := flags.String("description", "", "organization description")
	pos, err := parseFlagsInterspersed(flags, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		fmt.Fprint(stderr, orgUsage)
		return 2
	}

	meta, code := c.openMetaForCLI(ctx, *configPath, stderr)
	if meta == nil {
		return code
	}
	defer meta.Close()

	org, err := registry.AdminCreateOrganization(ctx, meta, pos[0], *description, *owner)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: %v\n", err)
		return 1
	}
	if *owner != "" {
		fmt.Fprintf(stdout, "created organization %s (id=%s, owner=%s)\n", org.Name, org.ID, *owner)
	} else {
		fmt.Fprintf(stdout, "created organization %s (id=%s)\n", org.Name, org.ID)
	}
	return 0
}

func (c cli) runOrgMemberAdd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("org member add", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")
	roleStr := flags.String("role", "member", "membership role: viewer, member, or owner")
	pos, err := parseFlagsInterspersed(flags, args)
	if err != nil {
		return 2
	}
	if len(pos) != 2 {
		fmt.Fprint(stderr, orgUsage)
		return 2
	}
	role, ok := httpapi.ParseRole(*roleStr)
	if !ok {
		fmt.Fprintf(stderr, "protobay: invalid --role %q: must be viewer, member, or owner\n", *roleStr)
		return 2
	}

	meta, code := c.openMetaForCLI(ctx, *configPath, stderr)
	if meta == nil {
		return code
	}
	defer meta.Close()

	m, err := registry.AdminPutOrgMember(ctx, meta, pos[0], pos[1], role)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "%s is now %s of %s\n", m.Username, httpapi.RoleName(m.Role), pos[0])
	return 0
}

func (c cli) runOrgMemberRemove(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("org member remove", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")
	pos, err := parseFlagsInterspersed(flags, args)
	if err != nil {
		return 2
	}
	if len(pos) != 2 {
		fmt.Fprint(stderr, orgUsage)
		return 2
	}

	meta, code := c.openMetaForCLI(ctx, *configPath, stderr)
	if meta == nil {
		return code
	}
	defer meta.Close()

	if err := registry.AdminRemoveOrgMember(ctx, meta, pos[0], pos[1]); err != nil {
		fmt.Fprintf(stderr, "protobay: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "removed %s from %s\n", pos[1], pos[0])
	return 0
}

func (c cli) runOrgMemberList(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("org member list", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")
	pos, err := parseFlagsInterspersed(flags, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		fmt.Fprint(stderr, orgUsage)
		return 2
	}

	meta, code := c.openMetaForCLI(ctx, *configPath, stderr)
	if meta == nil {
		return code
	}
	defer meta.Close()

	members, err := registry.AdminListOrgMembers(ctx, meta, pos[0])
	if err != nil {
		fmt.Fprintf(stderr, "protobay: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "USERNAME\tROLE\tADDED")
	for _, m := range members {
		fmt.Fprintf(stdout, "%s\t%s\t%s\n", m.Username, httpapi.RoleName(m.Role), m.CreateTime.UTC().Format(time.RFC3339))
	}
	return 0
}
