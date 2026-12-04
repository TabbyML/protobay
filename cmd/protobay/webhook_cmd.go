package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/TabbyML/protobay/internal/storage"
	"github.com/TabbyML/protobay/internal/webhooks"
)

const webhookUsage = `Usage:
  protobay webhook create --owner <owner> [--module <module>] --url <url> [--secret <secret>] [--events commit.pushed,label.updated] [--config <path>]
  protobay webhook list --owner <owner> [--module <module>] [--config <path>]
  protobay webhook delete <id> [--config <path>]
`

func (c cli) runWebhook(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, webhookUsage)
		return 2
	}
	switch args[0] {
	case "create":
		return c.runWebhookCreate(ctx, args[1:], stdout, stderr)
	case "list":
		return c.runWebhookList(ctx, args[1:], stdout, stderr)
	case "delete":
		return c.runWebhookDelete(ctx, args[1:], stdout, stderr)
	default:
		fmt.Fprint(stderr, webhookUsage)
		return 2
	}
}

func (c cli) runWebhookCreate(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("webhook create", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")
	ownerName := flags.String("owner", "", "owner (username or organization) for the webhook")
	moduleName := flags.String("module", "", "optional module name under --owner (empty = all modules)")
	rawURL := flags.String("url", "", "destination http(s) URL")
	secret := flags.String("secret", "", "optional HMAC-SHA256 signing secret")
	rawEvents := flags.String("events", webhooks.DefaultEvents, "comma-separated events (commit.pushed,label.updated)")

	pos, err := parseFlagsInterspersed(flags, args)
	if err != nil {
		return 2
	}
	if len(pos) != 0 || strings.TrimSpace(*ownerName) == "" || strings.TrimSpace(*rawURL) == "" {
		fmt.Fprint(stderr, webhookUsage)
		return 2
	}
	if err := webhooks.ValidateURL(*rawURL); err != nil {
		fmt.Fprintf(stderr, "protobay: %v\n", err)
		return 2
	}
	events, err := webhooks.NormalizeEvents(*rawEvents)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: %v\n", err)
		return 2
	}

	meta, code := c.openMetaForCLI(ctx, *configPath, stderr)
	if meta == nil {
		return code
	}
	defer meta.Close()

	owner, err := meta.GetOwnerByName(ctx, strings.TrimSpace(*ownerName))
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			fmt.Fprintf(stderr, "protobay: owner %q not found\n", *ownerName)
		} else {
			fmt.Fprintf(stderr, "protobay: lookup owner %q: %v\n", *ownerName, err)
		}
		return 1
	}

	var (
		moduleID    string
		resolvedMod string
	)
	if modName := strings.TrimSpace(*moduleName); modName != "" {
		m, err := meta.GetModuleByName(ctx, owner.ID, modName)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				fmt.Fprintf(stderr, "protobay: module %s/%s not found\n", owner.Name, modName)
			} else {
				fmt.Fprintf(stderr, "protobay: lookup module %s/%s: %v\n", owner.Name, modName, err)
			}
			return 1
		}
		moduleID = m.ID
		resolvedMod = m.Name
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	w := storage.Webhook{
		ID:        storage.NewID(),
		OwnerID:   owner.ID,
		ModuleID:  moduleID,
		URL:       *rawURL,
		Secret:    *secret,
		Events:    events,
		Active:    true,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := meta.CreateWebhook(ctx, w); err != nil {
		fmt.Fprintf(stderr, "protobay: create webhook: %v\n", err)
		return 1
	}

	if resolvedMod != "" {
		fmt.Fprintf(stdout, "created webhook %s (owner=%s, module=%s, events=%s, url=%s)\n",
			w.ID, owner.Name, resolvedMod, w.Events, w.URL)
	} else {
		fmt.Fprintf(stdout, "created webhook %s (owner=%s, events=%s, url=%s)\n",
			w.ID, owner.Name, w.Events, w.URL)
	}
	return 0
}

func (c cli) runWebhookList(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("webhook list", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")
	ownerName := flags.String("owner", "", "owner (username or organization) whose webhooks to list")
	moduleName := flags.String("module", "", "optional module name under --owner to filter by")

	pos, err := parseFlagsInterspersed(flags, args)
	if err != nil {
		return 2
	}
	if len(pos) != 0 || strings.TrimSpace(*ownerName) == "" {
		fmt.Fprint(stderr, webhookUsage)
		return 2
	}

	meta, code := c.openMetaForCLI(ctx, *configPath, stderr)
	if meta == nil {
		return code
	}
	defer meta.Close()

	owner, err := meta.GetOwnerByName(ctx, strings.TrimSpace(*ownerName))
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			fmt.Fprintf(stderr, "protobay: owner %q not found\n", *ownerName)
		} else {
			fmt.Fprintf(stderr, "protobay: lookup owner %q: %v\n", *ownerName, err)
		}
		return 1
	}

	var moduleID string
	moduleNames := make(map[string]string)
	if modName := strings.TrimSpace(*moduleName); modName != "" {
		m, err := meta.GetModuleByName(ctx, owner.ID, modName)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				fmt.Fprintf(stderr, "protobay: module %s/%s not found\n", owner.Name, modName)
			} else {
				fmt.Fprintf(stderr, "protobay: lookup module %s/%s: %v\n", owner.Name, modName, err)
			}
			return 1
		}
		moduleID = m.ID
		moduleNames[m.ID] = m.Name
	}

	hooks, err := meta.ListWebhooks(ctx, owner.ID, moduleID)
	if err != nil {
		fmt.Fprintf(stderr, "protobay: list webhooks: %v\n", err)
		return 1
	}

	fmt.Fprintln(stdout, "ID\tMODULE\tEVENTS\tACTIVE\tURL\tCREATED")
	for _, w := range hooks {
		modLabel := "-"
		if w.ModuleID != "" {
			if name, ok := moduleNames[w.ModuleID]; ok {
				modLabel = name
			} else if m, err := meta.GetModuleByID(ctx, w.ModuleID); err == nil {
				modLabel = m.Name
				moduleNames[w.ModuleID] = m.Name
			} else {
				modLabel = w.ModuleID
			}
		}
		fmt.Fprintf(stdout, "%s\t%s\t%s\t%t\t%s\t%s\n",
			w.ID,
			modLabel,
			w.Events,
			w.Active,
			w.URL,
			w.CreatedAt.UTC().Format(time.RFC3339),
		)
	}
	return 0
}

func (c cli) runWebhookDelete(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("webhook delete", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to the YAML config file")

	pos, err := parseFlagsInterspersed(flags, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		fmt.Fprint(stderr, webhookUsage)
		return 2
	}

	meta, code := c.openMetaForCLI(ctx, *configPath, stderr)
	if meta == nil {
		return code
	}
	defer meta.Close()

	if err := meta.DeleteWebhook(ctx, pos[0]); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			fmt.Fprintf(stderr, "protobay: webhook %q not found\n", pos[0])
		} else {
			fmt.Fprintf(stderr, "protobay: delete webhook %q: %v\n", pos[0], err)
		}
		return 1
	}
	fmt.Fprintf(stdout, "deleted webhook %s\n", pos[0])
	return 0
}
