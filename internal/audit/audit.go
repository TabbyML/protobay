// Package audit emits structured slog records for mutating security and
// governance actions (tokens, organizations, modules, labels).
package audit

import (
	"context"
	"log/slog"
)

const (
	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
	OutcomeDenied  = "denied"
)

// Event describes one auditable security or governance mutation.
type Event struct {
	Actor   string
	Action  string
	Target  string
	Outcome string
	Attrs   []slog.Attr
}

// Actor returns the canonical audit actor identifier: username when non-empty,
// otherwise userID, otherwise "anonymous".
func Actor(username, userID string) string {
	if username != "" {
		return username
	}
	if userID != "" {
		return userID
	}
	return "anonymous"
}

// Log emits a structured Info-level slog record containing audit=true, actor,
// action, target, and outcome, plus any additional attributes in ev.Attrs.
// A nil logger falls back to slog.Default().
func Log(ctx context.Context, logger *slog.Logger, ev Event) {
	if logger == nil {
		logger = slog.Default()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	actor := ev.Actor
	if actor == "" {
		actor = "anonymous"
	}
	outcome := ev.Outcome
	if outcome == "" {
		outcome = OutcomeSuccess
	}
	attrs := make([]slog.Attr, 0, 5+len(ev.Attrs))
	attrs = append(attrs,
		slog.Bool("audit", true),
		slog.String("actor", actor),
		slog.String("action", ev.Action),
		slog.String("target", ev.Target),
		slog.String("outcome", outcome),
	)
	attrs = append(attrs, ev.Attrs...)
	logger.LogAttrs(ctx, slog.LevelInfo, "audit", attrs...)
}
