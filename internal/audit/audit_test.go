package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestLogJSONAndText(t *testing.T) {
	t.Run("json", func(t *testing.T) {
		var buf bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&buf, nil))

		Log(context.Background(), logger, Event{
			Actor:   "alice",
			Action:  "module.update",
			Target:  "module:acme/weather",
			Outcome: OutcomeSuccess,
			Attrs:   []slog.Attr{slog.String("visibility", "public")},
		})

		var rec map[string]any
		if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
			t.Fatalf("unmarshal json log: %v (raw=%q)", err, buf.String())
		}
		if rec["audit"] != true {
			t.Errorf("audit = %v, want true", rec["audit"])
		}
		if rec["actor"] != "alice" {
			t.Errorf("actor = %v, want alice", rec["actor"])
		}
		if rec["action"] != "module.update" {
			t.Errorf("action = %v, want module.update", rec["action"])
		}
		if rec["target"] != "module:acme/weather" {
			t.Errorf("target = %v, want module:acme/weather", rec["target"])
		}
		if rec["outcome"] != "success" {
			t.Errorf("outcome = %v, want success", rec["outcome"])
		}
		if rec["visibility"] != "public" {
			t.Errorf("visibility = %v, want public", rec["visibility"])
		}
	})

	t.Run("text defaults", func(t *testing.T) {
		var buf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&buf, nil))

		Log(nil, logger, Event{
			Action: "token.revoke",
			Target: "token:tok123",
		})

		out := buf.String()
		for _, want := range []string{
			"audit=true",
			"actor=anonymous",
			"action=token.revoke",
			"target=token:tok123",
			"outcome=success",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("text log %q missing %q", out, want)
			}
		}
	})
}

func TestActorHelper(t *testing.T) {
	if got := Actor("alice", "u1"); got != "alice" {
		t.Errorf("Actor(alice, u1) = %q, want alice", got)
	}
	if got := Actor("", "u1"); got != "u1" {
		t.Errorf("Actor('', u1) = %q, want u1", got)
	}
	if got := Actor("", ""); got != "anonymous" {
		t.Errorf("Actor('', '') = %q, want anonymous", got)
	}
}
