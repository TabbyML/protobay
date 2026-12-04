package registry

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/TabbyML/protobay/internal/digest"
	"github.com/TabbyML/protobay/internal/storage"
	"github.com/TabbyML/protobay/internal/webhooks"
)

type recordingEmitter struct {
	mu     sync.Mutex
	events []webhooks.Event
}

func (r *recordingEmitter) Emit(ev webhooks.Event) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
	return true
}

func (r *recordingEmitter) list() []webhooks.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]webhooks.Event, len(r.events))
	copy(out, r.events)
	return out
}

func TestUploadAndLabelsEmitWebhookEvents(t *testing.T) {
	rec := &recordingEmitter{}
	f := newFixtureWithOptions(t, Options{
		PublicHost:         testPublicHost,
		AllowAnonymousRead: true,
		Webhooks:           rec,
	})
	mod := f.createModule(t, f.alice, "alice", "widgets", storage.VisibilityPublic)

	files := []digest.File{{
		Path:    "widgets/v1/widget.proto",
		Content: []byte("syntax = \"proto3\";\npackage widgets.v1;\nmessage Widget {}\n"),
	}}

	// Failed upload (bob cannot write to alice's module) emits nothing.
	if _, err := f.svc.Upload(ctxFor(f.bob), UploadInput{
		Contents: []UploadContent{{
			Module: ModuleRefInput{Owner: "alice", Module: "widgets"},
			Files:  files,
		}},
	}); err == nil {
		t.Fatal("expected permission denied for bob")
	}
	if evs := rec.list(); len(evs) != 0 {
		t.Fatalf("events after failed upload = %+v, want none", evs)
	}

	// Successful upload emits commit.pushed.
	commits := f.upload(t, f.alice, UploadInput{
		Contents: []UploadContent{{
			Module: ModuleRefInput{Owner: "alice", Module: "widgets"},
			Files:  files,
		}},
	})
	if len(commits) != 1 {
		t.Fatalf("got %d commits, want 1", len(commits))
	}
	c := commits[0]

	evs := rec.list()
	if len(evs) != 1 {
		t.Fatalf("events after upload = %d, want 1", len(evs))
	}
	got := evs[0]
	wantB5 := digest.String(digest.TypeB5, c.B5Digest)
	if got.Event != webhooks.EventCommitPushed ||
		got.Registry != testPublicHost ||
		got.OwnerID != f.alice.ID ||
		got.ModuleID != mod.ID ||
		got.Owner != "alice" ||
		got.Module != "widgets" ||
		got.CommitID != c.ID ||
		got.B5Digest != wantB5 ||
		got.Label != "main" ||
		got.Actor != "alice" {
		t.Fatalf("commit.pushed event = %+v", got)
	}

	// Re-uploading identical content reuses commit and does not re-emit commit.pushed.
	f.upload(t, f.alice, UploadInput{
		Contents: []UploadContent{{
			Module: ModuleRefInput{Owner: "alice", Module: "widgets"},
			Files:  files,
		}},
	})
	if len(rec.list()) != 1 {
		t.Fatalf("events after idempotent upload = %d, want 1", len(rec.list()))
	}

	// CreateOrUpdateLabels emits label.updated.
	labels, err := f.svc.CreateOrUpdateLabels(ctxFor(f.alice), []CreateOrUpdateLabelInput{{
		Label:    ModuleLabelRefInput{Owner: "alice", Module: "widgets", Label: "v1"},
		CommitID: c.ID,
	}})
	if err != nil {
		t.Fatalf("CreateOrUpdateLabels: %v", err)
	}
	evs = rec.list()
	if len(evs) != 2 {
		t.Fatalf("events after CreateOrUpdateLabels = %d, want 2", len(evs))
	}
	lev := evs[1]
	if lev.Event != webhooks.EventLabelUpdated ||
		lev.Registry != testPublicHost ||
		lev.OwnerID != f.alice.ID ||
		lev.ModuleID != mod.ID ||
		lev.Owner != "alice" ||
		lev.Module != "widgets" ||
		lev.CommitID != c.ID ||
		lev.B5Digest != wantB5 ||
		lev.Label != "v1" ||
		lev.Actor != "alice" {
		t.Fatalf("label.updated event = %+v", lev)
	}

	// Updating label by ID resolves owner name properly.
	if _, err := f.svc.CreateOrUpdateLabels(ctxFor(f.alice), []CreateOrUpdateLabelInput{{
		Label:    ModuleLabelRefInput{ID: labels[0].ID},
		CommitID: c.ID,
	}}); err != nil {
		t.Fatalf("CreateOrUpdateLabels by ID: %v", err)
	}
	evs = rec.list()
	if len(evs) != 3 || evs[2].Owner != "alice" || evs[2].Label != "v1" {
		t.Fatalf("label.updated by ID event = %+v", evs)
	}

	// Failed CreateOrUpdateLabels emits nothing.
	if _, err := f.svc.CreateOrUpdateLabels(ctxFor(f.bob), []CreateOrUpdateLabelInput{{
		Label:    ModuleLabelRefInput{Owner: "alice", Module: "widgets", Label: "v2"},
		CommitID: c.ID,
	}}); err == nil {
		t.Fatal("expected permission denied for bob")
	}
	if len(rec.list()) != 3 {
		t.Fatalf("events after failed CreateOrUpdateLabels = %d, want 3", len(rec.list()))
	}
}

func TestRegistryEndToEndWebhookDelivery(t *testing.T) {
	var (
		mu       sync.Mutex
		received []webhooks.Event
	)
	const secret = "registry-webhook-secret"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !webhooks.VerifySignature(secret, body, r.Header.Get(webhooks.HeaderSignature)) {
			t.Errorf("invalid signature header %q", r.Header.Get(webhooks.HeaderSignature))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var ev webhooks.Event
		if err := json.Unmarshal(body, &ev); err != nil {
			t.Errorf("unmarshal body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, ev)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	f := newFixture(t)
	dispatcher := webhooks.NewDispatcher(f.meta, webhooks.Options{
		AllowPrivateIPs: true,
		Workers:         2,
		BaseBackoff:     5 * time.Millisecond,
		Logger:          slog.New(slog.DiscardHandler),
	})
	f.svc = New(f.meta, f.blobs, Options{
		PublicHost:         testPublicHost,
		AllowAnonymousRead: true,
		Webhooks:           dispatcher,
	})

	mod := f.createModule(t, f.alice, "alice", "orders", storage.VisibilityPublic)
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err := f.meta.CreateWebhook(context.Background(), storage.Webhook{
		ID:        storage.NewID(),
		OwnerID:   f.alice.ID,
		ModuleID:  mod.ID,
		URL:       srv.URL,
		Secret:    secret,
		Events:    webhooks.DefaultEvents,
		Active:    true,
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreateWebhook: %v", err)
	}

	commits := f.upload(t, f.alice, UploadInput{
		Contents: []UploadContent{{
			Module: ModuleRefInput{Owner: "alice", Module: "orders"},
			Files: []digest.File{{
				Path:    "orders/v1/order.proto",
				Content: []byte("syntax = \"proto3\";\npackage orders.v1;\nmessage Order {}\n"),
			}},
		}},
	})
	if _, err := f.svc.CreateOrUpdateLabels(ctxFor(f.alice), []CreateOrUpdateLabelInput{{
		Label:    ModuleLabelRefInput{Owner: "alice", Module: "orders", Label: "release"},
		CommitID: commits[0].ID,
	}}); err != nil {
		t.Fatalf("CreateOrUpdateLabels: %v", err)
	}

	drainCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := dispatcher.Close(drainCtx); err != nil {
		t.Fatalf("dispatcher.Close: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("received %d webhook deliveries, want 2: %+v", len(received), received)
	}
	eventsSeen := map[string]bool{}
	for _, ev := range received {
		eventsSeen[ev.Event] = true
		if ev.Owner != "alice" || ev.Module != "orders" || ev.CommitID != commits[0].ID {
			t.Errorf("unexpected webhook payload: %+v", ev)
		}
	}
	if !eventsSeen[webhooks.EventCommitPushed] || !eventsSeen[webhooks.EventLabelUpdated] {
		t.Fatalf("events seen = %v, want both commit.pushed and label.updated", eventsSeen)
	}
}
