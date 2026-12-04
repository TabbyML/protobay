package webhooks

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TabbyML/protobay/internal/storage"
	"github.com/TabbyML/protobay/internal/storage/sqlite"
)

func openTestStore(t *testing.T) *sqlite.Store {
	t.Helper()
	s, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "protobay.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func seedOwnerAndModule(t *testing.T, s *sqlite.Store) (storage.Owner, storage.Module) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	owner := storage.Owner{
		ID:         storage.NewID(),
		Name:       "acme",
		Kind:       storage.OwnerKindOrganization,
		CreateTime: now,
		UpdateTime: now,
	}
	if err := s.CreateOwner(ctx, owner); err != nil {
		t.Fatalf("CreateOwner: %v", err)
	}
	mod := storage.Module{
		ID:               storage.NewID(),
		OwnerID:          owner.ID,
		Name:             "payments",
		Visibility:       storage.VisibilityPublic,
		State:            storage.ModuleStateActive,
		DefaultLabelName: "main",
		CreateTime:       now,
		UpdateTime:       now,
	}
	if err := s.CreateModule(ctx, mod); err != nil {
		t.Fatalf("CreateModule: %v", err)
	}
	return owner, mod
}

func TestDispatcherDeliveryAndHMACSignature(t *testing.T) {
	s := openTestStore(t)
	owner, mod := seedOwnerAndModule(t, s)
	ctx := context.Background()

	type received struct {
		headers http.Header
		body    []byte
	}
	var (
		mu      sync.Mutex
		got     = make(map[string]received)
		gotCh   = make(chan string, 2)
		secret  = "top-secret-key"
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got[r.URL.Path] = received{headers: r.Header.Clone(), body: body}
		mu.Unlock()
		gotCh <- r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	now := time.Now().UTC().Truncate(time.Microsecond)
	// Signed org-wide webhook.
	if err := s.CreateWebhook(ctx, storage.Webhook{
		ID:        storage.NewID(),
		OwnerID:   owner.ID,
		URL:       srv.URL + "/signed",
		Secret:    secret,
		Events:    DefaultEvents,
		Active:    true,
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	// Unsigned module-scoped webhook.
	if err := s.CreateWebhook(ctx, storage.Webhook{
		ID:        storage.NewID(),
		OwnerID:   owner.ID,
		ModuleID:  mod.ID,
		URL:       srv.URL + "/unsigned",
		Secret:    "",
		Events:    EventCommitPushed,
		Active:    true,
		CreatedAt: now.Add(time.Second),
		UpdatedAt: now.Add(time.Second),
	}); err != nil {
		t.Fatal(err)
	}

	d := NewDispatcher(s, Options{
		AllowPrivateIPs: true,
		Workers:         2,
		BaseBackoff:     5 * time.Millisecond,
		Logger:          slog.New(slog.DiscardHandler),
	})

	ev := Event{
		Event:     EventCommitPushed,
		Timestamp: now,
		Registry:  "bsr.example.com",
		OwnerID:   owner.ID,
		ModuleID:  mod.ID,
		Owner:     owner.Name,
		Module:    mod.Name,
		CommitID:  "0123456789abcdef0123456789abcdef",
		B5Digest:  "b5:deadbeef",
		Label:     "main",
		Actor:     "alice",
	}
	if !d.Emit(ev) {
		t.Fatal("Emit returned false")
	}

	for range 2 {
		select {
		case <-gotCh:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for webhook deliveries")
		}
	}
	if err := d.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	signed, ok := got["/signed"]
	if !ok {
		t.Fatal("missing /signed delivery")
	}
	if signed.headers.Get(HeaderEvent) != EventCommitPushed {
		t.Fatalf("%s = %q, want %q", HeaderEvent, signed.headers.Get(HeaderEvent), EventCommitPushed)
	}
	if signed.headers.Get(HeaderDelivery) == "" {
		t.Fatalf("missing %s header", HeaderDelivery)
	}
	sig := signed.headers.Get(HeaderSignature)
	if !VerifySignature(secret, signed.body, sig) {
		t.Fatalf("VerifySignature failed for header %q", sig)
	}
	if VerifySignature("wrong-secret", signed.body, sig) {
		t.Fatal("VerifySignature accepted wrong secret")
	}

	var decoded Event
	if err := json.Unmarshal(signed.body, &decoded); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if decoded.Event != ev.Event ||
		decoded.Registry != ev.Registry ||
		decoded.Owner != ev.Owner ||
		decoded.Module != ev.Module ||
		decoded.CommitID != ev.CommitID ||
		decoded.B5Digest != ev.B5Digest ||
		decoded.Label != ev.Label ||
		decoded.Actor != ev.Actor {
		t.Fatalf("decoded payload = %+v, want %+v", decoded, ev)
	}

	unsigned, ok := got["/unsigned"]
	if !ok {
		t.Fatal("missing /unsigned delivery")
	}
	if h := unsigned.headers.Get(HeaderSignature); h != "" {
		t.Fatalf("unsigned webhook had %s = %q, want empty", HeaderSignature, h)
	}
	if unsigned.headers.Get(HeaderDelivery) == signed.headers.Get(HeaderDelivery) {
		t.Fatalf("distinct deliveries reused %s = %q", HeaderDelivery, unsigned.headers.Get(HeaderDelivery))
	}
}

func TestDispatcherRetryOn500AndNoRetryOn400(t *testing.T) {
	s := openTestStore(t)
	owner, mod := seedOwnerAndModule(t, s)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)

	var (
		flakyAttempts atomic.Int32
		badAttempts   atomic.Int32
		mu            sync.Mutex
		deliveryIDs   []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/flaky":
			mu.Lock()
			deliveryIDs = append(deliveryIDs, r.Header.Get(HeaderDelivery))
			mu.Unlock()
			if flakyAttempts.Add(1) == 1 {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
		case "/bad":
			badAttempts.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	if err := s.CreateWebhook(ctx, storage.Webhook{
		ID: storage.NewID(), OwnerID: owner.ID, URL: srv.URL + "/flaky",
		Events: EventCommitPushed, Active: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateWebhook(ctx, storage.Webhook{
		ID: storage.NewID(), OwnerID: owner.ID, URL: srv.URL + "/bad",
		Events: EventCommitPushed, Active: true, CreatedAt: now.Add(time.Second), UpdatedAt: now.Add(time.Second),
	}); err != nil {
		t.Fatal(err)
	}

	d := NewDispatcher(s, Options{
		AllowPrivateIPs: true,
		Workers:         2,
		MaxAttempts:     3,
		BaseBackoff:     5 * time.Millisecond,
		MaxBackoff:      20 * time.Millisecond,
		Logger:          slog.New(slog.DiscardHandler),
	})
	d.Emit(Event{
		Event:    EventCommitPushed,
		OwnerID:  owner.ID,
		ModuleID: mod.ID,
		Owner:    owner.Name,
		Module:   mod.Name,
		CommitID: "abc",
		B5Digest: "b5:123",
		Actor:    "alice",
	})
	if err := d.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if got := flakyAttempts.Load(); got != 2 {
		t.Fatalf("flaky attempts = %d, want 2 (500 -> 200)", got)
	}
	if got := badAttempts.Load(); got != 1 {
		t.Fatalf("400 attempts = %d, want 1 (no retry on 4xx)", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(deliveryIDs) != 2 || deliveryIDs[0] == "" || deliveryIDs[0] != deliveryIDs[1] {
		t.Fatalf("delivery IDs across retry = %v, want identical non-empty ID", deliveryIDs)
	}
}

func TestDispatcherSSRFBlockedByDefaultAndNoRedirects(t *testing.T) {
	s := openTestStore(t)
	owner, mod := seedOwnerAndModule(t, s)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)

	var loopbackHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		loopbackHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if err := s.CreateWebhook(ctx, storage.Webhook{
		ID: storage.NewID(), OwnerID: owner.ID, URL: srv.URL,
		Events: EventCommitPushed, Active: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	// Default AllowPrivateIPs == false must block loopback httptest.Server.
	d := NewDispatcher(s, Options{
		AllowPrivateIPs: false,
		Workers:         1,
		BaseBackoff:     5 * time.Millisecond,
		Logger:          slog.New(slog.DiscardHandler),
	})
	d.Emit(Event{
		Event:    EventCommitPushed,
		OwnerID:  owner.ID,
		ModuleID: mod.ID,
		Owner:    owner.Name,
		Module:   mod.Name,
		CommitID: "abc",
		Actor:    "alice",
	})
	if err := d.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := loopbackHits.Load(); got != 0 {
		t.Fatalf("SSRF bypass: loopback server received %d requests, want 0", got)
	}

	// Redirects must never be followed even when AllowPrivateIPs is true.
	var redirectTargetHits atomic.Int32
	var redirectorHits atomic.Int32
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			redirectTargetHits.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		redirectorHits.Add(1)
		http.Redirect(w, r, "/target", http.StatusFound)
	}))
	defer redirSrv.Close()

	s2 := openTestStore(t)
	owner2, mod2 := seedOwnerAndModule(t, s2)
	if err := s2.CreateWebhook(ctx, storage.Webhook{
		ID: storage.NewID(), OwnerID: owner2.ID, URL: redirSrv.URL + "/start",
		Events: EventCommitPushed, Active: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	d2 := NewDispatcher(s2, Options{
		AllowPrivateIPs: true,
		Workers:         1,
		BaseBackoff:     5 * time.Millisecond,
		Logger:          slog.New(slog.DiscardHandler),
	})
	d2.Emit(Event{
		Event:    EventCommitPushed,
		OwnerID:  owner2.ID,
		ModuleID: mod2.ID,
		Owner:    owner2.Name,
		Module:   mod2.Name,
		CommitID: "abc",
		Actor:    "alice",
	})
	if err := d2.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := redirectorHits.Load(); got != 1 {
		t.Fatalf("redirector hits = %d, want 1 (no retry on 3xx)", got)
	}
	if got := redirectTargetHits.Load(); got != 0 {
		t.Fatalf("redirect target hits = %d, want 0 (redirects disabled)", got)
	}
}

func TestDispatcherGracefulShutdownDrainsQueue(t *testing.T) {
	s := openTestStore(t)
	owner, mod := seedOwnerAndModule(t, s)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)

	var delivered atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(10 * time.Millisecond)
		delivered.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if err := s.CreateWebhook(ctx, storage.Webhook{
		ID: storage.NewID(), OwnerID: owner.ID, URL: srv.URL,
		Events: EventLabelUpdated, Active: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	d := NewDispatcher(s, Options{
		AllowPrivateIPs: true,
		Workers:         2,
		QueueSize:       16,
		Logger:          slog.New(slog.DiscardHandler),
	})

	const n = 8
	for range n {
		if !d.Emit(Event{
			Event:    EventLabelUpdated,
			OwnerID:  owner.ID,
			ModuleID: mod.ID,
			Owner:    owner.Name,
			Module:   mod.Name,
			CommitID: "abc",
			Label:    "main",
			Actor:    "alice",
		}) {
			t.Fatal("Emit unexpectedly dropped event")
		}
	}

	drainCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := d.Close(drainCtx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := delivered.Load(); got != n {
		t.Fatalf("delivered = %d, want %d after graceful Close", got, n)
	}

	// Emitting after Close is safe and returns false.
	if d.Emit(Event{Event: EventLabelUpdated, OwnerID: owner.ID}) {
		t.Fatal("Emit after Close returned true")
	}
	// Closing twice is safe.
	if err := d.Close(ctx); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestIsRestrictedIPAndValidators(t *testing.T) {
	for _, ip := range []string{
		"127.0.0.1", "::1", "10.0.0.1", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "fe80::1", "0.0.0.0", "100.64.0.1", "::ffff:127.0.0.1",
	} {
		if !isRestrictedIP(netip.MustParseAddr(ip)) {
			t.Errorf("isRestrictedIP(%q) = false, want true", ip)
		}
	}
	for _, ip := range []string{"1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"} {
		if isRestrictedIP(netip.MustParseAddr(ip)) {
			t.Errorf("isRestrictedIP(%q) = true, want false", ip)
		}
	}

	if err := ValidateURL("https://hooks.example.com/protobay"); err != nil {
		t.Errorf("ValidateURL(https) = %v", err)
	}
	for _, bad := range []string{"", "ftp://example.com", "https://", "not-a-url", " https://example.com"} {
		if err := ValidateURL(bad); err == nil {
			t.Errorf("ValidateURL(%q) = nil, want error", bad)
		}
	}

	norm, err := NormalizeEvents(" label.updated , commit.pushed , label.updated ")
	if err != nil || norm != "label.updated,commit.pushed" {
		t.Fatalf("NormalizeEvents = %q, %v; want label.updated,commit.pushed", norm, err)
	}
	for _, bad := range []string{"", " , ", "commit.pushed,bogus"} {
		if _, err := NormalizeEvents(bad); err == nil {
			t.Errorf("NormalizeEvents(%q) = nil error, want error", bad)
		}
	}
}
