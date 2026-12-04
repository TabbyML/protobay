// Package webhooks implements asynchronous push webhook delivery with bounded
// worker concurrency, HMAC-SHA256 signing, exponential backoff retries, and
// SSRF protection.
package webhooks

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/TabbyML/protobay/internal/storage"
)

const (
	EventCommitPushed = storage.WebhookEventCommitPushed
	EventLabelUpdated = storage.WebhookEventLabelUpdated
	DefaultEvents     = EventCommitPushed + "," + EventLabelUpdated

	HeaderEvent     = "X-Protobay-Event"
	HeaderDelivery  = "X-Protobay-Delivery"
	HeaderSignature = "X-Protobay-Signature-256"

	defaultWorkers     = 4
	defaultQueueSize   = 256
	defaultTimeout     = 10 * time.Second
	defaultMaxAttempts = 3
	defaultBaseBackoff = 500 * time.Millisecond
	defaultMaxBackoff  = 5 * time.Second
)

// Event is the JSON payload delivered to matching webhooks.
type Event struct {
	Event     string    `json:"event"`
	Timestamp time.Time `json:"timestamp"`
	Registry  string    `json:"registry"`
	OwnerID   string    `json:"-"`
	ModuleID  string    `json:"-"`
	Owner     string    `json:"owner"`
	Module    string    `json:"module"`
	CommitID  string    `json:"commit_id"`
	B5Digest  string    `json:"b5_digest"`
	Label     string    `json:"label,omitempty"`
	Actor     string    `json:"actor"`
}

// Options configures a Dispatcher.
type Options struct {
	AllowPrivateIPs bool
	Workers         int
	QueueSize       int
	Timeout         time.Duration
	MaxAttempts     int
	BaseBackoff     time.Duration
	MaxBackoff      time.Duration
	Logger          *slog.Logger
}

// NormalizeEvents validates and deduplicates a comma-separated list of webhook
// event names. Supported events are "commit.pushed" and "label.updated".
func NormalizeEvents(raw string) (string, error) {
	seen := make(map[string]bool)
	var out []string
	for _, part := range strings.Split(raw, ",") {
		ev := strings.TrimSpace(part)
		if ev == "" {
			continue
		}
		switch ev {
		case EventCommitPushed, EventLabelUpdated:
		default:
			return "", fmt.Errorf("unknown webhook event %q (supported: %s, %s)", ev, EventCommitPushed, EventLabelUpdated)
		}
		if !seen[ev] {
			seen[ev] = true
			out = append(out, ev)
		}
	}
	if len(out) == 0 {
		return "", fmt.Errorf("at least one webhook event is required (supported: %s, %s)", EventCommitPushed, EventLabelUpdated)
	}
	return strings.Join(out, ","), nil
}

// Sign computes the X-Protobay-Signature-256 header value ("sha256=<hex>")
// for payload using HMAC-SHA256 with secret.
func Sign(secret string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature reports whether signature matches the HMAC-SHA256 digest of
// payload under secret using constant-time comparison.
func VerifySignature(secret string, payload []byte, signature string) bool {
	if secret == "" || signature == "" {
		return false
	}
	expected := Sign(secret, payload)
	return hmac.Equal([]byte(expected), []byte(signature))
}

// Dispatcher asynchronously looks up matching webhooks and delivers signed HTTP
// POST payloads via a bounded worker pool.
type Dispatcher struct {
	meta        storage.MetadataStore
	client      *http.Client
	logger      *slog.Logger
	timeout     time.Duration
	maxAttempts int
	baseBackoff time.Duration
	maxBackoff  time.Duration

	mu     sync.RWMutex
	closed bool
	queue  chan Event

	runCtx    context.Context
	cancelRun context.CancelFunc
	wg        sync.WaitGroup
	done      chan struct{}
}

// NewDispatcher starts a bounded background worker pool that delivers events
// emitted via Emit. Call Close to drain queued events cleanly on shutdown.
func NewDispatcher(meta storage.MetadataStore, opts Options) *Dispatcher {
	workers := opts.Workers
	if workers <= 0 {
		workers = defaultWorkers
	}
	queueSize := opts.QueueSize
	if queueSize <= 0 {
		queueSize = defaultQueueSize
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	maxAttempts := opts.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = defaultMaxAttempts
	}
	baseBackoff := opts.BaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = defaultBaseBackoff
	}
	maxBackoff := opts.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = defaultMaxBackoff
	}
	if maxBackoff < baseBackoff {
		maxBackoff = baseBackoff
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	runCtx, cancelRun := context.WithCancel(context.Background())
	d := &Dispatcher{
		meta:        meta,
		client:      newHTTPClient(opts.AllowPrivateIPs, timeout),
		logger:      logger,
		timeout:     timeout,
		maxAttempts: maxAttempts,
		baseBackoff: baseBackoff,
		maxBackoff:  maxBackoff,
		queue:       make(chan Event, queueSize),
		runCtx:      runCtx,
		cancelRun:   cancelRun,
		done:        make(chan struct{}),
	}

	d.wg.Add(workers)
	for range workers {
		go d.worker()
	}
	go func() {
		d.wg.Wait()
		close(d.done)
	}()
	return d
}

// Emit enqueues ev for asynchronous delivery. It never blocks the caller: if
// the queue is full or the dispatcher has been closed, Emit drops the event
// and returns false.
func (d *Dispatcher) Emit(ev Event) bool {
	if d == nil {
		return false
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return false
	}
	select {
	case d.queue <- ev:
		return true
	default:
		d.logger.Warn("webhook queue full; dropping event",
			"event", ev.Event,
			"owner", ev.Owner,
			"module", ev.Module,
			"commit_id", ev.CommitID,
		)
		return false
	}
}

// Close stops accepting new events and waits for queued events to finish
// delivering until ctx is canceled. If ctx expires first, in-flight deliveries
// are canceled and Close returns ctx.Err(). Calling Close multiple times is safe.
func (d *Dispatcher) Close(ctx context.Context) error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.queue)
	}
	d.mu.Unlock()

	select {
	case <-d.done:
		d.cancelRun()
		return nil
	case <-ctx.Done():
		d.cancelRun()
		<-d.done
		return ctx.Err()
	}
}

func (d *Dispatcher) worker() {
	defer d.wg.Done()
	for ev := range d.queue {
		if d.runCtx.Err() != nil {
			return
		}
		d.handleEvent(ev)
	}
}

func (d *Dispatcher) handleEvent(ev Event) {
	if d.meta == nil || ev.OwnerID == "" || ev.Event == "" {
		return
	}
	hooks, err := d.meta.ListMatchingWebhooks(d.runCtx, ev.OwnerID, ev.ModuleID, ev.Event)
	if err != nil {
		d.logger.Warn("webhook lookup failed",
			"event", ev.Event,
			"owner_id", ev.OwnerID,
			"module_id", ev.ModuleID,
			"error", err,
		)
		return
	}
	if len(hooks) == 0 {
		return
	}
	body, err := json.Marshal(ev)
	if err != nil {
		d.logger.Warn("webhook payload marshal failed", "event", ev.Event, "error", err)
		return
	}
	for _, wh := range hooks {
		if d.runCtx.Err() != nil {
			return
		}
		deliveryID := storage.NewID()
		d.deliver(wh, ev.Event, deliveryID, body)
	}
}

func (d *Dispatcher) deliver(wh storage.Webhook, eventName, deliveryID string, body []byte) {
	if err := ValidateURL(wh.URL); err != nil {
		d.logger.Warn("webhook skipped invalid url",
			"webhook_id", wh.ID,
			"event", eventName,
			"delivery_id", deliveryID,
			"error", err,
		)
		return
	}

	for attempt := 1; attempt <= d.maxAttempts; attempt++ {
		status, retryable, err := d.deliverOnce(wh, eventName, deliveryID, body)
		if err == nil {
			d.logger.Debug("webhook delivered",
				"webhook_id", wh.ID,
				"event", eventName,
				"delivery_id", deliveryID,
				"attempt", attempt,
				"status", status,
			)
			return
		}
		if !retryable || attempt == d.maxAttempts || d.runCtx.Err() != nil {
			d.logger.Warn("webhook delivery failed",
				"webhook_id", wh.ID,
				"event", eventName,
				"delivery_id", deliveryID,
				"attempt", attempt,
				"status", status,
				"error", err,
			)
			return
		}
		delay := d.backoff(attempt)
		d.logger.Debug("webhook delivery attempt failed; retrying",
			"webhook_id", wh.ID,
			"event", eventName,
			"delivery_id", deliveryID,
			"attempt", attempt,
			"status", status,
			"backoff", delay,
			"error", err,
		)
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-d.runCtx.Done():
			timer.Stop()
			return
		}
	}
}

func (d *Dispatcher) deliverOnce(wh storage.Webhook, eventName, deliveryID string, body []byte) (status int, retryable bool, err error) {
	reqCtx, cancel := context.WithTimeout(d.runCtx, d.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, wh.URL, bytes.NewReader(body))
	if err != nil {
		return 0, false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "protobay-webhooks/1.0")
	req.Header.Set(HeaderEvent, eventName)
	req.Header.Set(HeaderDelivery, deliveryID)
	if wh.Secret != "" {
		req.Header.Set(HeaderSignature, Sign(wh.Secret, body))
	}

	resp, err := d.client.Do(req)
	if err != nil {
		if errors.Is(err, ErrSSRFBlocked) || d.runCtx.Err() != nil {
			return 0, false, err
		}
		return 0, true, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return resp.StatusCode, false, nil
	case resp.StatusCode >= 500 && resp.StatusCode < 600:
		return resp.StatusCode, true, fmt.Errorf("HTTP %d", resp.StatusCode)
	default:
		return resp.StatusCode, false, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
}

func (d *Dispatcher) backoff(attempt int) time.Duration {
	delay := d.baseBackoff
	for i := 1; i < attempt; i++ {
		if delay >= d.maxBackoff/2 {
			return d.maxBackoff
		}
		delay *= 2
	}
	if delay > d.maxBackoff {
		return d.maxBackoff
	}
	return delay
}
