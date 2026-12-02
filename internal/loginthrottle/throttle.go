// Package loginthrottle provides a small in-process failed-login throttle
// shared by the Web UI sign-in form and the OAuth2 device-flow verify page.
//
// Mechanism (fixed lockout window): after MaxAttempts failed attempts for the
// same key within Window, the key is locked out for Lockout. A successful
// sign-in resets the key. The key is the normalized (trimmed, lower-cased)
// submitted account name, so unknown accounts are throttled exactly like known
// ones and cannot be told apart. State is in memory only (per process/replica)
// and bounded: least-recently-seen entries are evicted beyond MaxEntries and
// entries idle longer than IdleTTL are dropped.
package loginthrottle

import (
	"container/list"
	"math"
	"strings"
	"sync"
	"time"
)

// Default throttle parameters.
const (
	DefaultMaxAttempts = 5
	DefaultWindow      = 15 * time.Minute
	DefaultLockout     = 15 * time.Minute
	DefaultIdleTTL     = 30 * time.Minute
	DefaultMaxEntries  = 4096
)

// Config configures a Throttle. Zero fields fall back to the Default* values.
type Config struct {
	// MaxAttempts is the number of failures within Window that triggers a lockout.
	MaxAttempts int
	// Window is the period failures are counted over.
	Window time.Duration
	// Lockout is how long a key is refused once MaxAttempts is reached.
	Lockout time.Duration
	// IdleTTL is how long an entry may go untouched before it is evicted.
	IdleTTL time.Duration
	// MaxEntries bounds the number of tracked keys.
	MaxEntries int
	// Now is the clock used for all decisions; nil means time.Now.
	Now func() time.Time
}

// entry is the per-key failure state.
type entry struct {
	key         string
	count       int
	windowStart time.Time
	lockedUntil time.Time
	lastSeen    time.Time
	elem        *list.Element
}

// Throttle tracks failed attempts per key. It is safe for concurrent use.
type Throttle struct {
	cfg Config

	mu      sync.Mutex
	entries map[string]*entry
	order   *list.List // front = most recently seen
}

// New returns a Throttle configured by cfg, filling zero fields with defaults.
func New(cfg Config) *Throttle {
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = DefaultMaxAttempts
	}
	if cfg.Window <= 0 {
		cfg.Window = DefaultWindow
	}
	if cfg.Lockout <= 0 {
		cfg.Lockout = DefaultLockout
	}
	if cfg.IdleTTL <= 0 {
		cfg.IdleTTL = DefaultIdleTTL
	}
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = DefaultMaxEntries
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Throttle{
		cfg:     cfg,
		entries: make(map[string]*entry),
		order:   list.New(),
	}
}

// Key normalizes an account name for use as a throttle key. It must match the
// account lookup semantics: owner names are compared case-insensitively, so
// "Alice" and "alice" share one lockout.
func Key(account string) string {
	return strings.ToLower(strings.TrimSpace(account))
}

// RetryAfterSeconds converts a remaining lockout duration to the whole-second
// value of an HTTP Retry-After header, never less than 1.
func RetryAfterSeconds(d time.Duration) int {
	s := int(math.Ceil(d.Seconds()))
	if s < 1 {
		s = 1
	}
	return s
}

// Allow reports whether key may attempt a sign-in now. When it may not, it
// returns the remaining lockout duration so the caller can set Retry-After.
func (t *Throttle) Allow(key string) (retryAfter time.Duration, ok bool) {
	now := t.cfg.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entries[key]
	if e == nil {
		return 0, true
	}
	if now.Before(e.lockedUntil) {
		t.touch(e, now)
		return e.lockedUntil.Sub(now), false
	}
	if !e.lockedUntil.IsZero() {
		// The lockout was served: forget the failures and start fresh.
		t.remove(e)
		return 0, true
	}
	if now.Sub(e.windowStart) >= t.cfg.Window {
		// The counting window elapsed without a lockout: forget the failures.
		t.remove(e)
		return 0, true
	}
	t.touch(e, now)
	return 0, true
}

// Fail records one failed sign-in attempt for key.
func (t *Throttle) Fail(key string) {
	now := t.cfg.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entries[key]
	if e == nil {
		e = &entry{key: key, windowStart: now}
		e.elem = t.order.PushFront(e)
		t.entries[key] = e
	} else {
		t.order.MoveToFront(e.elem)
	}
	e.lastSeen = now
	if now.Before(e.lockedUntil) {
		// Already locked out: keep the original lockout window, do not extend it.
		t.evict(now)
		return
	}
	if now.Sub(e.windowStart) >= t.cfg.Window {
		e.count = 0
		e.windowStart = now
	}
	e.count++
	if e.count >= t.cfg.MaxAttempts {
		e.lockedUntil = now.Add(t.cfg.Lockout)
		e.windowStart = now
	}
	t.evict(now)
}

// Reset clears the failure state for key, e.g. after a successful sign-in.
func (t *Throttle) Reset(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e := t.entries[key]; e != nil {
		t.remove(e)
	}
}

func (t *Throttle) touch(e *entry, now time.Time) {
	e.lastSeen = now
	t.order.MoveToFront(e.elem)
}

func (t *Throttle) remove(e *entry) {
	t.order.Remove(e.elem)
	delete(t.entries, e.key)
}

// evict drops idle entries from the least-recently-seen end and, when the map
// is over capacity, the oldest entries until it fits.
func (t *Throttle) evict(now time.Time) {
	for t.order.Len() > 0 {
		back := t.order.Back().Value.(*entry)
		if t.order.Len() <= t.cfg.MaxEntries && now.Sub(back.lastSeen) < t.cfg.IdleTTL {
			break
		}
		t.remove(back)
	}
}
