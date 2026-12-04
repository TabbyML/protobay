// Package writethrottle provides an in-process per-user fixed-window write rate
// limiter for mutating registry operations (T025).
//
// Each authenticated principal is keyed by its stable user ID (not username or
// client IP). At most Requests writes are permitted per user within each fixed
// Window starting at the user's first write in that window; subsequent writes
// before the window expires are refused with the remaining RetryAfter duration.
// State is kept in memory only (per process/replica) and bounded: entries idle
// longer than IdleTTL are evicted and least-recently-seen entries are dropped
// when the map exceeds MaxEntries.
package writethrottle

import (
	"container/list"
	"math"
	"sync"
	"time"
)

// Default throttle parameters.
const (
	DefaultRequests   = 60
	DefaultWindow     = time.Minute
	DefaultIdleTTL    = 15 * time.Minute
	DefaultMaxEntries = 4096
)

// Config configures a Throttle. Zero or non-positive fields fall back to the
// Default* values.
type Config struct {
	// Requests is the maximum number of writes allowed per user in Window.
	Requests int
	// Window is the length of the fixed counting window.
	Window time.Duration
	// IdleTTL is how long an entry may go untouched before it is evicted.
	// When zero, defaults to max(DefaultIdleTTL, Window).
	IdleTTL time.Duration
	// MaxEntries bounds the number of tracked user IDs.
	MaxEntries int
	// Now is the clock used for all decisions; nil means time.Now.
	Now func() time.Time
	// OnReject is invoked whenever Allow rejects a request due to rate limiting.
	// Optional; nil disables the callback.
	OnReject func()
}

// entry is the per-user fixed-window counter.
type entry struct {
	userID      string
	count       int
	windowStart time.Time
	lastSeen    time.Time
	elem        *list.Element
}

// Throttle enforces a per-user fixed-window write rate limit. It is safe for
// concurrent use.
type Throttle struct {
	cfg Config

	mu      sync.Mutex
	entries map[string]*entry
	order   *list.List // front = most recently seen
}

// New returns a Throttle configured by cfg, filling zero/non-positive fields
// with defaults.
func New(cfg Config) *Throttle {
	if cfg.Requests <= 0 {
		cfg.Requests = DefaultRequests
	}
	if cfg.Window <= 0 {
		cfg.Window = DefaultWindow
	}
	if cfg.IdleTTL <= 0 {
		cfg.IdleTTL = DefaultIdleTTL
		if cfg.IdleTTL < cfg.Window {
			cfg.IdleTTL = cfg.Window
		}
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

// RetryAfterSeconds converts a remaining window duration to the whole-second
// value of an HTTP Retry-After header, never less than 1.
func RetryAfterSeconds(d time.Duration) int {
	s := int(math.Ceil(d.Seconds()))
	if s < 1 {
		s = 1
	}
	return s
}

// Allow consumes one write unit for userID and reports whether the request is
// permitted. When the user has exhausted Requests within the current fixed
// window, Allow returns ok=false and the remaining time until the window resets.
func (t *Throttle) Allow(userID string) (retryAfter time.Duration, ok bool) {
	now := t.cfg.Now()
	t.mu.Lock()

	e := t.entries[userID]
	if e == nil {
		e = &entry{
			userID:      userID,
			count:       1,
			windowStart: now,
			lastSeen:    now,
		}
		e.elem = t.order.PushFront(e)
		t.entries[userID] = e
		t.evict(now)
		t.mu.Unlock()
		return 0, true
	}

	e.lastSeen = now
	t.order.MoveToFront(e.elem)

	if now.Sub(e.windowStart) >= t.cfg.Window {
		e.windowStart = now
		e.count = 1
		t.evict(now)
		t.mu.Unlock()
		return 0, true
	}

	if e.count >= t.cfg.Requests {
		retryAfter = e.windowStart.Add(t.cfg.Window).Sub(now)
		t.evict(now)
		t.mu.Unlock()
		if t.cfg.OnReject != nil {
			t.cfg.OnReject()
		}
		return retryAfter, false
	}

	e.count++
	t.evict(now)
	t.mu.Unlock()
	return 0, true
}

func (t *Throttle) remove(e *entry) {
	t.order.Remove(e.elem)
	delete(t.entries, e.userID)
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
