package writethrottle

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func TestRetryAfterSeconds(t *testing.T) {
	for in, want := range map[time.Duration]int{
		0:                       1,
		-5 * time.Second:        1,
		1 * time.Millisecond:    1,
		500 * time.Millisecond:  1,
		time.Second:             1,
		1500 * time.Millisecond: 2,
		60 * time.Second:        60,
	} {
		if got := RetryAfterSeconds(in); got != want {
			t.Errorf("RetryAfterSeconds(%v) = %d, want %d", in, got, want)
		}
	}
}

func TestFixedWindowAllowsUpToLimit(t *testing.T) {
	clock := newTestClock()
	th := New(Config{Requests: 3, Window: time.Minute, Now: clock.Now})

	for i := 1; i <= 3; i++ {
		retry, ok := th.Allow("user-1")
		if !ok || retry != 0 {
			t.Fatalf("attempt %d: got (%v, %v), want (0, true)", i, retry, ok)
		}
	}

	// Fourth attempt in the same window is refused with remaining duration.
	clock.advance(15 * time.Second)
	retry, ok := th.Allow("user-1")
	if ok {
		t.Fatal("4th attempt allowed, want refused")
	}
	if retry != 45*time.Second {
		t.Fatalf("retryAfter = %v, want 45s", retry)
	}

	// Refused attempts do not extend the fixed window.
	clock.advance(44 * time.Second)
	retry, ok = th.Allow("user-1")
	if ok || retry != time.Second {
		t.Fatalf("at 59s: got (%v, %v), want (1s, false)", retry, ok)
	}

	// At window boundary (60s), window resets and allows Requests again.
	clock.advance(time.Second)
	for i := 1; i <= 3; i++ {
		if retry, ok := th.Allow("user-1"); !ok || retry != 0 {
			t.Fatalf("new window attempt %d: got (%v, %v), want (0, true)", i, retry, ok)
		}
	}
	if _, ok := th.Allow("user-1"); ok {
		t.Fatal("4th attempt in new window allowed, want refused")
	}
}

func TestPerUserIsolation(t *testing.T) {
	clock := newTestClock()
	th := New(Config{Requests: 2, Window: time.Minute, Now: clock.Now})

	for i := 0; i < 2; i++ {
		if _, ok := th.Allow("user-alice"); !ok {
			t.Fatalf("alice attempt %d refused", i+1)
		}
	}
	if _, ok := th.Allow("user-alice"); ok {
		t.Fatal("alice over limit allowed")
	}

	// Different user IDs have independent budgets.
	for i := 0; i < 2; i++ {
		if _, ok := th.Allow("user-bob"); !ok {
			t.Fatalf("bob attempt %d refused", i+1)
		}
	}
	if _, ok := th.Allow("user-bob"); ok {
		t.Fatal("bob over limit allowed")
	}
}

func TestIdleEviction(t *testing.T) {
	clock := newTestClock()
	th := New(Config{Requests: 3, Window: time.Minute, IdleTTL: 2 * time.Minute, Now: clock.Now})

	th.Allow("stale")
	clock.advance(3 * time.Minute)
	th.Allow("fresh") // triggers idle eviction

	if _, ok := th.entries["stale"]; ok {
		t.Fatal("idle entry was not evicted")
	}
	if _, ok := th.entries["fresh"]; !ok {
		t.Fatal("fresh entry was evicted")
	}
}

func TestBoundedMemory(t *testing.T) {
	clock := newTestClock()
	const max = 10
	th := New(Config{Requests: 5, Window: time.Hour, IdleTTL: time.Hour, MaxEntries: max, Now: clock.Now})

	for i := 0; i < 200; i++ {
		th.Allow(fmt.Sprintf("user-%d", i))
	}
	if got := len(th.entries); got > max {
		t.Fatalf("entries = %d, want <= %d", got, max)
	}
	th.Allow("newest")
	if _, ok := th.entries["newest"]; !ok {
		t.Fatal("most recent key evicted")
	}
	if got := len(th.entries); got > max {
		t.Fatalf("entries after add = %d, want <= %d", got, max)
	}
}

func TestDefaultsAndWindowLongerThanDefaultIdleTTL(t *testing.T) {
	th := New(Config{Requests: 2, Window: time.Hour})
	if th.cfg.IdleTTL < time.Hour {
		t.Fatalf("IdleTTL = %v, want >= 1h when Window = 1h", th.cfg.IdleTTL)
	}
	def := New(Config{})
	if def.cfg.Requests != DefaultRequests || def.cfg.Window != DefaultWindow || def.cfg.MaxEntries != DefaultMaxEntries {
		t.Fatalf("unexpected defaults: %+v", def.cfg)
	}
}

func TestConcurrentAccess(t *testing.T) {
	const limit = 25
	clock := newTestClock()
	th := New(Config{Requests: limit, Window: time.Minute, IdleTTL: time.Minute, MaxEntries: 4, Now: clock.Now})

	// Exact count check for a single user under contention.
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if _, ok := th.Allow("hot-user"); ok {
					allowed.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	if got := allowed.Load(); got != limit {
		t.Fatalf("concurrent allowed = %d, want exact limit %d", got, limit)
	}

	// Eviction + multi-user contention under -race.
	keys := []string{"u1", "u2", "u3", "u4", "u5", "u6", "u7"}
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 300; i++ {
				th.Allow(keys[(i+g)%len(keys)])
			}
		}(g)
	}
	wg.Wait()
	if got := len(th.entries); got > 4 {
		t.Fatalf("entries = %d, want <= 4", got)
	}
}
