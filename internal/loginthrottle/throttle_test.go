package loginthrottle

import (
	"sync"
	"testing"
	"time"
)

// testClock is a manually advanced clock.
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

func TestKeyNormalization(t *testing.T) {
	for in, want := range map[string]string{
		"alice":     "alice",
		"  Alice  ": "alice",
		"ALICE":     "alice",
		"":          "",
		"bob\n":     "bob",
	} {
		if got := Key(in); got != want {
			t.Errorf("Key(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRetryAfterSeconds(t *testing.T) {
	for in, want := range map[time.Duration]int{
		0:                       1,
		-5 * time.Second:        1,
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

func TestLockoutAfterMaxAttempts(t *testing.T) {
	clock := newTestClock()
	th := New(Config{MaxAttempts: 3, Window: time.Minute, Lockout: 10 * time.Minute, Now: clock.Now})
	const key = "alice"

	for i := 1; i < 3; i++ {
		th.Fail(key)
		if _, ok := th.Allow(key); !ok {
			t.Fatalf("locked out after %d failures, want still allowed", i)
		}
	}
	th.Fail(key) // third failure reaches MaxAttempts
	retry, ok := th.Allow(key)
	if ok {
		t.Fatal("allowed after reaching MaxAttempts, want locked out")
	}
	if retry <= 0 || retry > 10*time.Minute {
		t.Fatalf("retryAfter = %v, want (0, 10m]", retry)
	}
	// A different key is unaffected.
	if _, ok := th.Allow("bob"); !ok {
		t.Fatal("unrelated key locked out")
	}
}

func TestLockoutExpires(t *testing.T) {
	clock := newTestClock()
	th := New(Config{MaxAttempts: 2, Window: time.Minute, Lockout: 5 * time.Minute, Now: clock.Now})
	const key = "alice"
	th.Fail(key)
	th.Fail(key)
	if _, ok := th.Allow(key); ok {
		t.Fatal("allowed while locked out")
	}
	// Attempts during the lockout do not extend it.
	clock.advance(4 * time.Minute)
	th.Fail(key)
	if _, ok := th.Allow(key); ok {
		t.Fatal("allowed before Lockout elapsed")
	}
	clock.advance(time.Minute)
	if _, ok := th.Allow(key); !ok {
		t.Fatal("still locked out after Lockout elapsed")
	}
	// The counter was forgotten: a single failure does not re-lock.
	th.Fail(key)
	if _, ok := th.Allow(key); !ok {
		t.Fatal("re-locked after lockout expired with one failure")
	}
}

func TestSuccessResets(t *testing.T) {
	clock := newTestClock()
	th := New(Config{MaxAttempts: 3, Window: time.Minute, Lockout: time.Minute, Now: clock.Now})
	const key = "alice"
	th.Fail(key)
	th.Fail(key)
	th.Reset(key)
	th.Fail(key)
	th.Fail(key)
	if _, ok := th.Allow(key); !ok {
		t.Fatal("locked out despite Reset, want failures discarded")
	}
}

func TestWindowDecaysFailures(t *testing.T) {
	clock := newTestClock()
	th := New(Config{MaxAttempts: 3, Window: time.Minute, Lockout: time.Minute, Now: clock.Now})
	const key = "alice"
	th.Fail(key)
	clock.advance(40 * time.Second)
	th.Fail(key)
	clock.advance(40 * time.Second) // 80s since windowStart: counter resets
	th.Fail(key)
	if _, ok := th.Allow(key); !ok {
		t.Fatal("locked out by failures spread beyond Window")
	}
}

func TestIdleEviction(t *testing.T) {
	clock := newTestClock()
	th := New(Config{MaxAttempts: 3, Window: time.Minute, Lockout: time.Minute, IdleTTL: time.Minute, Now: clock.Now})
	th.Fail("stale")
	clock.advance(2 * time.Minute)
	th.Fail("fresh") // triggers eviction of the idle entry
	if _, ok := th.entries["stale"]; ok {
		t.Fatal("idle entry not evicted")
	}
	if _, ok := th.entries["fresh"]; !ok {
		t.Fatal("fresh entry evicted")
	}
}

func TestBoundedMemory(t *testing.T) {
	clock := newTestClock()
	const max = 10
	th := New(Config{MaxAttempts: 3, Window: time.Hour, Lockout: time.Minute, IdleTTL: time.Hour, MaxEntries: max, Now: clock.Now})
	for i := 0; i < 200; i++ {
		th.Fail(string(rune('a'+i%26)) + "-" + string(rune('0'+i/26)))
	}
	if got := len(th.entries); got > max {
		t.Fatalf("entries = %d, want <= %d", got, max)
	}
	// The most recently used key survives.
	th.Fail("newest")
	if _, ok := th.entries["newest"]; !ok {
		t.Fatal("most recent key evicted")
	}
	if got := len(th.entries); got > max {
		t.Fatalf("entries after add = %d, want <= %d", got, max)
	}
}

func TestConcurrentAccess(t *testing.T) {
	th := New(Config{MaxAttempts: 2, Window: time.Minute, Lockout: time.Minute, IdleTTL: time.Minute, MaxEntries: 3})
	keys := []string{"a", "b", "c", "d", "e"}
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				key := keys[(i+w)%len(keys)]
				th.Allow(key)
				th.Fail(key)
				if i%3 == 0 {
					th.Reset(key)
				}
			}
		}(w)
	}
	wg.Wait()
	if got := len(th.entries); got > 3 {
		t.Fatalf("entries = %d, want <= 3", got)
	}
}
