package blobgc

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TabbyML/protobay/internal/storage"
)

type fakeRefs struct {
	mu      sync.Mutex
	digests [][]byte
	err     error
	onScan  func()
}

func (f *fakeRefs) ScanBlobReferences(_ context.Context, fn func(digest []byte) error) error {
	f.mu.Lock()
	err := f.err
	onScan := f.onScan
	digests := append([][]byte(nil), f.digests...)
	f.mu.Unlock()
	if onScan != nil {
		onScan()
	}
	if err != nil {
		return err
	}
	for _, d := range digests {
		if err := fn(d); err != nil {
			return err
		}
	}
	return nil
}

type fakeBlobs struct {
	mu       sync.Mutex
	blobs    map[string]storage.BlobInfo
	listErr  error
	delErr   map[string]error
	deleted  []string
	onList   func()
	onDelete func(key string)
}

func newFakeBlobs(items ...storage.BlobInfo) *fakeBlobs {
	m := make(map[string]storage.BlobInfo, len(items))
	for _, b := range items {
		m[b.Key] = b
	}
	return &fakeBlobs{blobs: m}
}

func (f *fakeBlobs) List(_ context.Context) ([]storage.BlobInfo, error) {
	f.mu.Lock()
	err := f.listErr
	onList := f.onList
	out := make([]storage.BlobInfo, 0, len(f.blobs))
	for _, b := range f.blobs {
		out = append(out, b)
	}
	f.mu.Unlock()
	if onList != nil {
		onList()
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (f *fakeBlobs) Delete(_ context.Context, key string) error {
	f.mu.Lock()
	onDelete := f.onDelete
	err := f.delErr[key]
	if err == nil {
		delete(f.blobs, key)
		f.deleted = append(f.deleted, key)
	}
	f.mu.Unlock()
	if onDelete != nil {
		onDelete(key)
	}
	return err
}

func (f *fakeBlobs) has(key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.blobs[key]
	return ok
}

func (f *fakeBlobs) put(b storage.BlobInfo) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.blobs[b.Key] = b
}

// syncBuffer is a goroutine-safe bytes.Buffer for slog output in -race tests.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestFilterCandidatesRespectsGraceAndReferences(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	grace := time.Hour
	blobs := []storage.BlobInfo{
		{Key: "old-orphan", Size: 100, ModTime: now.Add(-2 * time.Hour)},
		{Key: "exact-cutoff", Size: 200, ModTime: now.Add(-grace)},
		{Key: "fresh-orphan", Size: 300, ModTime: now.Add(-30 * time.Minute)},
		{Key: "future-orphan", Size: 400, ModTime: now.Add(time.Minute)},
		{Key: "old-referenced", Size: 500, ModTime: now.Add(-72 * time.Hour)},
	}
	referenced := map[string]struct{}{"old-referenced": {}}

	got := FilterCandidates(blobs, referenced, now, grace)
	if len(got) != 1 || got[0].Key != "old-orphan" {
		t.Fatalf("FilterCandidates(grace=1h) = %+v, want only old-orphan", got)
	}

	gotZero := FilterCandidates(blobs, referenced, now, 0)
	keys := make(map[string]bool)
	for _, b := range gotZero {
		keys[b.Key] = true
	}
	if len(gotZero) != 3 || !keys["old-orphan"] || !keys["exact-cutoff"] || !keys["fresh-orphan"] {
		t.Fatalf("FilterCandidates(grace=0) = %+v, want old-orphan, exact-cutoff, fresh-orphan", gotZero)
	}
}

func TestRunnerPlanAndRunOnce(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	refDigest := []byte{0xaa, 0xbb, 0xcc}
	refKey := hex.EncodeToString(refDigest)

	var order []string
	refs := &fakeRefs{
		digests: [][]byte{refDigest},
		onScan:  func() { order = append(order, "scan") },
	}
	blobs := newFakeBlobs(
		storage.BlobInfo{Key: refKey, Size: 10, ModTime: now.Add(-48 * time.Hour)},
		storage.BlobInfo{Key: "orphan-old", Size: 42, ModTime: now.Add(-25 * time.Hour)},
		storage.BlobInfo{Key: "orphan-fresh", Size: 99, ModTime: now.Add(-10 * time.Minute)},
	)
	blobs.onList = func() { order = append(order, "list") }

	r := New(refs, blobs)
	r.now = func() time.Time { return now }

	res, err := r.RunOnce(context.Background(), 24*time.Hour)
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if len(order) != 2 || order[0] != "list" || order[1] != "scan" {
		t.Fatalf("call order = %v, want [list scan]", order)
	}
	if res.Scanned != 3 || res.Referenced != 1 || res.Candidates != 1 || res.Deleted != 1 || res.DeletedBytes != 42 || len(res.Errors) != 0 {
		t.Fatalf("unexpected Result: %+v", res)
	}
	if blobs.has("orphan-old") {
		t.Fatal("orphan-old was not deleted")
	}
	if !blobs.has("orphan-fresh") {
		t.Fatal("orphan-fresh was deleted despite grace window")
	}
	if !blobs.has(refKey) {
		t.Fatal("referenced blob was deleted")
	}
}

func TestRunnerErrors(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

	t.Run("negative grace", func(t *testing.T) {
		r := New(&fakeRefs{}, newFakeBlobs())
		if _, err := r.Plan(context.Background(), -time.Second); err == nil {
			t.Fatal("Plan accepted negative grace")
		}
	})

	t.Run("list error", func(t *testing.T) {
		blobs := newFakeBlobs()
		blobs.listErr = errors.New("boom list")
		r := New(&fakeRefs{}, blobs)
		if _, err := r.RunOnce(context.Background(), time.Hour); err == nil || !strings.Contains(err.Error(), "boom list") {
			t.Fatalf("RunOnce err = %v, want boom list", err)
		}
	})

	t.Run("scan error", func(t *testing.T) {
		refs := &fakeRefs{err: errors.New("boom scan")}
		r := New(refs, newFakeBlobs())
		if _, err := r.RunOnce(context.Background(), time.Hour); err == nil || !strings.Contains(err.Error(), "boom scan") {
			t.Fatalf("RunOnce err = %v, want boom scan", err)
		}
	})

	t.Run("partial delete error continues", func(t *testing.T) {
		blobs := newFakeBlobs(
			storage.BlobInfo{Key: "bad", Size: 10, ModTime: now.Add(-2 * time.Hour)},
			storage.BlobInfo{Key: "good", Size: 25, ModTime: now.Add(-2 * time.Hour)},
		)
		blobs.delErr = map[string]error{"bad": errors.New("permission denied")}
		r := New(&fakeRefs{}, blobs)
		r.now = func() time.Time { return now }

		res, err := r.RunOnce(context.Background(), time.Hour)
		if err != nil {
			t.Fatalf("RunOnce unexpected error: %v", err)
		}
		if res.Deleted != 1 || res.DeletedBytes != 25 || len(res.Errors) != 1 || res.Errors[0].Key != "bad" {
			t.Fatalf("unexpected partial Result: %+v", res)
		}
		if blobs.has("good") || !blobs.has("bad") {
			t.Fatalf("unexpected store state: good=%v bad=%v", blobs.has("good"), blobs.has("bad"))
		}
	})
}

func TestRunLoopDisabledWhenIntervalNonPositive(t *testing.T) {
	var listCalls int
	blobs := newFakeBlobs()
	blobs.onList = func() { listCalls++ }
	r := New(&fakeRefs{}, blobs)

	var logBuf syncBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	for _, interval := range []time.Duration{0, -time.Second} {
		done := make(chan struct{})
		go func() {
			r.RunLoop(context.Background(), interval, time.Hour, logger)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatalf("RunLoop(interval=%s) did not return immediately", interval)
		}
	}
	if listCalls != 0 {
		t.Fatalf("listCalls = %d, want 0 when disabled", listCalls)
	}
	if st := r.LastStatus(); st.Runs != 0 || st.Status != "" {
		t.Fatalf("LastStatus = %+v, want zero value", st)
	}
	if logBuf.String() != "" {
		t.Fatalf("unexpected log output when disabled: %q", logBuf.String())
	}
}

func TestRunLoopPeriodicExecutionGraceAndCleanShutdown(t *testing.T) {
	now := time.Now().UTC()
	refDigest := []byte{0x01, 0x02}
	refKey := hex.EncodeToString(refDigest)

	blobs := newFakeBlobs(
		storage.BlobInfo{Key: refKey, Size: 50, ModTime: now.Add(-48 * time.Hour)},
		storage.BlobInfo{Key: "orphan-1", Size: 120, ModTime: now.Add(-48 * time.Hour)},
		storage.BlobInfo{Key: "fresh", Size: 80, ModTime: now},
	)
	refs := &fakeRefs{digests: [][]byte{refDigest}}
	r := New(refs, blobs)

	var logBuf syncBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		r.RunLoop(ctx, 15*time.Millisecond, time.Hour, logger)
		close(done)
	}()

	// Wait for first pass to reclaim orphan-1.
	waitUntil(t, 2*time.Second, func() bool {
		return r.LastStatus().Runs >= 1 && !blobs.has("orphan-1")
	})

	// Add a second old orphan; verify a subsequent periodic tick reclaims it too.
	blobs.put(storage.BlobInfo{Key: "orphan-2", Size: 230, ModTime: now.Add(-48 * time.Hour)})
	waitUntil(t, 2*time.Second, func() bool {
		return !blobs.has("orphan-2")
	})

	// Fresh orphan and referenced blob must remain untouched across all ticks.
	if !blobs.has("fresh") {
		t.Fatal("fresh orphan was deleted despite grace window")
	}
	if !blobs.has(refKey) {
		t.Fatal("referenced blob was deleted")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunLoop did not exit after context cancellation")
	}

	st := r.LastStatus()
	if st.Runs < 2 || st.Status != "ok" || st.Err != nil || st.Time.IsZero() {
		t.Fatalf("LastStatus = %+v, want >=2 runs with status=ok", st)
	}
	logs := logBuf.String()
	for _, want := range []string{
		"blob gc started",
		"blob gc completed",
		"status=ok",
		"reclaimed_bytes=120",
		"reclaimed_bytes=230",
		"blob gc stopped",
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs missing %q:\n%s", want, logs)
		}
	}
}

func TestRunLoopLogsPartialAndScanErrors(t *testing.T) {
	now := time.Now().UTC()
	blobs := newFakeBlobs(
		storage.BlobInfo{Key: "bad", Size: 10, ModTime: now.Add(-48 * time.Hour)},
	)
	blobs.delErr = map[string]error{"bad": errors.New("disk full")}
	refs := &fakeRefs{}
	r := New(refs, blobs)

	var logBuf syncBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		r.RunLoop(ctx, 15*time.Millisecond, time.Hour, logger)
		close(done)
	}()

	waitUntil(t, 2*time.Second, func() bool {
		return r.LastStatus().Runs >= 1
	})
	if got := r.LastStatus().Status; got != "partial" {
		t.Fatalf("status after delete error = %q, want partial", got)
	}

	refs.mu.Lock()
	refs.err = errors.New("db unavailable")
	refs.mu.Unlock()
	prevRuns := r.LastStatus().Runs
	waitUntil(t, 2*time.Second, func() bool {
		return r.LastStatus().Runs > prevRuns && r.LastStatus().Status == "error"
	})

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunLoop did not exit after cancel")
	}

	logs := logBuf.String()
	for _, want := range []string{"status=partial", "disk full", "status=error", "db unavailable", "blob gc stopped"} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs missing %q:\n%s", want, logs)
		}
	}
}

func TestRunLoopStopsMidDeleteOnCancel(t *testing.T) {
	now := time.Now().UTC()
	ctx, cancel := context.WithCancel(context.Background())

	blobs := newFakeBlobs(
		storage.BlobInfo{Key: "a", Size: 10, ModTime: now.Add(-48 * time.Hour)},
		storage.BlobInfo{Key: "b", Size: 10, ModTime: now.Add(-48 * time.Hour)},
		storage.BlobInfo{Key: "c", Size: 10, ModTime: now.Add(-48 * time.Hour)},
	)
	blobs.onDelete = func(_ string) {
		// Cancel after the first delete; remaining deletes should be skipped.
		cancel()
	}

	r := New(&fakeRefs{}, blobs)
	var logBuf syncBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	done := make(chan struct{})
	go func() {
		r.RunLoop(ctx, 10*time.Millisecond, time.Hour, logger)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunLoop did not exit cleanly after mid-delete cancel")
	}

	blobs.mu.Lock()
	delCount := len(blobs.deleted)
	blobs.mu.Unlock()
	if delCount != 1 {
		t.Fatalf("deleted %d blobs after cancel on first delete, want 1", delCount)
	}
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("timed out waiting for condition")
}

// mockLockerRefs wraps fakeRefs and implements AdvisoryLocker for unit tests.
type mockLockerRefs struct {
	*fakeRefs

	mu          sync.Mutex
	acquire     bool
	lockErr     error
	calls       int
	keys        []int64
	activeLocks int
	unlocked    int
}

func (m *mockLockerRefs) WithAdvisoryLock(ctx context.Context, key int64, fn func(context.Context) error) (bool, error) {
	m.mu.Lock()
	m.calls++
	m.keys = append(m.keys, key)
	acquire := m.acquire
	lockErr := m.lockErr
	if lockErr == nil && acquire {
		m.activeLocks++
	}
	m.mu.Unlock()

	if lockErr != nil {
		return false, lockErr
	}
	if !acquire {
		return false, nil
	}
	defer func() {
		m.mu.Lock()
		m.activeLocks--
		m.unlocked++
		m.mu.Unlock()
	}()
	return true, fn(ctx)
}

func (m *mockLockerRefs) stats() (calls int, keys []int64, activeLocks, unlocked int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls, append([]int64(nil), m.keys...), m.activeLocks, m.unlocked
}

func TestRunLoopAdvisoryLock(t *testing.T) {
	t.Run("skips cleanly when another replica holds lock", func(t *testing.T) {
		now := time.Now().UTC()
		var listCalls int
		blobs := newFakeBlobs(
			storage.BlobInfo{Key: "orphan-1", Size: 100, ModTime: now.Add(-48 * time.Hour)},
		)
		blobs.onList = func() { listCalls++ }

		locker := &mockLockerRefs{fakeRefs: &fakeRefs{}, acquire: false}
		r := New(locker, blobs)

		var onRunCalled bool
		r.SetOnRun(func(string, Result) { onRunCalled = true })

		var logBuf syncBuffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			r.RunLoop(ctx, 10*time.Millisecond, time.Hour, logger)
			close(done)
		}()

		waitUntil(t, 2*time.Second, func() bool {
			calls, _, _, _ := locker.stats()
			return calls >= 2
		})

		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("RunLoop did not exit after cancel")
		}

		calls, keys, activeLocks, unlocked := locker.stats()
		if calls < 2 {
			t.Fatalf("lock calls = %d, want >= 2", calls)
		}
		for _, k := range keys {
			if k != blobGCLockKey {
				t.Fatalf("advisory lock key = %#x, want %#x", k, blobGCLockKey)
			}
		}
		if activeLocks != 0 || unlocked != 0 {
			t.Fatalf("activeLocks=%d unlocked=%d, want 0/0", activeLocks, unlocked)
		}
		if listCalls != 0 {
			t.Fatalf("blobs.List called %d times while lock held by another replica, want 0", listCalls)
		}
		if !blobs.has("orphan-1") {
			t.Fatal("orphan-1 was deleted despite lock not acquired")
		}
		if st := r.LastStatus(); st.Runs != 0 || st.Err != nil {
			t.Fatalf("LastStatus = %+v, want zero runs and nil err when skipped", st)
		}
		if onRunCalled {
			t.Fatal("onRun called when GC sweep was skipped")
		}
		if logs := logBuf.String(); !strings.Contains(logs, "blob GC skipped: another replica holds lock") {
			t.Fatalf("logs missing skip message:\n%s", logs)
		}
	})

	t.Run("runs GC and releases lock when acquired", func(t *testing.T) {
		now := time.Now().UTC()
		blobs := newFakeBlobs(
			storage.BlobInfo{Key: "orphan-1", Size: 120, ModTime: now.Add(-48 * time.Hour)},
		)
		locker := &mockLockerRefs{fakeRefs: &fakeRefs{}, acquire: true}
		r := New(locker, blobs)

		var logBuf syncBuffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			r.RunLoop(ctx, 10*time.Millisecond, time.Hour, logger)
			close(done)
		}()

		waitUntil(t, 2*time.Second, func() bool {
			return r.LastStatus().Runs >= 1 && !blobs.has("orphan-1")
		})

		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("RunLoop did not exit after cancel")
		}

		calls, keys, activeLocks, unlocked := locker.stats()
		if calls < 1 || unlocked != calls || activeLocks != 0 {
			t.Fatalf("lock stats calls=%d unlocked=%d active=%d", calls, unlocked, activeLocks)
		}
		for _, k := range keys {
			if k != blobGCLockKey {
				t.Fatalf("advisory lock key = %#x, want %#x", k, blobGCLockKey)
			}
		}
		st := r.LastStatus()
		if st.Status != "ok" || st.Err != nil {
			t.Fatalf("LastStatus = %+v, want status=ok nil err", st)
		}
		if logs := logBuf.String(); !strings.Contains(logs, "blob gc completed") {
			t.Fatalf("logs missing completion message:\n%s", logs)
		}
	})

	t.Run("records error when lock acquisition fails", func(t *testing.T) {
		now := time.Now().UTC()
		blobs := newFakeBlobs(
			storage.BlobInfo{Key: "orphan-1", Size: 120, ModTime: now.Add(-48 * time.Hour)},
		)
		locker := &mockLockerRefs{fakeRefs: &fakeRefs{}, lockErr: errors.New("lock connection lost")}
		r := New(locker, blobs)

		var logBuf syncBuffer
		logger := slog.New(slog.NewTextHandler(&logBuf, nil))

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			r.RunLoop(ctx, 10*time.Millisecond, time.Hour, logger)
			close(done)
		}()

		waitUntil(t, 2*time.Second, func() bool {
			return r.LastStatus().Runs >= 1
		})

		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("RunLoop did not exit after cancel")
		}

		if !blobs.has("orphan-1") {
			t.Fatal("orphan-1 was deleted despite lock error")
		}
		st := r.LastStatus()
		if st.Status != "error" || st.Err == nil || !strings.Contains(st.Err.Error(), "lock connection lost") {
			t.Fatalf("LastStatus = %+v, want error containing 'lock connection lost'", st)
		}
	})
}
