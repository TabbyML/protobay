// Package blobgc scans and deletes unreferenced content-addressed blobs older
// than a grace window, and runs the periodic GC loop used by `protobay serve`.
package blobgc

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/TabbyML/protobay/internal/storage"
)

// DefaultGrace is how old an unreferenced blob must be before GC deletes it.
// The window keeps blobs uploaded by a commit that has not yet been recorded
// in the metadata store.
const DefaultGrace = 24 * time.Hour

// blobGCLockKey is the fixed deterministic advisory lock key (ASCII "pbaybgc1")
// used to serialize scheduled blob GC sweeps across replicas when the metadata
// store implements AdvisoryLocker (e.g. PostgreSQL).
const blobGCLockKey int64 = 0x7062_6179_6267_6331

// AdvisoryLocker is an optional interface implemented by metadata stores
// (such as PostgreSQL) that support database-wide non-blocking advisory locks.
type AdvisoryLocker = storage.AdvisoryLocker

// RefScanner enumerates every blob digest referenced by metadata.
// storage.MetadataStore satisfies this interface.
type RefScanner interface {
	ScanBlobReferences(ctx context.Context, fn func(digest []byte) error) error
}

// BlobStore lists and deletes content-addressed blobs.
// storage.BlobStore satisfies this interface.
type BlobStore interface {
	List(ctx context.Context) ([]storage.BlobInfo, error)
	Delete(ctx context.Context, key string) error
}

// Plan holds the unreferenced blobs selected for deletion by a single scan.
type Plan struct {
	Scanned    int
	Referenced int
	Candidates []storage.BlobInfo
	Bytes      int64
}

// DeleteError pairs a blob key with the error returned by BlobStore.Delete.
type DeleteError struct {
	Key string
	Err error
}

// Result summarizes one GC pass.
type Result struct {
	Scanned      int
	Referenced   int
	Candidates   int
	Deleted      int
	DeletedBytes int64
	Errors       []DeleteError
	Duration     time.Duration
}

// LastRunStatus snapshots the outcome of the most recent periodic GC pass.
type LastRunStatus struct {
	Runs   int
	Time   time.Time
	Status string // "ok", "partial", "error", "cancelled", or "" before the first run
	Result Result
	Err    error
}

// Runner executes blob garbage collection against a metadata and blob store.
type Runner struct {
	meta  RefScanner
	blobs BlobStore
	now   func() time.Time

	mu     sync.RWMutex
	status LastRunStatus
	onRun  func(outcome string, res Result)
}

// SetOnRun registers an optional callback invoked after each periodic GC pass
// in RunLoop with the run outcome ("ok", "partial", "error", "cancelled") and
// its Result.
func (r *Runner) SetOnRun(fn func(outcome string, res Result)) {
	r.mu.Lock()
	r.onRun = fn
	r.mu.Unlock()
}

// New constructs a Runner backed by meta and blobs.
func New(meta RefScanner, blobs BlobStore) *Runner {
	return &Runner{
		meta:  meta,
		blobs: blobs,
		now:   time.Now,
	}
}

// Plan lists blobs first, then scans metadata references, and selects blobs
// that are unreferenced and strictly older than grace. Listing before scanning
// ensures a blob uploaded after the list is never a candidate; a commit
// recorded after the scan is protected by the grace window.
func (r *Runner) Plan(ctx context.Context, grace time.Duration) (Plan, error) {
	if grace < 0 {
		return Plan{}, errors.New("blobgc: grace must not be negative")
	}
	if err := ctx.Err(); err != nil {
		return Plan{}, err
	}
	all, err := r.blobs.List(ctx)
	if err != nil {
		return Plan{}, fmt.Errorf("list blobs: %w", err)
	}
	referenced := make(map[string]struct{})
	if err := r.meta.ScanBlobReferences(ctx, func(digest []byte) error {
		referenced[hex.EncodeToString(digest)] = struct{}{}
		return nil
	}); err != nil {
		return Plan{}, fmt.Errorf("scan blob references: %w", err)
	}

	candidates := FilterCandidates(all, referenced, r.now(), grace)
	var totalBytes int64
	for _, b := range candidates {
		totalBytes += b.Size
	}
	return Plan{
		Scanned:    len(all),
		Referenced: len(referenced),
		Candidates: candidates,
		Bytes:      totalBytes,
	}, nil
}

// FilterCandidates returns the blobs not present in referenced whose ModTime is
// strictly before now.Add(-grace). Blobs newer than (or at) the grace cutoff
// are never returned.
func FilterCandidates(blobs []storage.BlobInfo, referenced map[string]struct{}, now time.Time, grace time.Duration) []storage.BlobInfo {
	cutoff := now.Add(-grace)
	var out []storage.BlobInfo
	for _, b := range blobs {
		if _, ok := referenced[b.Key]; ok {
			continue
		}
		if !b.ModTime.Before(cutoff) {
			continue
		}
		out = append(out, b)
	}
	return out
}

// Delete removes every blob in plan, continuing past per-blob delete errors and
// stopping early if ctx is cancelled.
func (r *Runner) Delete(ctx context.Context, plan Plan) Result {
	res := Result{
		Scanned:    plan.Scanned,
		Referenced: plan.Referenced,
		Candidates: len(plan.Candidates),
	}
	for _, b := range plan.Candidates {
		if ctx.Err() != nil {
			break
		}
		if err := r.blobs.Delete(ctx, b.Key); err != nil {
			res.Errors = append(res.Errors, DeleteError{Key: b.Key, Err: err})
			continue
		}
		res.Deleted++
		res.DeletedBytes += b.Size
	}
	return res
}

// RunOnce plans and executes a single GC pass.
func (r *Runner) RunOnce(ctx context.Context, grace time.Duration) (Result, error) {
	start := r.now()
	plan, err := r.Plan(ctx, grace)
	if err != nil {
		return Result{Duration: r.now().Sub(start)}, err
	}
	res := r.Delete(ctx, plan)
	res.Duration = r.now().Sub(start)
	if res.Deleted+len(res.Errors) < len(plan.Candidates) {
		if err := ctx.Err(); err != nil {
			return res, err
		}
	}
	return res, nil
}

// RunLoop runs GC every interval until ctx is cancelled, logging counts,
// reclaimed bytes, and last-run status via logger. When interval <= 0 it returns
// immediately without starting a ticker.
func (r *Runner) RunLoop(ctx context.Context, interval, grace time.Duration, logger *slog.Logger) {
	if interval <= 0 {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	logger.Info("blob gc started", "interval", interval, "grace", grace)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			logger.Info("blob gc stopped")
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				logger.Info("blob gc stopped")
				return
			}
			r.runTick(ctx, grace, logger)
		}
	}
}

func (r *Runner) runTick(ctx context.Context, grace time.Duration, logger *slog.Logger) {
	var (
		res Result
		err error
	)
	if locker, ok := r.meta.(AdvisoryLocker); ok {
		acquired, lockErr := locker.WithAdvisoryLock(ctx, blobGCLockKey, func(lockCtx context.Context) error {
			var runErr error
			res, runErr = r.RunOnce(lockCtx, grace)
			return runErr
		})
		if lockErr == nil && !acquired {
			logger.Info("blob GC skipped: another replica holds lock")
			return
		}
		err = lockErr
	} else {
		res, err = r.RunOnce(ctx, grace)
	}
	ranAt := r.now()

	var status string
	switch {
	case err != nil:
		if ctx.Err() != nil {
			status = "cancelled"
			logger.Info("blob gc cancelled",
				"status", status,
				"deleted", res.Deleted,
				"reclaimed_bytes", res.DeletedBytes,
				"duration", res.Duration,
			)
		} else {
			status = "error"
			logger.Error("blob gc failed",
				"status", status,
				"error", err,
				"duration", res.Duration,
			)
		}
	case len(res.Errors) > 0:
		status = "partial"
		for _, de := range res.Errors {
			logger.Warn("blob gc delete failed", "key", de.Key, "error", de.Err)
		}
		logger.Warn("blob gc completed with errors",
			"status", status,
			"scanned", res.Scanned,
			"referenced", res.Referenced,
			"candidates", res.Candidates,
			"deleted", res.Deleted,
			"reclaimed_bytes", res.DeletedBytes,
			"errors", len(res.Errors),
			"duration", res.Duration,
		)
	default:
		status = "ok"
		logger.Info("blob gc completed",
			"status", status,
			"scanned", res.Scanned,
			"referenced", res.Referenced,
			"candidates", res.Candidates,
			"deleted", res.Deleted,
			"reclaimed_bytes", res.DeletedBytes,
			"duration", res.Duration,
		)
	}

	r.mu.Lock()
	r.status = LastRunStatus{
		Runs:   r.status.Runs + 1,
		Time:   ranAt,
		Status: status,
		Result: res,
		Err:    err,
	}
	onRun := r.onRun
	r.mu.Unlock()
	if onRun != nil {
		onRun(status, res)
	}
}

// LastStatus returns a snapshot of the most recent periodic GC run.
func (r *Runner) LastStatus() LastRunStatus {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s := r.status
	if len(s.Result.Errors) > 0 {
		s.Result.Errors = append([]DeleteError(nil), s.Result.Errors...)
	}
	return s
}
