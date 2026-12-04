package upstream

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/icycodes/protobay/internal/storage"
)

type commitKey struct {
	registry string
	commitID string
}

func (k commitKey) String() string {
	return k.registry + "/" + k.commitID
}

type fetchResult struct {
	commit storage.ExternalCommit
	files  []storage.ExternalCommitFile
	deps   []storage.ExternalDep
}

type flightCall struct {
	done    chan struct{}
	res     fetchResult
	err     error
	waiters int
	cancel  context.CancelFunc
}

// singleflightGroup deduplicates concurrent fetches for the same (registry,
// commitID) while respecting per-caller context cancellation and detecting
// cross-goroutine wait-for cycles.
type singleflightGroup struct {
	mu        sync.Mutex
	calls     map[commitKey]*flightCall
	waitingOn map[commitKey]commitKey
}

func (g *singleflightGroup) do(
	ctx context.Context,
	caller commitKey,
	key commitKey,
	timeout time.Duration,
	fn func(ctx context.Context) (fetchResult, error),
) (fetchResult, error) {
	if err := ctx.Err(); err != nil {
		return fetchResult{}, err
	}

	g.mu.Lock()
	if g.calls == nil {
		g.calls = make(map[commitKey]*flightCall)
	}
	if g.waitingOn == nil {
		g.waitingOn = make(map[commitKey]commitKey)
	}

	if caller != (commitKey{}) {
		for cur := key; ; {
			if cur == caller {
				g.mu.Unlock()
				return fetchResult{}, fmt.Errorf("%w: %s", ErrDepCycle, key)
			}
			next, ok := g.waitingOn[cur]
			if !ok {
				break
			}
			cur = next
		}
		g.waitingOn[caller] = key
	}

	call, existing := g.calls[key]
	if existing {
		call.waiters++
		g.mu.Unlock()
	} else {
		flightCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		call = &flightCall{
			done:    make(chan struct{}),
			waiters: 1,
			cancel:  cancel,
		}
		g.calls[key] = call
		g.mu.Unlock()

		go func() {
			defer cancel()
			res, err := fn(flightCtx)
			g.mu.Lock()
			call.res = res
			call.err = err
			if g.calls[key] == call {
				delete(g.calls, key)
			}
			close(call.done)
			g.mu.Unlock()
		}()
	}

	defer func() {
		if caller != (commitKey{}) {
			g.mu.Lock()
			delete(g.waitingOn, caller)
			g.mu.Unlock()
		}
	}()

	select {
	case <-call.done:
		return call.res, call.err
	case <-ctx.Done():
		g.mu.Lock()
		call.waiters--
		if call.waiters == 0 {
			if g.calls[key] == call {
				delete(g.calls, key)
			}
			call.cancel()
		}
		g.mu.Unlock()
		return fetchResult{}, ctx.Err()
	}
}
