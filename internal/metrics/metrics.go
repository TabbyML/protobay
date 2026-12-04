// Package metrics implements a lightweight, dependency-free Prometheus text
// exposition (v0.0.4) registry and ConnectRPC interceptor for protobay.
package metrics

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
)

// ContentType is the Prometheus text exposition format 0.0.4 MIME type.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// DefaultDurationBuckets matches Prometheus' standard RPC latency buckets (seconds).
var DefaultDurationBuckets = []float64{
	0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10,
}

type rpcCounterKey struct {
	procedure string
	code      string
}

type histogramSeries struct {
	mu      sync.Mutex
	buckets []uint64 // per-bucket counts (non-cumulative; accumulated on scrape)
	count   uint64
	sum     float64
}

func (h *histogramSeries) observe(bounds []float64, v float64) {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return
	}
	if v < 0 {
		v = 0
	}
	h.mu.Lock()
	h.count++
	h.sum += v
	for i, b := range bounds {
		if v <= b {
			h.buckets[i]++
			break
		}
	}
	h.mu.Unlock()
}

type histogramSnapshot struct {
	cumulative []uint64
	count      uint64
	sum        float64
}

func (h *histogramSeries) snapshot() histogramSnapshot {
	h.mu.Lock()
	defer h.mu.Unlock()
	cum := make([]uint64, len(h.buckets))
	var running uint64
	for i, c := range h.buckets {
		running += c
		cum[i] = running
	}
	return histogramSnapshot{
		cumulative: cum,
		count:      h.count,
		sum:        h.sum,
	}
}

// Registry holds all protobay Prometheus metrics. All methods are safe for
// concurrent use.
type Registry struct {
	buckets []float64

	rpcRequestsMu sync.RWMutex
	rpcRequests   map[rpcCounterKey]*atomic.Uint64

	rpcDurationMu sync.RWMutex
	rpcDuration   map[string]*histogramSeries

	writeRateLimited atomic.Uint64

	blobGCRunsMu sync.RWMutex
	blobGCRuns   map[string]*atomic.Uint64

	blobGCReclaimedBytes atomic.Uint64
}

// New constructs a Registry initialized with DefaultDurationBuckets.
func New() *Registry {
	return &Registry{
		buckets:     append([]float64(nil), DefaultDurationBuckets...),
		rpcRequests: make(map[rpcCounterKey]*atomic.Uint64),
		rpcDuration: make(map[string]*histogramSeries),
		blobGCRuns:  make(map[string]*atomic.Uint64),
	}
}

// ObserveRPC records one completed ConnectRPC request with its procedure name,
// Connect status code ("ok" or connect.Code.String()), and elapsed duration.
func (r *Registry) ObserveRPC(procedure, code string, duration time.Duration) {
	if r == nil {
		return
	}
	r.incRPCRequest(procedure, code)
	r.observeRPCDuration(procedure, duration.Seconds())
}

func (r *Registry) incRPCRequest(procedure, code string) {
	key := rpcCounterKey{procedure: procedure, code: code}
	r.rpcRequestsMu.RLock()
	c := r.rpcRequests[key]
	r.rpcRequestsMu.RUnlock()
	if c == nil {
		r.rpcRequestsMu.Lock()
		c = r.rpcRequests[key]
		if c == nil {
			c = &atomic.Uint64{}
			r.rpcRequests[key] = c
		}
		r.rpcRequestsMu.Unlock()
	}
	c.Add(1)
}

func (r *Registry) observeRPCDuration(procedure string, seconds float64) {
	r.rpcDurationMu.RLock()
	h := r.rpcDuration[procedure]
	r.rpcDurationMu.RUnlock()
	if h == nil {
		r.rpcDurationMu.Lock()
		h = r.rpcDuration[procedure]
		if h == nil {
			h = &histogramSeries{buckets: make([]uint64, len(r.buckets))}
			r.rpcDuration[procedure] = h
		}
		r.rpcDurationMu.Unlock()
	}
	h.observe(r.buckets, seconds)
}

// IncWriteRateLimited increments protobay_write_rate_limited_total by 1.
func (r *Registry) IncWriteRateLimited() {
	if r == nil {
		return
	}
	r.writeRateLimited.Add(1)
}

// ObserveBlobGC records one blob GC run outcome ("ok", "partial", "error",
// "cancelled") and adds positive reclaimedBytes to the reclaimed bytes counter.
func (r *Registry) ObserveBlobGC(outcome string, reclaimedBytes int64) {
	if r == nil {
		return
	}
	r.blobGCRunsMu.RLock()
	c := r.blobGCRuns[outcome]
	r.blobGCRunsMu.RUnlock()
	if c == nil {
		r.blobGCRunsMu.Lock()
		c = r.blobGCRuns[outcome]
		if c == nil {
			c = &atomic.Uint64{}
			r.blobGCRuns[outcome] = c
		}
		r.blobGCRunsMu.Unlock()
	}
	c.Add(1)
	if reclaimedBytes > 0 {
		r.blobGCReclaimedBytes.Add(uint64(reclaimedBytes))
	}
}

// Interceptor returns a Connect server interceptor that records request counts
// and latency histograms for unary and streaming RPC handlers.
func (r *Registry) Interceptor() connect.Interceptor {
	return &rpcInterceptor{reg: r}
}

type rpcInterceptor struct {
	reg *Registry
}

func (i *rpcInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		start := time.Now()
		resp, err := next(ctx, req)
		code := "ok"
		if err != nil {
			code = connect.CodeOf(err).String()
		}
		i.reg.ObserveRPC(req.Spec().Procedure, code, time.Since(start))
		return resp, err
	}
}

func (i *rpcInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (i *rpcInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		start := time.Now()
		err := next(ctx, conn)
		code := "ok"
		if err != nil {
			code = connect.CodeOf(err).String()
		}
		i.reg.ObserveRPC(conn.Spec().Procedure, code, time.Since(start))
		return err
	}
}

// Handler returns an http.Handler serving all registered metrics in Prometheus
// text exposition format 0.0.4.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var buf bytes.Buffer
		_ = r.WritePrometheus(&buf)
		w.Header().Set("Content-Type", ContentType)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if req.Method != http.MethodHead {
			_, _ = w.Write(buf.Bytes())
		}
	})
}

// WritePrometheus writes all metrics in deterministic Prometheus text format 0.0.4.
func (r *Registry) WritePrometheus(w io.Writer) error {
	var buf bytes.Buffer

	// 1. protobay_blob_gc_reclaimed_bytes_total
	buf.WriteString("# HELP protobay_blob_gc_reclaimed_bytes_total Total number of bytes reclaimed by blob garbage collection.\n")
	buf.WriteString("# TYPE protobay_blob_gc_reclaimed_bytes_total counter\n")
	fmt.Fprintf(&buf, "protobay_blob_gc_reclaimed_bytes_total %d\n", r.blobGCReclaimedBytes.Load())

	// 2. protobay_blob_gc_runs_total
	buf.WriteString("# HELP protobay_blob_gc_runs_total Total number of scheduled blob garbage collection runs by outcome.\n")
	buf.WriteString("# TYPE protobay_blob_gc_runs_total counter\n")
	for _, s := range r.snapshotBlobGCRuns() {
		fmt.Fprintf(&buf, "protobay_blob_gc_runs_total{outcome=\"%s\"} %d\n", escapeLabelValue(s.outcome), s.value)
	}

	// 3. protobay_rpc_duration_seconds
	buf.WriteString("# HELP protobay_rpc_duration_seconds Duration of ConnectRPC requests in seconds.\n")
	buf.WriteString("# TYPE protobay_rpc_duration_seconds histogram\n")
	for _, s := range r.snapshotRPCDuration() {
		proc := escapeLabelValue(s.procedure)
		for i, bound := range r.buckets {
			fmt.Fprintf(&buf, "protobay_rpc_duration_seconds_bucket{procedure=\"%s\",le=\"%s\"} %d\n",
				proc, formatFloat(bound), s.snap.cumulative[i])
		}
		fmt.Fprintf(&buf, "protobay_rpc_duration_seconds_bucket{procedure=\"%s\",le=\"+Inf\"} %d\n",
			proc, s.snap.count)
		fmt.Fprintf(&buf, "protobay_rpc_duration_seconds_sum{procedure=\"%s\"} %s\n",
			proc, formatFloat(s.snap.sum))
		fmt.Fprintf(&buf, "protobay_rpc_duration_seconds_count{procedure=\"%s\"} %d\n",
			proc, s.snap.count)
	}

	// 4. protobay_rpc_requests_total
	buf.WriteString("# HELP protobay_rpc_requests_total Total number of ConnectRPC requests handled.\n")
	buf.WriteString("# TYPE protobay_rpc_requests_total counter\n")
	for _, s := range r.snapshotRPCRequests() {
		fmt.Fprintf(&buf, "protobay_rpc_requests_total{procedure=\"%s\",code=\"%s\"} %d\n",
			escapeLabelValue(s.key.procedure), escapeLabelValue(s.key.code), s.value)
	}

	// 5. protobay_write_rate_limited_total
	buf.WriteString("# HELP protobay_write_rate_limited_total Total number of write requests rejected by the per-user write rate limiter.\n")
	buf.WriteString("# TYPE protobay_write_rate_limited_total counter\n")
	fmt.Fprintf(&buf, "protobay_write_rate_limited_total %d\n", r.writeRateLimited.Load())

	_, err := w.Write(buf.Bytes())
	return err
}

type gcRunSample struct {
	outcome string
	value   uint64
}

func (r *Registry) snapshotBlobGCRuns() []gcRunSample {
	r.blobGCRunsMu.RLock()
	samples := make([]gcRunSample, 0, len(r.blobGCRuns))
	for outcome, c := range r.blobGCRuns {
		samples = append(samples, gcRunSample{outcome: outcome, value: c.Load()})
	}
	r.blobGCRunsMu.RUnlock()
	slices.SortFunc(samples, func(a, b gcRunSample) int {
		return cmp.Compare(a.outcome, b.outcome)
	})
	return samples
}

type rpcRequestSample struct {
	key   rpcCounterKey
	value uint64
}

func (r *Registry) snapshotRPCRequests() []rpcRequestSample {
	r.rpcRequestsMu.RLock()
	samples := make([]rpcRequestSample, 0, len(r.rpcRequests))
	for k, c := range r.rpcRequests {
		samples = append(samples, rpcRequestSample{key: k, value: c.Load()})
	}
	r.rpcRequestsMu.RUnlock()
	slices.SortFunc(samples, func(a, b rpcRequestSample) int {
		if c := cmp.Compare(a.key.procedure, b.key.procedure); c != 0 {
			return c
		}
		return cmp.Compare(a.key.code, b.key.code)
	})
	return samples
}

type rpcDurationSample struct {
	procedure string
	snap      histogramSnapshot
}

func (r *Registry) snapshotRPCDuration() []rpcDurationSample {
	r.rpcDurationMu.RLock()
	type entry struct {
		procedure string
		series    *histogramSeries
	}
	entries := make([]entry, 0, len(r.rpcDuration))
	for proc, h := range r.rpcDuration {
		entries = append(entries, entry{procedure: proc, series: h})
	}
	r.rpcDurationMu.RUnlock()
	slices.SortFunc(entries, func(a, b entry) int {
		return cmp.Compare(a.procedure, b.procedure)
	})
	samples := make([]rpcDurationSample, len(entries))
	for i, e := range entries {
		samples[i] = rpcDurationSample{
			procedure: e.procedure,
			snap:      e.series.snapshot(),
		}
	}
	return samples
}

func formatFloat(v float64) string {
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// escapeLabelValue escapes \, ", and \n per Prometheus text exposition format 0.0.4.
func escapeLabelValue(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
