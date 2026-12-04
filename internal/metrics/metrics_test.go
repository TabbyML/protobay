package metrics

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"buf.build/gen/go/bufbuild/registry/connectrpc/go/buf/registry/owner/v1/ownerv1connect"
	ownerv1 "buf.build/gen/go/bufbuild/registry/protocolbuffers/go/buf/registry/owner/v1"
	"connectrpc.com/connect"
)

func TestPrometheusTextFormat(t *testing.T) {
	reg := New()
	reg.ObserveRPC("/buf.registry.module.v1.ModuleService/CreateModules", "ok", 7*time.Millisecond)
	reg.ObserveRPC("/buf.registry.module.v1.ModuleService/CreateModules", "ok", 300*time.Millisecond)
	reg.ObserveRPC("/buf.registry.module.v1.ModuleService/CreateModules", "permission_denied", 15*time.Second)
	reg.IncWriteRateLimited()
	reg.IncWriteRateLimited()
	reg.ObserveBlobGC("ok", 4096)
	reg.ObserveBlobGC("partial", 1024)
	reg.ObserveBlobGC("error", -5) // negative bytes ignored

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	reg.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != ContentType {
		t.Fatalf("Content-Type = %q, want %q", got, ContentType)
	}
	body := rec.Body.String()

	// Validate general Prometheus text 0.0.4 line syntax.
	helpRe := regexp.MustCompile(`^# HELP [a-zA-Z_:][a-zA-Z0-9_:]* .+$`)
	typeRe := regexp.MustCompile(`^# TYPE [a-zA-Z_:][a-zA-Z0-9_:]* (counter|gauge|histogram|summary|untyped)$`)
	sampleRe := regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*(\{[a-zA-Z_][a-zA-Z0-9_]*="([^"\\]|\\["\\n])*"(,[a-zA-Z_][a-zA-Z0-9_]*="([^"\\]|\\["\\n])*")*\})? [+-]?([0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?|NaN|[+-]?Inf)$`)

	if !strings.HasSuffix(body, "\n") {
		t.Fatal("metrics body must end with newline")
	}
	for i, line := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "# HELP "):
			if !helpRe.MatchString(line) {
				t.Errorf("line %d invalid HELP: %q", i+1, line)
			}
		case strings.HasPrefix(line, "# TYPE "):
			if !typeRe.MatchString(line) {
				t.Errorf("line %d invalid TYPE: %q", i+1, line)
			}
		default:
			if !sampleRe.MatchString(line) {
				t.Errorf("line %d invalid sample: %q", i+1, line)
			}
		}
	}

	// Verify expected metric samples and cumulative bucket values.
	wants := []string{
		`# TYPE protobay_rpc_requests_total counter`,
		`protobay_rpc_requests_total{procedure="/buf.registry.module.v1.ModuleService/CreateModules",code="ok"} 2`,
		`protobay_rpc_requests_total{procedure="/buf.registry.module.v1.ModuleService/CreateModules",code="permission_denied"} 1`,
		`# TYPE protobay_rpc_duration_seconds histogram`,
		`protobay_rpc_duration_seconds_bucket{procedure="/buf.registry.module.v1.ModuleService/CreateModules",le="0.005"} 0`,
		`protobay_rpc_duration_seconds_bucket{procedure="/buf.registry.module.v1.ModuleService/CreateModules",le="0.01"} 1`,
		`protobay_rpc_duration_seconds_bucket{procedure="/buf.registry.module.v1.ModuleService/CreateModules",le="0.25"} 1`,
		`protobay_rpc_duration_seconds_bucket{procedure="/buf.registry.module.v1.ModuleService/CreateModules",le="0.5"} 2`,
		`protobay_rpc_duration_seconds_bucket{procedure="/buf.registry.module.v1.ModuleService/CreateModules",le="10"} 2`,
		`protobay_rpc_duration_seconds_bucket{procedure="/buf.registry.module.v1.ModuleService/CreateModules",le="+Inf"} 3`,
		`protobay_rpc_duration_seconds_count{procedure="/buf.registry.module.v1.ModuleService/CreateModules"} 3`,
		`protobay_write_rate_limited_total 2`,
		`protobay_blob_gc_runs_total{outcome="error"} 1`,
		`protobay_blob_gc_runs_total{outcome="ok"} 1`,
		`protobay_blob_gc_runs_total{outcome="partial"} 1`,
		`protobay_blob_gc_reclaimed_bytes_total 5120`,
	}
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("missing expected line %q in:\n%s", want, body)
		}
	}

	// Verify sum is ~15.307s.
	const sumPrefix = `protobay_rpc_duration_seconds_sum{procedure="/buf.registry.module.v1.ModuleService/CreateModules"} `
	var foundSum bool
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, sumPrefix) {
			val, err := strconv.ParseFloat(strings.TrimPrefix(line, sumPrefix), 64)
			if err != nil {
				t.Fatalf("parse sum %q: %v", line, err)
			}
			if val < 15.306 || val > 15.308 {
				t.Fatalf("duration sum = %v, want ~15.307", val)
			}
			foundSum = true
		}
	}
	if !foundSum {
		t.Fatalf("missing duration sum line in:\n%s", body)
	}
}

func TestHandlerMethodsAndLabelEscaping(t *testing.T) {
	reg := New()
	reg.ObserveBlobGC("weird\"\\\noutcome", 12)

	// HEAD returns 200 with Content-Type and empty body.
	rec := httptest.NewRecorder()
	reg.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/metrics", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("HEAD status=%d len=%d, want 200 and empty body", rec.Code, rec.Body.Len())
	}
	if got := rec.Header().Get("Content-Type"); got != ContentType {
		t.Fatalf("HEAD Content-Type = %q, want %q", got, ContentType)
	}

	// POST returns 405.
	rec = httptest.NewRecorder()
	reg.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/metrics", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", rec.Code)
	}

	// Label escaping in GET body.
	rec = httptest.NewRecorder()
	reg.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	wantEscaped := `protobay_blob_gc_runs_total{outcome="weird\"\\\noutcome"} 1`
	if !strings.Contains(rec.Body.String(), wantEscaped) {
		t.Fatalf("expected escaped label %q in:\n%s", wantEscaped, rec.Body.String())
	}
}

func TestConcurrentUpdatesUnderRace(t *testing.T) {
	reg := New()
	const workers = 16
	const iters = 200

	var wg sync.WaitGroup
	wg.Add(workers + 2)

	for w := range workers {
		go func(id int) {
			defer wg.Done()
			proc := "/svc.Test/Method" + strconv.Itoa(id%4)
			for i := range iters {
				code := "ok"
				if i%5 == 0 {
					code = "invalid_argument"
				}
				reg.ObserveRPC(proc, code, time.Duration(i)*time.Millisecond)
				if i%10 == 0 {
					reg.IncWriteRateLimited()
				}
				if i%20 == 0 {
					reg.ObserveBlobGC("ok", 100)
				}
			}
		}(w)
	}

	// Concurrent scrapes while writers mutate counters and histograms.
	for range 2 {
		go func() {
			defer wg.Done()
			h := reg.Handler()
			for range 50 {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
				if rec.Code != http.StatusOK {
					t.Errorf("scrape status = %d", rec.Code)
				}
			}
		}()
	}

	wg.Wait()

	rec := httptest.NewRecorder()
	reg.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()

	// Total writes: workers * iters / 10 = 16 * 20 = 320.
	if !strings.Contains(body, "protobay_write_rate_limited_total 320\n") {
		t.Fatalf("unexpected write_rate_limited_total in:\n%s", body)
	}
	// Total GC runs: 16 * 10 = 160, bytes = 16000.
	if !strings.Contains(body, `protobay_blob_gc_runs_total{outcome="ok"} 160`+"\n") {
		t.Fatalf("unexpected blob_gc_runs_total in:\n%s", body)
	}
	if !strings.Contains(body, "protobay_blob_gc_reclaimed_bytes_total 16000\n") {
		t.Fatalf("unexpected blob_gc_reclaimed_bytes_total in:\n%s", body)
	}
	// Each of 4 procedures got 4*200 = 800 observations.
	for i := range 4 {
		wantCount := `protobay_rpc_duration_seconds_count{procedure="/svc.Test/Method` + strconv.Itoa(i) + `"} 800`
		if !strings.Contains(body, wantCount) {
			t.Fatalf("missing %q in:\n%s", wantCount, body)
		}
	}
}

type stubUserService struct {
	ownerv1connect.UnimplementedUserServiceHandler
	err error
}

func (s *stubUserService) GetCurrentUser(_ context.Context, _ *connect.Request[ownerv1.GetCurrentUserRequest]) (*connect.Response[ownerv1.GetCurrentUserResponse], error) {
	if s.err != nil {
		return nil, s.err
	}
	return connect.NewResponse(&ownerv1.GetCurrentUserResponse{}), nil
}

func TestConnectInterceptorRecording(t *testing.T) {
	reg := New()
	stub := &stubUserService{}

	mux := http.NewServeMux()
	mux.Handle(ownerv1connect.NewUserServiceHandler(stub, connect.WithInterceptors(reg.Interceptor())))
	mux.Handle("/metrics", reg.Handler())

	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := ownerv1connect.NewUserServiceClient(srv.Client(), srv.URL)
	if _, err := client.GetCurrentUser(context.Background(), connect.NewRequest(&ownerv1.GetCurrentUserRequest{})); err != nil {
		t.Fatalf("GetCurrentUser ok: %v", err)
	}

	stub.err = connect.NewError(connect.CodeUnauthenticated, errors.New("no token"))
	if _, err := client.GetCurrentUser(context.Background(), connect.NewRequest(&ownerv1.GetCurrentUserRequest{})); err == nil {
		t.Fatal("expected unauthenticated error")
	}

	resp, err := srv.Client().Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	body := string(raw)

	const proc = ownerv1connect.UserServiceGetCurrentUserProcedure
	for _, want := range []string{
		`protobay_rpc_requests_total{procedure="` + proc + `",code="ok"} 1`,
		`protobay_rpc_requests_total{procedure="` + proc + `",code="unauthenticated"} 1`,
		`protobay_rpc_duration_seconds_count{procedure="` + proc + `"} 2`,
		`protobay_rpc_duration_seconds_bucket{procedure="` + proc + `",le="+Inf"} 2`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
}
