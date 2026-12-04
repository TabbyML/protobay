package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/icycodes/protobay/internal/config"
)

func testConfig() config.Server {
	return config.Server{
		Addr:            "127.0.0.1:0",
		PublicHost:      "localhost:8080",
		H2C:             true,
		ShutdownTimeout: config.Duration(5 * time.Second),
		MaxRequestBytes: 1 << 20,
	}
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// startServer runs s.Run in the background and returns once the listener is
// bound. The returned cancel func triggers graceful shutdown.
func startServer(t *testing.T, cfg config.Server) (*Server, context.CancelFunc, <-chan error) {
	t.Helper()
	s := New(cfg, testLogger())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()

	select {
	case <-s.started:
	case err := <-done:
		cancel()
		t.Fatalf("server exited before listening: %v", err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("server did not start listening")
	}
	return s, cancel, done
}

func TestHealthz(t *testing.T) {
	s := New(testConfig(), testLogger())
	ts := httptest.NewServer(s.mux)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	body, _ := io.ReadAll(resp.Body)
	if got, want := string(body), "ok"; got != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
}

func TestReadyzPassing(t *testing.T) {
	s := New(testConfig(), testLogger())
	s.AddReadinessCheck("metadata", func(context.Context) error { return nil })
	ts := httptest.NewServer(s.mux)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
	body, _ := io.ReadAll(resp.Body)
	if got, want := string(body), "ok"; got != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
}

func TestReadyzFailing(t *testing.T) {
	s := New(testConfig(), testLogger())
	s.AddReadinessCheck("metadata", func(context.Context) error { return nil })
	s.AddReadinessCheck("blob", func(context.Context) error { return errors.New("disk full") })
	ts := httptest.NewServer(s.mux)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusServiceUnavailable)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "blob") {
		t.Fatalf("body = %q, want it to name failing check %q", body, "blob")
	}
	if strings.Contains(string(body), "metadata") {
		t.Fatalf("body = %q, want it to omit passing check %q", body, "metadata")
	}
}

func TestHealthzH2C(t *testing.T) {
	s, cancel, _ := startServer(t, testConfig())
	defer cancel()

	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	client := &http.Client{Transport: &http.Transport{Protocols: &protocols}}

	resp, err := client.Get("http://" + s.addr + "/healthz")
	if err != nil {
		t.Fatalf("h2c GET /healthz: %v", err)
	}
	defer resp.Body.Close()

	if resp.ProtoMajor != 2 {
		t.Fatalf("proto = %s, want HTTP/2", resp.Proto)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
	}
}

func TestRunGracefulShutdown(t *testing.T) {
	_, cancel, done := startServer(t, testConfig())

	// The server is listening; cancelling the context must shut it down cleanly.
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error on shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return within the shutdown timeout")
	}
}

func TestMetricsListenerModes(t *testing.T) {
	metricsHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("test_metric 1\n"))
	})

	t.Run("disabled", func(t *testing.T) {
		cfg := testConfig()
		cfg.MetricsEnabled = false
		cfg.MetricsAddr = "127.0.0.1:0"

		s := New(cfg, testLogger())
		s.SetMetricsHandler(metricsHandler)

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		<-s.started
		defer func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("shutdown: %v", err)
			}
		}()

		if s.MetricsAddr() != "" {
			t.Fatalf("MetricsAddr = %q, want empty when disabled", s.MetricsAddr())
		}
		resp, err := http.Get("http://" + s.addr + "/metrics")
		if err != nil {
			t.Fatalf("GET /metrics: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET /metrics status = %d, want 404", resp.StatusCode)
		}
	})

	t.Run("main mux", func(t *testing.T) {
		cfg := testConfig()
		cfg.MetricsEnabled = true
		cfg.MetricsAddr = ""

		s := New(cfg, testLogger())
		s.SetMetricsHandler(metricsHandler)

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		<-s.started
		defer func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("shutdown: %v", err)
			}
		}()

		if s.MetricsAddr() != "" {
			t.Fatalf("MetricsAddr = %q, want empty when mounted on main mux", s.MetricsAddr())
		}
		resp, err := http.Get("http://" + s.addr + "/metrics")
		if err != nil {
			t.Fatalf("GET /metrics: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "test_metric 1\n" {
			t.Fatalf("GET /metrics = %d %q, want 200 test_metric 1", resp.StatusCode, body)
		}
	})

	t.Run("dedicated metrics_addr", func(t *testing.T) {
		cfg := testConfig()
		cfg.MetricsEnabled = true
		cfg.MetricsAddr = "127.0.0.1:0"

		s := New(cfg, testLogger())
		s.SetMetricsHandler(metricsHandler)

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		<-s.started

		mAddr := s.MetricsAddr()
		if mAddr == "" || mAddr == s.addr {
			cancel()
			t.Fatalf("MetricsAddr = %q (main=%q), want dedicated address", mAddr, s.addr)
		}

		// Main mux must not expose /metrics.
		mainResp, err := http.Get("http://" + s.addr + "/metrics")
		if err != nil {
			cancel()
			t.Fatalf("GET main /metrics: %v", err)
		}
		_ = mainResp.Body.Close()
		if mainResp.StatusCode != http.StatusNotFound {
			cancel()
			t.Fatalf("main /metrics status = %d, want 404", mainResp.StatusCode)
		}

		// Dedicated listener serves /metrics.
		resp, err := http.Get("http://" + mAddr + "/metrics")
		if err != nil {
			cancel()
			t.Fatalf("GET dedicated /metrics: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "test_metric 1\n" {
			cancel()
			t.Fatalf("dedicated /metrics = %d %q, want 200 test_metric 1", resp.StatusCode, body)
		}

		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Run shutdown error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Run did not shut down cleanly")
		}
	})
}
