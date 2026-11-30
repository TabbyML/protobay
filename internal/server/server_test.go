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

	"github.com/icycodes/protobuf-registry/internal/config"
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
