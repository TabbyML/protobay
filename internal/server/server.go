// Package server hosts the pbsr HTTP server: transport selection (TLS or h2c),
// the shared mux, health endpoints, and graceful shutdown.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/icycodes/protobuf-registry/internal/config"
)

// Server owns the HTTP mux, transport configuration, and health endpoints.
type Server struct {
	cfg    config.Server
	logger *slog.Logger
	mux    *http.ServeMux
	checks []readinessCheck

	// addr is the bound listen address. It is written by Run before started is
	// closed, so reads after <-started are synchronized.
	addr    string
	started chan struct{}
}

type readinessCheck struct {
	name string
	fn   func(context.Context) error
}

// New builds a Server from cfg. A nil logger falls back to slog.Default.
func New(cfg config.Server, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		cfg:     cfg,
		logger:  logger,
		mux:     http.NewServeMux(),
		started: make(chan struct{}),
	}
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux.HandleFunc("/readyz", s.handleReadyz)
	return s
}

// Handle registers an HTTP handler on the server's mux.
func (s *Server) Handle(pattern string, h http.Handler) {
	s.mux.Handle(pattern, h)
}

// AddReadinessCheck registers a named readiness check run by /readyz.
func (s *Server) AddReadinessCheck(name string, fn func(context.Context) error) {
	s.checks = append(s.checks, readinessCheck{name: name, fn: fn})
}

// Run listens on cfg.Addr and serves until ctx is cancelled or the listener
// fails. On cancellation it performs a graceful shutdown bounded by
// cfg.ShutdownTimeout. TLS is used when both cert_file and key_file are set;
// otherwise plaintext HTTP/1.1 is served, with prior-knowledge h2c added when
// cfg.H2C is true.
func (s *Server) Run(ctx context.Context) error {
	handler := http.Handler(s.mux)
	if s.cfg.MaxRequestBytes > 0 {
		handler = http.MaxBytesHandler(handler, s.cfg.MaxRequestBytes)
	}
	httpSrv := &http.Server{
		Addr:              s.cfg.Addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	tlsEnabled := s.cfg.TLS.CertFile != "" && s.cfg.TLS.KeyFile != ""
	if !tlsEnabled && s.cfg.H2C {
		var protocols http.Protocols
		protocols.SetHTTP1(true)
		protocols.SetUnencryptedHTTP2(true)
		httpSrv.Protocols = &protocols
	}

	ln, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return fmt.Errorf("server: listen %s: %w", s.cfg.Addr, err)
	}
	s.addr = ln.Addr().String()
	close(s.started)

	errCh := make(chan error, 1)
	go func() {
		if tlsEnabled {
			errCh <- httpSrv.ServeTLS(ln, s.cfg.TLS.CertFile, s.cfg.TLS.KeyFile)
		} else {
			errCh <- httpSrv.Serve(ln)
		}
	}()

	s.logger.Info("server listening",
		"addr", s.addr,
		"tls", tlsEnabled,
		"h2c", !tlsEnabled && s.cfg.H2C,
	)

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Duration(s.cfg.ShutdownTimeout))
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("server: shutdown: %w", err)
		}
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
