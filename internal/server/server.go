// Package server hosts the protobay HTTP server: transport selection (TLS or h2c),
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

	"github.com/icycodes/protobay/internal/config"
)

// Server owns the HTTP mux, transport configuration, and health endpoints.
type Server struct {
	cfg            config.Server
	logger         *slog.Logger
	mux            *http.ServeMux
	checks         []readinessCheck
	metricsHandler http.Handler

	// addr and metricsAddr are the bound listen addresses. They are written by
	// Run before started is closed, so reads after <-started are synchronized.
	addr        string
	metricsAddr string
	started     chan struct{}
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

// SetMetricsHandler configures the HTTP handler served at /metrics when
// cfg.MetricsEnabled is true. If cfg.MetricsAddr is empty, /metrics is mounted
// on the main server mux; otherwise Run serves /metrics on a dedicated internal
// HTTP listener shut down cleanly with the main server. When cfg.MetricsEnabled
// is false, /metrics is not exposed.
func (s *Server) SetMetricsHandler(h http.Handler) {
	if !s.cfg.MetricsEnabled || h == nil {
		return
	}
	s.metricsHandler = h
	if s.cfg.MetricsAddr == "" {
		s.mux.Handle("/metrics", h)
	}
}

// MetricsAddr returns the bound listen address of the dedicated metrics
// listener, or "" when metrics are disabled or served on the main mux.
func (s *Server) MetricsAddr() string {
	return s.metricsAddr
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

	var (
		metricsLn  net.Listener
		metricsSrv *http.Server
	)
	if s.cfg.MetricsEnabled && s.cfg.MetricsAddr != "" && s.metricsHandler != nil {
		metricsLn, err = net.Listen("tcp", s.cfg.MetricsAddr)
		if err != nil {
			_ = ln.Close()
			return fmt.Errorf("server: listen metrics %s: %w", s.cfg.MetricsAddr, err)
		}
		metricsMux := http.NewServeMux()
		metricsMux.Handle("/metrics", s.metricsHandler)
		metricsSrv = &http.Server{
			Addr:              s.cfg.MetricsAddr,
			Handler:           metricsMux,
			ReadHeaderTimeout: 10 * time.Second,
		}
		s.metricsAddr = metricsLn.Addr().String()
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

	var metricsErrCh chan error
	if metricsSrv != nil {
		metricsErrCh = make(chan error, 1)
		go func() {
			metricsErrCh <- metricsSrv.Serve(metricsLn)
		}()
		s.logger.Info("metrics server listening", "addr", s.metricsAddr)
	}

	s.logger.Info("server listening",
		"addr", s.addr,
		"tls", tlsEnabled,
		"h2c", !tlsEnabled && s.cfg.H2C,
	)

	shutdownAll := func() error {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Duration(s.cfg.ShutdownTimeout))
		defer cancel()
		var errs []error
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			errs = append(errs, fmt.Errorf("server: shutdown: %w", err))
		}
		if metricsSrv != nil {
			if err := metricsSrv.Shutdown(shutdownCtx); err != nil {
				errs = append(errs, fmt.Errorf("server: metrics shutdown: %w", err))
			}
		}
		return errors.Join(errs...)
	}

	select {
	case <-ctx.Done():
		err := shutdownAll()
		<-errCh
		if metricsErrCh != nil {
			<-metricsErrCh
		}
		return err
	case err := <-errCh:
		if metricsSrv != nil {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Duration(s.cfg.ShutdownTimeout))
			_ = metricsSrv.Shutdown(shutdownCtx)
			cancel()
			<-metricsErrCh
		}
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case err := <-metricsErrCh:
		shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Duration(s.cfg.ShutdownTimeout))
		_ = httpSrv.Shutdown(shutdownCtx)
		cancel()
		<-errCh
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("server: metrics: %w", err)
	}
}
