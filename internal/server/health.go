package server

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// readinessTimeout bounds the total time spent running readiness checks.
const readinessTimeout = 2 * time.Second

// handleHealthz reports that the process is alive.
func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeText(w, http.StatusOK, "ok")
}

// handleReadyz runs every registered readiness check and reports 503 with the
// names of the failing checks when any of them error.
func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), readinessTimeout)
	defer cancel()

	var failed []string
	for _, check := range s.checks {
		if err := check.fn(ctx); err != nil {
			failed = append(failed, check.name)
		}
	}
	if len(failed) > 0 {
		s.logger.Warn("readiness check failed", "checks", failed)
		writeText(w, http.StatusServiceUnavailable, "not ready: "+strings.Join(failed, ", "))
		return
	}
	writeText(w, http.StatusOK, "ok")
}

func writeText(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}
