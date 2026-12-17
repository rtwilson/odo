package api

import (
	"context"
	"net/http"
	"time"
)

type resourceCheckStatus struct {
	Enabled       bool                 `json:"enabled"`
	Interval      string               `json:"interval"`
	Running       bool                 `json:"running"`
	LastAttemptAt string               `json:"last_attempt_at,omitempty"`
	Trigger       string               `json:"trigger,omitempty"`
	LastCheck     *resourceSourceCheck `json:"last_check,omitempty"`
	LastError     string               `json:"last_error,omitempty"`
}

func (s *Server) recordSourceCheck(result resourceSourceCheck, err error, trigger string) {
	s.sourceCheckStatusMu.Lock()
	defer s.sourceCheckStatusMu.Unlock()
	s.sourceCheckStatus.Running = false
	s.sourceCheckStatus.LastAttemptAt = time.Now().UTC().Format(time.RFC3339)
	s.sourceCheckStatus.Trigger = trigger
	s.sourceCheckStatus.LastError = ""
	s.sourceCheckStatus.LastCheck = nil
	if err != nil {
		s.sourceCheckStatus.LastError = "Source check failed; check server configuration and retry."
		return
	}
	s.sourceCheckStatus.LastCheck = &result
}

func (s *Server) getResourceSourceStatus(w http.ResponseWriter, r *http.Request) {
	s.sourceCheckStatusMu.RLock()
	status := s.sourceCheckStatus
	s.sourceCheckStatusMu.RUnlock()
	writeJSON(w, http.StatusOK, status)
}

// RunResourceSourceChecks checks once at startup and waits interval after each
// attempt. It only stages. Busy manual checks/settings updates are skipped.
// The caller starts this once and waits for it before closing the database.
func (s *Server) RunResourceSourceChecks(ctx context.Context, interval time.Duration) {
	s.sourceCheckStatusMu.Lock()
	s.sourceCheckStatus.Enabled = interval > 0
	s.sourceCheckStatus.Interval = interval.String()
	s.sourceCheckStatusMu.Unlock()
	if interval <= 0 {
		return
	}
	for {
		if ctx.Err() != nil {
			return
		}
		if s.resourceSourcesMu.TryLock() {
			_, err := s.checkResourceSourcesLocked(ctx, "automatic")
			s.resourceSourcesMu.Unlock()
			if err != nil && ctx.Err() == nil {
				s.logger.Warn("automatic resource source check failed")
			}
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
