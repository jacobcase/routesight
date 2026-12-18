// Package health provides the central liveness object behind the systemd
// watchdog and CP serving state, decoupled from bbolt and Raft
// (docs/security-spec.md §Startup and runtime invariants).
package health

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jacobcase/routesight/go/internal/platform"
)

// State tracks serving status and safe-mode reasons without ever blocking on I/O.
type State struct {
	serving      atomic.Bool
	shuttingDwn  atomic.Bool
	watchdogOnce sync.Once
	mu           sync.RWMutex
	safeReasons  map[string]string
}

// New creates a health State (initially not serving).
func New() *State {
	return &State{safeReasons: make(map[string]string)}
}

// SetServing updates whether this CP node currently serves ControlPlane/PSKService on TCP.
func (s *State) SetServing(v bool) { s.serving.Store(v) }

// Serving reports the current serving state.
func (s *State) Serving() bool { return s.serving.Load() }

// SetShuttingDown marks the start of a graceful stop.
func (s *State) SetShuttingDown() { s.shuttingDwn.Store(true) }

// ShuttingDown reports whether a graceful stop is in progress.
func (s *State) ShuttingDown() bool { return s.shuttingDwn.Load() }

// SetSafeMode records or clears a safe-mode reason with detail text.
func (s *State) SetSafeMode(reason, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if detail == "" {
		delete(s.safeReasons, reason)
		return
	}
	s.safeReasons[reason] = detail
}

// ClearSafeMode removes a safe-mode reason.
func (s *State) ClearSafeMode(reason string) {
	s.mu.Lock()
	delete(s.safeReasons, reason)
	s.mu.Unlock()
}

// SafeModeReasons returns a copy of active safe-mode reasons -> details.
func (s *State) SafeModeReasons() map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]string, len(s.safeReasons))
	for k, v := range s.safeReasons {
		out[k] = v
	}
	return out
}

// InSafeMode reports whether any safe-mode reason holds.
func (s *State) InSafeMode() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.safeReasons) > 0
}

// HasSafeModeReason reports whether the specific safe-mode reason currently holds.
func (s *State) HasSafeModeReason(reason string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.safeReasons[reason]
	return ok
}

// StartWatchdog pings systemd WATCHDOG=1 every interval and sends RESTART_RESET=1
// once after 10 continuous minutes outside safe-mode and shutdown, continuing
// through graceful stop until ctx cancels. Safe to call more than once.
func (s *State) StartWatchdog(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	s.watchdogOnce.Do(func() {
		go func() {
			ping := time.NewTicker(interval)
			defer ping.Stop()
			var healthySince time.Time
			resetSent := false
			for {
				select {
				case <-ctx.Done():
					return
				case now := <-ping.C:
					_ = platform.NotifySystemd("WATCHDOG=1")
					if !resetSent {
						if s.InSafeMode() || s.ShuttingDown() {
							healthySince = time.Time{}
						} else {
							if healthySince.IsZero() {
								healthySince = now
							} else if now.Sub(healthySince) >= 10*time.Minute {
								_ = platform.NotifySystemd("RESTART_RESET=1")
								resetSent = true
							}
						}
					}
				}
			}
		}()
	})
}
