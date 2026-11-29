// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

// Package health provides readiness and liveness endpoints with a registry of
// dependency checks. Every service gets the same behavior through bootstrap.
package health

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"
)

// Check is a named dependency probe. It must return quickly and respect ctx.
type Check func(context.Context) error

// Registry aggregates dependency checks for readiness reports.
type Registry struct {
	mu     sync.RWMutex
	checks map[string]Check
	ready  bool
}

// New creates a registry marked ready by default. Bootstrap flips readiness
// off during shutdown so load balancers stop routing before the process exits.
func New() *Registry {
	return &Registry{checks: make(map[string]Check), ready: true}
}

// Add registers or replaces a named check.
func (r *Registry) Add(name string, check Check) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checks[name] = check
}

// SetReady controls the readiness gate.
func (r *Registry) SetReady(ready bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ready = ready
}

// LiveHandler reports process liveness. It never touches dependencies: a slow
// database must not cause the orchestrator to restart healthy processes.
func (r *Registry) LiveHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
}

type report struct {
	Status string            `json:"status"`
	Checks map[string]string `json:"checks,omitempty"`
}

// ReadyHandler runs every check and reports readiness.
func (r *Registry) ReadyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.RLock()
		ready := r.ready
		checks := make(map[string]Check, len(r.checks))
		for name, check := range r.checks {
			checks[name] = check
		}
		r.mu.RUnlock()

		ctx, cancel := context.WithTimeout(req.Context(), 3*time.Second)
		defer cancel()

		rep := report{Status: "ok", Checks: map[string]string{}}
		status := http.StatusOK
		if !ready {
			rep.Status = "draining"
			status = http.StatusServiceUnavailable
		}
		for name, check := range checks {
			if err := check(ctx); err != nil {
				rep.Checks[name] = err.Error()
				rep.Status = "degraded"
				status = http.StatusServiceUnavailable
				continue
			}
			rep.Checks[name] = "ok"
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(rep)
	})
}
