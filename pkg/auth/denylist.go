// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package auth

import (
	"sync"
	"time"
)

// Denylist holds revoked token identifiers (jti) until their natural expiry.
// It is fed by revocation events from the master auth service, which makes
// revocation instant across independently scaled services without any
// per-request call back to the master.
type Denylist struct {
	mu    sync.RWMutex
	items map[string]time.Time
	now   func() time.Time
}

// NewDenylist creates an empty denylist.
func NewDenylist() *Denylist {
	return &Denylist{items: make(map[string]time.Time), now: time.Now}
}

// Revoke blocks jti until the token would have expired anyway.
func (d *Denylist) Revoke(jti string, until time.Time) {
	if jti == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if existing, ok := d.items[jti]; !ok || until.After(existing) {
		d.items[jti] = until
	}
}

// IsRevoked reports whether jti is on the list.
func (d *Denylist) IsRevoked(jti string) bool {
	if jti == "" {
		return false
	}
	now := d.now()
	d.mu.RLock()
	until, ok := d.items[jti]
	d.mu.RUnlock()
	if !ok {
		return false
	}
	if now.After(until) {
		d.mu.Lock()
		delete(d.items, jti)
		d.mu.Unlock()
		return false
	}
	return true
}

// Size reports the number of tracked revocations (metrics/tests).
func (d *Denylist) Size() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.items)
}
