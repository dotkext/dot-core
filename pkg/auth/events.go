// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package auth

import (
	"context"

	"google.golang.org/protobuf/proto"

	busv1 "github.com/dotcore/dot-core/gen/dot/bus/v1"
)

// Event bus contract between the master auth service and its consumers.
// These strings are public API: changing them is a breaking change.
const (
	// StreamAuth is the JetStream stream owning identity events.
	StreamAuth = "DOT_AUTH"
	// SubjectRevocations carries RevocationEvent envelopes.
	SubjectRevocations = "dot.auth.revocations"
	// SubjectUsers carries UserEvent envelopes.
	SubjectUsers = "dot.auth.users"
)

// DenylistHandler returns a bus handler that applies revocation events to a
// local denylist. Wire it once per service; the bus guarantees delivery.
func DenylistHandler(denylist *Denylist) func(context.Context, *busv1.EventEnvelope) error {
	return func(_ context.Context, env *busv1.EventEnvelope) error {
		event := &busv1.RevocationEvent{}
		if err := proto.Unmarshal(env.Payload, event); err != nil {
			return err
		}
		denylist.Revoke(event.Jti, event.ExpiresAt.AsTime())
		return nil
	}
}
