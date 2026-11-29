// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/field"
)

// Revocation records revoked token ids for introspection. Distributed services
// receive the same information through the event bus denylist.
type Revocation struct{ ent.Schema }

func (Revocation) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").MaxLen(64).Immutable().Unique(),
		field.Time("expires_at"),
		field.String("reason").MaxLen(64).Default(""),
		field.Time("created_at").Default(time.Now).Immutable(),
	}
}
