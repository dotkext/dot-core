// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// AuditLog records sensitive identity operations. Writes never fail the
// operation they describe.
type AuditLog struct{ ent.Schema }

func (AuditLog) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").MaxLen(36).Immutable().Unique(),
		// Subject id of the actor (user or service), empty for anonymous.
		field.String("actor").MaxLen(64).Default(""),
		field.String("action").MaxLen(64).NotEmpty(),
		field.String("target").MaxLen(128).Default(""),
		// JSON object with non-sensitive context.
		field.String("metadata").Default("{}"),
		field.String("ip").MaxLen(64).Default(""),
		field.Time("created_at").Default(time.Now).Immutable(),
	}
}

func (AuditLog) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("actor"),
		index.Fields("action"),
		index.Fields("created_at"),
	}
}
