// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
)

// Credential holds the argon2id password hash for a user. It is a separate table
// so credentials can be fetched only when needed and rotated independently.
type Credential struct{ ent.Schema }

func (Credential) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").MaxLen(36).Immutable().Unique(),
		field.String("password_hash").NotEmpty(),
		field.Time("updated_at").Default(time.Now).UpdateDefault(time.Now),
		field.String("user_id"),
	}
}

func (Credential) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("user", User.Type).Ref("credential").Unique().Required().Field("user_id"),
	}
}
