// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// APIKey is a scoped machine credential. The plaintext secret is shown once;
// only its SHA-256 hash and a visible prefix are stored.
type APIKey struct{ ent.Schema }

func (APIKey) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").MaxLen(36).Immutable().Unique(),
		field.String("name").MaxLen(128).NotEmpty(),
		field.String("prefix").MaxLen(32).NotEmpty(),
		field.String("key_hash").MaxLen(64).NotEmpty(),
		// JSON-encoded []string; stored as JSON text.
		field.String("scopes").Default("[]"),
		field.Time("created_at").Default(time.Now).Immutable(),
		field.Time("expires_at").Optional().Nillable(),
		field.Time("revoked_at").Optional().Nillable(),
		field.String("user_id"),
	}
}

func (APIKey) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("user", User.Type).Ref("api_keys").Unique().Required().Field("user_id"),
	}
}

func (APIKey) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("key_hash").Unique(),
		index.Fields("prefix"),
	}
}
