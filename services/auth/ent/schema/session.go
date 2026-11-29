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

// Session is a refresh-token family member. Refresh tokens are opaque secrets;
// only their SHA-256 hash is stored. Rotation replaces one row with another in
// the same family, and presenting a revoked row is treated as token theft.
type Session struct{ ent.Schema }

func (Session) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").MaxLen(36).Immutable().Unique(),
		field.String("family_id").MaxLen(36).NotEmpty(),
		field.String("token_hash").MaxLen(64).NotEmpty(),
		field.String("user_agent").MaxLen(512).Default(""),
		field.String("ip").MaxLen(64).Default(""),
		field.Time("expires_at"),
		field.Time("revoked_at").Optional().Nillable(),
		field.String("replaced_by").MaxLen(36).Optional().Nillable(),
		// Access token minted with this session, so revocation can broadcast
		// its jti without waiting for expiry.
		field.String("last_jti").MaxLen(64).Optional().Nillable(),
		field.Time("last_jti_expires_at").Optional().Nillable(),
		field.Time("created_at").Default(time.Now).Immutable(),
		field.String("user_id"),
	}
}

func (Session) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("user", User.Type).Ref("sessions").Unique().Required().Field("user_id"),
	}
}

func (Session) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("token_hash").Unique(),
		index.Fields("family_id"),
		index.Fields("user_id"),
	}
}
