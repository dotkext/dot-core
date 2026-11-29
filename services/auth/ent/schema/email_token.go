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

// EmailToken is a single-use, hashed token backing email verification,
// password reset and email-address changes.
type EmailToken struct{ ent.Schema }

func (EmailToken) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").MaxLen(36).Immutable().Unique(),
		// verify_email | reset_password | change_email
		field.String("kind").MaxLen(32).NotEmpty(),
		// SHA-256 of the random secret; plaintext never touches storage.
		field.String("token_hash").MaxLen(64).NotEmpty(),
		// Destination address for change_email tokens; empty otherwise.
		field.String("target").MaxLen(254).Default(""),
		field.Time("expires_at"),
		field.Time("used_at").Optional().Nillable(),
		field.Time("created_at").Default(time.Now).Immutable(),
		field.String("user_id"),
	}
}

func (EmailToken) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("user", User.Type).Ref("email_tokens").Unique().Required().Field("user_id"),
	}
}

func (EmailToken) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("token_hash").Unique(),
		index.Fields("user_id", "kind"),
		index.Fields("expires_at"),
	}
}
