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

// User is a human identity.
//
// Emails and usernames are stored lowercased; authentication normalizes input
// the same way. Both columns are uniquely indexed.
type User struct{ ent.Schema }

func (User) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").MaxLen(36).Immutable().Unique(),
		field.String("email").MaxLen(254).NotEmpty(),
		field.String("username").MaxLen(64).NotEmpty(),
		field.String("display_name").MaxLen(128).Default(""),
		// active | disabled | deleted
		field.String("status").MaxLen(16).Default("active"),
		// Nil until the address is verified. Marks implicit trust when email
		// verification is not required at registration.
		field.Time("email_verified_at").Optional().Nillable(),
		// Set when the account is anonymized; the row remains as a tombstone.
		field.Time("deleted_at").Optional().Nillable(),
		field.Time("created_at").Default(time.Now).Immutable(),
		field.Time("updated_at").Default(time.Now).UpdateDefault(time.Now),
	}
}

func (User) Edges() []ent.Edge {
	return []ent.Edge{
		edge.To("credential", Credential.Type).Unique(),
		edge.To("sessions", Session.Type),
		edge.To("api_keys", APIKey.Type),
		edge.To("email_tokens", EmailToken.Type),
	}
}

func (User) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("email").Unique(),
		index.Fields("username").Unique(),
	}
}
