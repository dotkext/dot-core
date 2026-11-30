// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// ServiceIdentity is a non-human caller registered with the master. Services
// prove possession of their Ed25519 private key to obtain short-lived tokens.
type ServiceIdentity struct{ ent.Schema }

func (ServiceIdentity) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").MaxLen(36).Immutable().Unique(),
		field.String("name").MaxLen(128).NotEmpty(),
		// Base64-encoded Ed25519 public key (32 bytes).
		field.String("public_key").NotEmpty(),
		// JSON-encoded []string of granted scopes.
		field.String("scopes").Default("[]"),
		// AES-GCM sealed Postgres DSN, delivered to the service at startup so
		// its repository and deployment never embed a connection string.
		field.String("database_url_enc").Default(""),
		field.Bool("disabled").Default(false),
		field.Time("created_at").Default(time.Now).Immutable(),
	}
}

func (ServiceIdentity) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("name").Unique(),
	}
}
