// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// SigningKey is a token-signing keypair. Private keys are encrypted at rest with
// the deployment master key, so every replica of the auth service can sign with
// the same keyset. Old keys stay published until their tokens expire.
type SigningKey struct{ ent.Schema }

func (SigningKey) Fields() []ent.Field {
	return []ent.Field{
		// Kid: the key id that appears in JWT headers and the JWKS document.
		field.String("id").MaxLen(64).Immutable().Unique(),
		field.String("algorithm").Default("EdDSA"),
		// AES-256-GCM sealed Ed25519 private key, base64 encoded.
		field.String("private_key_enc").NotEmpty(),
		// Public JWK, JSON encoded.
		field.String("public_jwk").NotEmpty(),
		field.Bool("active").Default(false),
		field.Time("created_at").Default(time.Now).Immutable(),
		// When set, the key is no longer used for signing but is still published
		// until this instant (access-token grace period).
		field.Time("retired_at").Optional().Nillable(),
	}
}

func (SigningKey) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("active"),
	}
}
