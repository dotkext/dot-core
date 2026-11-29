// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package schema

import (
	"time"

	"entgo.io/ent"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
)

// ServiceNonce remembers consumed challenge nonces so a captured service-token
// request cannot be replayed.
type ServiceNonce struct{ ent.Schema }

func (ServiceNonce) Fields() []ent.Field {
	return []ent.Field{
		field.String("id").MaxLen(36).Immutable().Unique(),
		field.String("service").MaxLen(128).NotEmpty(),
		field.String("nonce").MaxLen(128).NotEmpty(),
		field.Time("created_at").Default(time.Now).Immutable(),
	}
}

func (ServiceNonce) Indexes() []ent.Index {
	return []ent.Index{
		index.Fields("service", "nonce").Unique(),
		index.Fields("created_at"),
	}
}
