// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package core

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dotcore/dot-core/pkg/auth"
	"github.com/dotcore/dot-core/pkg/errors"
	"github.com/dotcore/dot-core/services/auth/ent"
	"github.com/dotcore/dot-core/services/auth/ent/apikey"
)

// CreateAPIKeyInput describes a requested machine credential.
type CreateAPIKeyInput struct {
	Name   string
	Scopes []string
	TTL    time.Duration
}

// CreateAPIKey mints a scoped API key for the authenticated user. The plaintext
// secret is returned once and never persisted.
func (s *Service) CreateAPIKey(ctx context.Context, in CreateAPIKeyInput) (*ent.APIKey, string, error) {
	claims, err := auth.RequireUser(ctx)
	if err != nil {
		return nil, "", err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, "", errors.Invalid("invalid_api_key_name", "api key name is required")
	}
	if len(name) > 128 {
		return nil, "", errors.Invalid("invalid_api_key_name", "api key name is too long")
	}

	ttl := in.TTL
	if ttl <= 0 {
		ttl = s.cfg.APIKeyDefaultTTL
	}

	prefixHex := uuid.NewString()[:8]
	prefix := "dot_" + prefixHex + "_"
	secret, err := auth.RandomToken(32)
	if err != nil {
		return nil, "", internalError("random_failed", err)
	}
	plaintext := prefix + secret

	now := s.now()
	expiresAt := now.Add(ttl)
	key, err := s.client.APIKey.Create().
		SetID(uuid.NewString()).
		SetName(name).
		SetPrefix(prefix).
		SetKeyHash(hashToken(plaintext)).
		SetScopes(marshalScopes(in.Scopes)).
		SetUserID(claims.Subject).
		SetExpiresAt(expiresAt).
		Save(ctx)
	if err != nil {
		return nil, "", internalError("api_key_create_failed", err)
	}
	s.audit(ctx, claims.Subject, "api_key.created", key.ID, "", map[string]string{"name": name})
	return key, plaintext, nil
}

// RevokeAPIKey disables a key owned by the authenticated user.
func (s *Service) RevokeAPIKey(ctx context.Context, id string) (bool, error) {
	claims, err := auth.RequireUser(ctx)
	if err != nil {
		return false, err
	}
	key, err := s.client.APIKey.Query().
		Where(apikey.IDEQ(id), apikey.UserIDEQ(claims.Subject)).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return false, errors.NotFound("api_key_not_found", "api key does not exist")
		}
		return false, internalError("api_key_lookup_failed", err)
	}
	if key.RevokedAt != nil {
		return true, nil
	}
	if _, err := s.client.APIKey.UpdateOneID(key.ID).
		SetRevokedAt(s.now()).
		Save(ctx); err != nil {
		return false, internalError("api_key_revoke_failed", err)
	}
	s.audit(ctx, claims.Subject, "api_key.revoked", key.ID, "", nil)
	return true, nil
}

func apiKeyPrefix(token string) (string, bool) {
	if !strings.HasPrefix(token, "dot_") {
		return "", false
	}
	parts := strings.SplitN(token, "_", 3)
	if len(parts) != 3 || parts[1] == "" {
		return "", false
	}
	return parts[0] + "_" + parts[1] + "_", true
}
