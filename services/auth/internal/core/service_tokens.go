// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package core

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dotcore/dot-core/pkg/auth"
	"github.com/dotcore/dot-core/pkg/errors"
	"github.com/dotcore/dot-core/services/auth/ent"
	"github.com/dotcore/dot-core/services/auth/ent/apikey"
	"github.com/dotcore/dot-core/services/auth/ent/serviceidentity"
	"github.com/dotcore/dot-core/services/auth/ent/servicenonce"
)

// ServiceTokenRequest is a signed challenge from a registered service.
type ServiceTokenRequest struct {
	ServiceName string
	Nonce       []byte
	IssuedAt    time.Time
	Signature   []byte
	Scopes      []string
}

// ServiceToken is the issued machine token.
type ServiceToken struct {
	AccessToken string
	ExpiresAt   time.Time
	ExpiresIn   int64
	Scopes      []string
}

// IssueServiceToken verifies a signed challenge and mints a short-lived service
// access token. It replaces static shared secrets between services.
func (s *Service) IssueServiceToken(ctx context.Context, in ServiceTokenRequest) (*ServiceToken, error) {
	name := strings.ToLower(strings.TrimSpace(in.ServiceName))
	identity, err := s.client.ServiceIdentity.Query().
		Where(serviceidentity.NameEQ(name)).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, errors.Unauthenticated("unknown_service", "service identity is not registered")
		}
		return nil, internalError("service_identity_lookup_failed", err)
	}
	if identity.Disabled {
		return nil, errors.PermissionDenied("service_disabled", "service identity is disabled")
	}
	if len(in.Nonce) < 16 {
		return nil, errors.Invalid("invalid_nonce", "nonce must be at least 16 bytes")
	}
	if len(in.Signature) != ed25519.SignatureSize {
		return nil, errors.Unauthenticated("invalid_challenge_signature", "challenge signature is malformed")
	}

	now := s.now()
	if in.IssuedAt.IsZero() {
		return nil, errors.Unauthenticated("invalid_challenge", "issued_at is required")
	}
	skew := now.Sub(in.IssuedAt)
	if skew < 0 {
		skew = -skew
	}
	if skew > s.clockSkew {
		return nil, errors.Unauthenticated("stale_challenge", "challenge is outside the allowed clock skew")
	}

	publicKey, err := base64.StdEncoding.DecodeString(identity.PublicKey)
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		return nil, errors.Internal("invalid_service_key", "registered service key is malformed")
	}
	message := auth.ServiceChallengeMessage(name, in.IssuedAt, in.Nonce)
	if !ed25519.Verify(ed25519.PublicKey(publicKey), message, in.Signature) {
		s.audit(ctx, name, "service_token.denied", name, "", map[string]string{"reason": "bad_signature"})
		return nil, errors.Unauthenticated("invalid_challenge_signature", "challenge signature does not match")
	}

	nonceHex := hex.EncodeToString(in.Nonce)
	if _, err := s.client.ServiceNonce.Create().
		SetID(uuid.NewString()).
		SetService(name).
		SetNonce(nonceHex).
		SetCreatedAt(now).
		Save(ctx); err != nil {
		if ent.IsConstraintError(err) {
			return nil, errors.Unauthenticated("nonce_replayed", "challenge nonce has already been used")
		}
		return nil, internalError("nonce_store_failed", err)
	}
	// Opportunistic cleanup of expired challenge nonces.
	if _, cleanupErr := s.client.ServiceNonce.Delete().
		Where(servicenonce.CreatedAtLT(now.Add(-2 * s.clockSkew))).
		Exec(ctx); cleanupErr != nil {
		s.audit(ctx, name, "nonce_cleanup_failed", "", "", nil)
	}

	granted := parseScopes(identity.Scopes)
	scopes, ok := subset(in.Scopes, granted)
	if !ok {
		return nil, errors.PermissionDenied("scope_not_granted", "requested scopes exceed the service registration")
	}

	access, _, expiresAt, err := s.signAccess(ctx, name, auth.KindService, name, scopes)
	if err != nil {
		return nil, err
	}
	s.audit(ctx, name, "service_token.issued", name, "", map[string]string{"scopes": strings.Join(scopes, ",")})
	return &ServiceToken{
		AccessToken: access,
		ExpiresAt:   expiresAt,
		ExpiresIn:   int64(s.cfg.AccessTTL.Seconds()),
		Scopes:      scopes,
	}, nil
}

// Introspection is the normalized view of an access token or API key.
type Introspection struct {
	Active    bool
	Kind      string
	Subject   string
	Service   string
	Scopes    []string
	ExpiresAt time.Time
	User      *ent.User
}

// Introspect reports token status. First-party services verify JWTs locally;
// this endpoint exists for gateways, third parties and legacy callers.
func (s *Service) Introspect(ctx context.Context, token string) (*Introspection, error) {
	now := s.now()

	if prefix, ok := apiKeyPrefix(token); ok {
		key, err := s.client.APIKey.Query().
			Where(
				// Prefix narrows the lookup; the hash proves possession.
				apikey.PrefixEQ(prefix),
				apikey.KeyHashEQ(hashToken(token)),
			).
			First(ctx)
		if err != nil {
			if ent.IsNotFound(err) {
				return &Introspection{Active: false}, nil
			}
			return nil, internalError("api_key_lookup_failed", err)
		}
		if key.RevokedAt != nil || (key.ExpiresAt != nil && !now.Before(*key.ExpiresAt)) {
			return &Introspection{Active: false}, nil
		}
		result := &Introspection{
			Active:  true,
			Kind:    "api_key",
			Subject: key.UserID,
			Scopes:  parseScopes(key.Scopes),
		}
		if key.ExpiresAt != nil {
			result.ExpiresAt = *key.ExpiresAt
		}
		if u, err := s.client.User.Get(ctx, key.UserID); err == nil {
			result.User = u
		}
		return result, nil
	}

	claims, err := s.verifier.Verify(ctx, token)
	if err != nil {
		return &Introspection{Active: false}, nil
	}
	if s.denylist.IsRevoked(claims.JTI) {
		return &Introspection{Active: false}, nil
	}
	if revocation, err := s.client.Revocation.Get(ctx, claims.JTI); err == nil && now.Before(revocation.ExpiresAt) {
		return &Introspection{Active: false}, nil
	}

	result := &Introspection{
		Active:    true,
		Kind:      claims.Kind,
		Subject:   claims.Subject,
		Service:   claims.Service,
		Scopes:    claims.Scopes,
		ExpiresAt: claims.ExpiresAt,
	}
	if claims.Kind == auth.KindUser {
		if u, err := s.client.User.Get(ctx, claims.Subject); err == nil {
			result.User = u
		}
	}
	return result, nil
}
