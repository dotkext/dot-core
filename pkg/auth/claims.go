// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

// Package auth is the verification side of the dot identity model.
//
// The master auth service mints short-lived signed JWTs and publishes its public
// keys as a JWKS document. Every service validates tokens locally with a cached
// key set, so authentication adds no network hop and never becomes a scaling
// bottleneck. Revocations are broadcast over the event bus and applied from a
// local denylist.
package auth

import (
	"context"
	"strings"
	"time"

	"github.com/dotcore/dot-core/pkg/errors"
)

const (
	// KindUser marks tokens minted for humans.
	KindUser = "user"
	// KindService marks tokens minted for service identities.
	KindService = "service"
	// TokenTypeAccess is the only token type accepted by the verifier.
	TokenTypeAccess = "access"
)

// Claims is the decoded, verified content of an access token.
type Claims struct {
	Subject   string    `json:"sub"`
	Issuer    string    `json:"iss"`
	Audience  []string  `json:"aud"`
	JTI       string    `json:"jti"`
	IssuedAt  time.Time `json:"iat"`
	ExpiresAt time.Time `json:"exp"`
	TokenType string    `json:"typ"`
	Kind      string    `json:"kind"`
	Service   string    `json:"svc,omitempty"`
	Scopes    []string  `json:"scopes,omitempty"`
	// Raw is the compact serialized token, forwarded when this process calls
	// another service on behalf of the caller.
	Raw string `json:"-"`
}

// HasScope reports whether the claim set grants scope. The wildcard "*" grants
// everything (reserved for trusted internal service identities).
func (c *Claims) HasScope(scope string) bool {
	if c == nil {
		return false
	}
	for _, s := range c.Scopes {
		if s == "*" || s == scope {
			return true
		}
	}
	return false
}

// RequireScopes verifies every requested scope is granted.
func (c *Claims) RequireScopes(scopes ...string) error {
	for _, scope := range scopes {
		if !c.HasScope(scope) {
			return errors.PermissionDenied("insufficient_scope",
				"token is missing required scope: "+scope)
		}
	}
	return nil
}

// HasAllScopes reports whether every scope is granted.
func (c *Claims) HasAllScopes(scopes []string) bool {
	for _, s := range scopes {
		if !c.HasScope(s) {
			return false
		}
	}
	return true
}

// IsService reports whether the token belongs to a service identity.
func (c *Claims) IsService() bool { return c != nil && c.Kind == KindService }

// Expired reports whether the token has expired at now.
func (c *Claims) Expired(now time.Time) bool { return !now.Before(c.ExpiresAt) }

type claimsKey struct{}
type tokenKey struct{}

// WithClaims stores verified claims in the context.
func WithClaims(ctx context.Context, claims *Claims) context.Context {
	return context.WithValue(ctx, claimsKey{}, claims)
}

// ClaimsFromContext returns verified claims, if the caller was authenticated.
func ClaimsFromContext(ctx context.Context) (*Claims, bool) {
	claims, ok := ctx.Value(claimsKey{}).(*Claims)
	return claims, ok
}

// ClaimsOf returns the claims or an unauthenticated error.
func ClaimsOf(ctx context.Context) (*Claims, error) {
	claims, ok := ClaimsFromContext(ctx)
	if !ok {
		return nil, errors.Unauthenticated("missing_token", "request is not authenticated")
	}
	return claims, nil
}

// WithRawToken stores the bearer token for outbound propagation.
func WithRawToken(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, tokenKey{}, token)
}

// RawTokenFromContext returns the caller's bearer token.
func RawTokenFromContext(ctx context.Context) (string, bool) {
	token, ok := ctx.Value(tokenKey{}).(string)
	return token, ok
}

// BearerToken extracts a bearer token from an Authorization header value.
func BearerToken(header string) (string, bool) {
	const prefix = "bearer "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return "", false
	}
	token := strings.TrimSpace(header[len(prefix):])
	if token == "" {
		return "", false
	}
	return token, true
}
