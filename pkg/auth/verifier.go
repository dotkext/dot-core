// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"

	"github.com/dotcore/dot-core/pkg/errors"
)

// Sentinel verification errors. Codes are stable and shared across services.
var (
	ErrMissingToken = errors.Unauthenticated("missing_token", "authorization token is required")
	ErrInvalidToken = errors.Unauthenticated("invalid_token", "token is invalid or expired")
	ErrRevokedToken = errors.Unauthenticated("revoked_token", "token has been revoked")
)

// Verifier validates access tokens against a key source. It is safe for
// concurrent use and intended to be a long-lived process-wide singleton.
type Verifier struct {
	issuer   string
	audience string
	skew     time.Duration
	source   keySource
	now      func() time.Time
}

// keySource supplies the current key set. Remote sources refresh internally.
type keySource interface {
	Keys(ctx context.Context) (jwk.Set, error)
}

type refreshingSource interface {
	Refresh(ctx context.Context) (jwk.Set, error)
}

// VerifierOption customizes verification.
type VerifierOption func(*Verifier)

// WithClockSkew tolerates bounded clock drift between services.
func WithClockSkew(d time.Duration) VerifierOption {
	return func(v *Verifier) { v.skew = d }
}

// WithClock injects a clock (tests).
func WithClock(fn func() time.Time) VerifierOption {
	return func(v *Verifier) { v.now = fn }
}

// NewRemoteVerifier fetches the JWKS document from url and caches it. Unknown
// key ids trigger an immediate refresh so key rotation is picked up without a
// restart and without polling.
func NewRemoteVerifier(ctx context.Context, jwksURL, issuer, audience string, opts ...VerifierOption) (*Verifier, error) {
	if jwksURL == "" {
		return nil, fmt.Errorf("auth: jwks url is required for a remote verifier")
	}
	src := &remoteSource{
		url:    jwksURL,
		client: &http.Client{Timeout: 5 * time.Second},
		ttl:    10 * time.Minute,
	}
	if _, err := src.Refresh(ctx); err != nil {
		return nil, err
	}
	v := &Verifier{
		issuer:   issuer,
		audience: audience,
		skew:     30 * time.Second,
		source:   src,
		now:      time.Now,
	}
	for _, opt := range opts {
		opt(v)
	}
	return v, nil
}

// NewLocalVerifier verifies against keys produced in-process. The master auth
// service uses this so it does not HTTP-call itself.
func NewLocalVerifier(keys func(context.Context) (jwk.Set, error), issuer, audience string, opts ...VerifierOption) *Verifier {
	v := &Verifier{
		issuer:   issuer,
		audience: audience,
		skew:     30 * time.Second,
		source:   localSource{fn: keys},
		now:      time.Now,
	}
	for _, opt := range opts {
		opt(v)
	}
	return v
}

type localSource struct {
	fn func(context.Context) (jwk.Set, error)
}

func (s localSource) Keys(ctx context.Context) (jwk.Set, error) { return s.fn(ctx) }

// Verify parses and validates a compact JWT, returning canonical claims.
func (v *Verifier) Verify(ctx context.Context, raw string) (*Claims, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, ErrMissingToken
	}
	set, err := v.source.Keys(ctx)
	if err != nil {
		return nil, errors.Unavailable("jwks_unavailable", "could not load signing keys").WithCause(err)
	}

	claims, err := v.parse(raw, set)
	if err == nil {
		return claims, nil
	}

	// A failed parse may mean the token was signed with a newly rotated key.
	// Refresh once before rejecting.
	if refresher, ok := v.source.(refreshingSource); ok {
		if fresh, refreshErr := refresher.Refresh(ctx); refreshErr == nil {
			if claims, retryErr := v.parse(raw, fresh); retryErr == nil {
				return claims, nil
			}
		}
	}
	return nil, ErrInvalidToken.WithCause(err)
}

func (v *Verifier) parse(raw string, set jwk.Set) (*Claims, error) {
	if set == nil || set.Len() == 0 {
		return nil, fmt.Errorf("empty key set")
	}
	parseOpts := []jwt.ParseOption{
		jwt.WithKeySet(set),
		jwt.WithValidate(true),
		jwt.WithAcceptableSkew(v.skew),
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience(v.audience),
		jwt.WithRequiredClaim(jwt.SubjectKey),
		jwt.WithRequiredClaim(jwt.ExpirationKey),
		jwt.WithClock(jwt.ClockFunc(v.now)),
	}
	tok, err := jwt.Parse([]byte(raw), parseOpts...)
	if err != nil {
		return nil, err
	}

	claims := &Claims{
		Subject:   tok.Subject(),
		Issuer:    tok.Issuer(),
		Audience:  tok.Audience(),
		JTI:       tok.JwtID(),
		IssuedAt:  tok.IssuedAt(),
		ExpiresAt: tok.Expiration(),
		Raw:       raw,
	}
	if v, ok := tok.Get("typ"); ok {
		claims.TokenType, _ = v.(string)
	}
	if v, ok := tok.Get("kind"); ok {
		claims.Kind, _ = v.(string)
	}
	if v, ok := tok.Get("svc"); ok {
		claims.Service, _ = v.(string)
	}
	if v, ok := tok.Get("scope"); ok {
		if s, ok := v.(string); ok {
			claims.Scopes = strings.Fields(s)
		}
	}

	if claims.TokenType != TokenTypeAccess {
		return nil, fmt.Errorf("unexpected token type %q", claims.TokenType)
	}
	return claims, nil
}

// remoteSource caches a JWKS document and refreshes it when stale or when a
// caller forces a refresh after an unknown kid.
type remoteSource struct {
	url    string
	client *http.Client
	ttl    time.Duration

	mu        sync.RWMutex
	set       jwk.Set
	fetchedAt time.Time
}

func (s *remoteSource) Keys(ctx context.Context) (jwk.Set, error) {
	s.mu.RLock()
	set, fetchedAt := s.set, s.fetchedAt
	s.mu.RUnlock()
	if set != nil && time.Since(fetchedAt) < s.ttl {
		return set, nil
	}
	return s.Refresh(ctx)
}

func (s *remoteSource) Refresh(ctx context.Context) (jwk.Set, error) {
	// The JWKS URL is operator-provided configuration, not user input.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil) //nolint:gosec // configured endpoint
	if err != nil {
		return nil, fmt.Errorf("auth: jwks request: %w", err)
	}
	resp, err := s.client.Do(req) //nolint:gosec // configured endpoint
	if err != nil {
		return nil, fmt.Errorf("auth: fetch jwks: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("auth: fetch jwks: unexpected status %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("auth: read jwks: %w", err)
	}
	set, err := ParseKeySet(body)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	s.set = set
	s.fetchedAt = time.Now()
	s.mu.Unlock()
	return set, nil
}

// MarshalPublicJWKS renders a key set as a JWKS document.
func MarshalPublicJWKS(set jwk.Set) ([]byte, error) {
	return json.Marshal(set)
}
