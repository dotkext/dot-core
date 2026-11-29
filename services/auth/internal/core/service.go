// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

// Package core implements the master identity logic of the dot ecosystem.
// Transport (gRPC) and storage (ent) are adapters around this package.
package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"google.golang.org/protobuf/types/known/timestamppb"

	busv1 "github.com/dotcore/dot-core/gen/dot/bus/v1"
	"github.com/dotcore/dot-core/pkg/auth"
	"github.com/dotcore/dot-core/pkg/bus"
	"github.com/dotcore/dot-core/pkg/errors"
	"github.com/dotcore/dot-core/pkg/mail"
	"github.com/dotcore/dot-core/pkg/ratelimit"
	"github.com/dotcore/dot-core/services/auth/ent"
	"github.com/dotcore/dot-core/services/auth/internal/keyring"
)

// Scope constants used by services when authorizing.
const (
	ScopeUsersRead = "users:read"
	ScopeUser      = "user:self"
)

// Stable domain errors of the master service.
var (
	ErrInvalidCredentials = errors.Unauthenticated("invalid_credentials", "invalid credentials")
	ErrAccountDisabled    = errors.PermissionDenied("account_disabled", "account is disabled")
	ErrInvalidRefresh     = errors.Unauthenticated("invalid_refresh_token", "refresh token is invalid or expired")
	ErrRefreshReused      = errors.Unauthenticated("refresh_token_reused", "refresh token reuse detected; session family revoked")
	ErrRegistrationClosed = errors.PermissionDenied("registration_disabled", "registration is disabled")
	ErrEmailUnverified    = errors.Unauthenticated("email_unverified", "verify your email address before signing in")
)

// Service is the master auth application.
type Service struct {
	cfg      *Config
	client   *ent.Client
	keys     *keyring.Keyring
	bus      *bus.Bus
	denylist *auth.Denylist
	verifier *auth.Verifier
	mailer   mail.Mailer

	loginLimiter *ratelimit.Limiter
	emailLimiter *ratelimit.Limiter
	now          func() time.Time
	clockSkew    time.Duration
}

// Option customizes the application (tests, alternative transports).
type Option func(*Service)

// WithMailer overrides the mail transport.
func WithMailer(m mail.Mailer) Option {
	return func(s *Service) { s.mailer = m }
}

// New wires the application. eventBus and denylist may be nil.
func New(cfg *Config, client *ent.Client, keys *keyring.Keyring, eventBus *bus.Bus, denylist *auth.Denylist, opts ...Option) *Service {
	if denylist == nil {
		denylist = auth.NewDenylist()
	}
	s := &Service{
		cfg:          cfg,
		client:       client,
		keys:         keys,
		bus:          eventBus,
		denylist:     denylist,
		loginLimiter: ratelimit.New(1, 10),
		emailLimiter: ratelimit.New(0.2, 3),
		now:          func() time.Time { return time.Now().UTC() },
		clockSkew:    cfg.ServiceClockSkew,
	}
	for _, opt := range opts {
		opt(s)
	}
	if s.mailer == nil {
		s.mailer = &mail.LogMailer{Logger: slog.Default()}
	}
	s.verifier = auth.NewLocalVerifier(
		func(ctx context.Context) (jwk.Set, error) { return keys.PublicSet(ctx) },
		cfg.AuthIssuer,
		cfg.AuthAudience,
	)
	return s
}

// Verifier returns the local token verifier (used by the service's own gRPC
// server to authenticate protected RPCs).
func (s *Service) Verifier() *auth.Verifier { return s.verifier }

// Denylist returns the service-local revocation list.
func (s *Service) Denylist() *auth.Denylist { return s.denylist }

// SetClock injects a clock for tests.
func (s *Service) SetClock(fn func() time.Time) { s.now = fn }

// Tokens is an issued access/refresh pair.
type Tokens struct {
	AccessToken      string
	RefreshToken     string
	AccessExpiresAt  time.Time
	RefreshExpiresAt time.Time
	ExpiresIn        int64
}

// signAccess mints a short-lived access token with the active signing key.
func (s *Service) signAccess(ctx context.Context, subject, kind, service string, scopes []string) (string, string, time.Time, error) {
	signer, err := s.keys.Active(ctx)
	if err != nil {
		return "", "", time.Time{}, errors.Internal("signing_key_unavailable", "could not load signing key").WithCause(err)
	}

	now := s.now()
	expiresAt := now.Add(s.cfg.AccessTTL)
	jti := uuid.NewString()

	tok := jwt.New()
	_ = tok.Set(jwt.SubjectKey, subject)
	_ = tok.Set(jwt.IssuerKey, s.cfg.AuthIssuer)
	_ = tok.Set(jwt.AudienceKey, []string{s.cfg.AuthAudience})
	_ = tok.Set(jwt.JwtIDKey, jti)
	_ = tok.Set(jwt.IssuedAtKey, now)
	_ = tok.Set(jwt.ExpirationKey, expiresAt)
	_ = tok.Set("typ", auth.TokenTypeAccess)
	_ = tok.Set("kind", kind)
	if service != "" {
		_ = tok.Set("svc", service)
	}
	if len(scopes) > 0 {
		_ = tok.Set("scope", strings.Join(scopes, " "))
	}

	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.EdDSA, signer.Key))
	if err != nil {
		return "", "", time.Time{}, errors.Internal("token_signing_failed", "could not sign token").WithCause(err)
	}
	return string(signed), jti, expiresAt, nil
}

// createSession stores a new refresh token (hashed) and returns the plaintext.
// The access token identity is stored alongside so revocation can broadcast it.
func (s *Service) createSession(ctx context.Context, client *ent.Client, userID, familyID, ip, userAgent, jti string, jtiExpiresAt time.Time) (plain, sessionID string, expiresAt time.Time, err error) {
	plain, err = auth.RandomToken(32)
	if err != nil {
		return "", "", time.Time{}, errors.Internal("random_failed", "could not generate refresh token").WithCause(err)
	}
	expiresAt = s.now().Add(s.cfg.RefreshTTL)
	sessionID = uuid.NewString()

	create := client.Session.Create().
		SetID(sessionID).
		SetFamilyID(familyID).
		SetTokenHash(hashToken(plain)).
		SetUserID(userID).
		SetIP(ip).
		SetUserAgent(truncate(userAgent, 512)).
		SetExpiresAt(expiresAt)
	if jti != "" {
		create.SetLastJti(jti).SetLastJtiExpiresAt(jtiExpiresAt)
	}
	if _, err = create.Save(ctx); err != nil {
		return "", "", time.Time{}, errors.Internal("session_create_failed", "could not create session").WithCause(err)
	}
	return plain, sessionID, expiresAt, nil
}

// revokeJTI records and broadcasts the revocation of one access token.
func (s *Service) revokeJTI(ctx context.Context, jti string, expiresAt time.Time, reason string) {
	if jti == "" {
		return
	}
	s.denylist.Revoke(jti, expiresAt)
	if _, err := s.client.Revocation.Create().
		SetID(jti).
		SetExpiresAt(expiresAt).
		SetReason(reason).
		Save(ctx); err != nil && !ent.IsConstraintError(err) {
		slog.WarnContext(ctx, "could not persist revocation", "jti", jti, "error", err)
	}
	if s.bus == nil {
		return
	}
	event := &busv1.RevocationEvent{
		Jti:       jti,
		ExpiresAt: timestamppb.New(expiresAt),
		Reason:    reason,
	}
	if err := s.bus.Publish(ctx, auth.SubjectRevocations, "auth.token.revoked", event, nil); err != nil {
		slog.WarnContext(ctx, "could not broadcast revocation", "jti", jti, "error", err)
	}
}

// JWKSHandler publishes the public key set.
func (s *Service) JWKSHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		set, err := s.keys.PublicSet(r.Context())
		if err != nil {
			slog.ErrorContext(r.Context(), "jwks unavailable", "error", err)
			http.Error(w, `{"code":"jwks_unavailable"}`, http.StatusInternalServerError)
			return
		}
		body, err := auth.MarshalPublicJWKS(set)
		if err != nil {
			http.Error(w, `{"code":"jwks_unavailable"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(body)
	})
}

// audit records a sensitive operation. Failures are logged, never propagated:
// auditing must not take the identity provider down.
func (s *Service) audit(ctx context.Context, actor, action, target, ip string, meta map[string]string) {
	raw := "{}"
	if len(meta) > 0 {
		if data, err := json.Marshal(meta); err == nil {
			raw = string(data)
		}
	}
	if _, err := s.client.AuditLog.Create().
		SetID(uuid.NewString()).
		SetActor(actor).
		SetAction(action).
		SetTarget(target).
		SetMetadata(raw).
		SetIP(ip).
		Save(ctx); err != nil {
		slog.WarnContext(ctx, "audit write failed", "action", action, "error", err)
	}
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// publishUserEvent reports identity lifecycle changes to interested services.
func (s *Service) publishUserEvent(ctx context.Context, userID, action string) {
	if s.bus == nil {
		return
	}
	event := &busv1.UserEvent{UserId: userID, Action: action}
	if err := s.bus.Publish(ctx, auth.SubjectUsers, "auth.user."+action, event, nil); err != nil {
		slog.WarnContext(ctx, "could not publish user event", "action", action, "error", err)
	}
}

func marshalScopes(scopes []string) string {
	if scopes == nil {
		scopes = []string{}
	}
	data, _ := json.Marshal(scopes)
	return string(data)
}

func parseScopes(raw string) []string {
	var scopes []string
	if err := json.Unmarshal([]byte(raw), &scopes); err != nil {
		return nil
	}
	return scopes
}

// ParseScopes decodes the JSON scope list stored on API keys and service
// identities.
func ParseScopes(raw string) []string { return parseScopes(raw) }

// subset reports whether every requested scope is granted.
func subset(requested, granted []string) ([]string, bool) {
	if len(requested) == 0 {
		return granted, true
	}
	for _, want := range requested {
		found := false
		for _, have := range granted {
			if have == "*" || have == want {
				found = true
				break
			}
		}
		if !found {
			return nil, false
		}
	}
	return requested, true
}

func truncate(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return value[:limit]
}

func internalError(code string, cause error) error {
	return errors.Internal(code, "internal error").WithCause(fmt.Errorf("%w", cause))
}
