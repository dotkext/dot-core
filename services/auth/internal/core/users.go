// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package core

import (
	"context"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/google/uuid"

	"github.com/dotcore/dot-core/pkg/auth"
	"github.com/dotcore/dot-core/pkg/errors"
	"github.com/dotcore/dot-core/services/auth/ent"
	"github.com/dotcore/dot-core/services/auth/ent/credential"
	"github.com/dotcore/dot-core/services/auth/ent/session"
	"github.com/dotcore/dot-core/services/auth/ent/user"
)

var usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,63}$`)

var (
	dummyOnce sync.Once
	dummyHash string
)

// dummyPasswordHash equalizes login timing for unknown accounts.
func dummyPasswordHash() string {
	dummyOnce.Do(func() {
		dummyHash, _ = auth.HashPassword("this-password-is-never-valid")
	})
	return dummyHash
}

// Registration is the input for creating a human account.
type Registration struct {
	Email       string
	Username    string
	Password    string
	DisplayName string
}

// LoginInput carries credentials plus request metadata for auditing and
// throttling.
type LoginInput struct {
	Identifier string
	Password   string
	IP         string
	UserAgent  string
}

// Register creates a user and credential atomically.
func (s *Service) Register(ctx context.Context, in Registration) (*ent.User, error) {
	if !s.cfg.AllowRegistration {
		return nil, ErrRegistrationClosed
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	username := strings.ToLower(strings.TrimSpace(in.Username))
	display := strings.TrimSpace(in.DisplayName)

	if err := validateEmail(email); err != nil {
		return nil, err
	}
	if !usernamePattern.MatchString(username) {
		return nil, errors.Invalid("invalid_username",
			"username must be 3-64 characters: lowercase letters, digits, dot, dash or underscore")
	}
	if err := auth.ValidatePassword(in.Password); err != nil {
		return nil, err
	}
	if display == "" {
		display = username
	}

	passwordHash, err := auth.HashPassword(in.Password)
	if err != nil {
		return nil, errors.Internal("password_hash_failed", "could not process password").WithCause(err)
	}

	tx, err := s.client.Tx(ctx)
	if err != nil {
		return nil, internalError("transaction_failed", err)
	}
	defer func() { _ = tx.Rollback() }()

	userID := uuid.NewString()
	created, err := tx.User.Create().
		SetID(userID).
		SetEmail(email).
		SetUsername(username).
		SetDisplayName(display).
		SetStatus("active").
		Save(ctx)
	if err != nil {
		if ent.IsConstraintError(err) {
			return nil, errors.AlreadyExists("account_exists", "email or username is already registered")
		}
		return nil, internalError("user_create_failed", err)
	}
	if _, err := tx.Credential.Create().
		SetID(uuid.NewString()).
		SetUserID(userID).
		SetPasswordHash(passwordHash).
		Save(ctx); err != nil {
		return nil, internalError("credential_create_failed", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, internalError("transaction_commit_failed", err)
	}

	s.audit(ctx, userID, "user.register", email, "", nil)
	return created, nil
}

// Login verifies credentials and issues a fresh token family.
func (s *Service) Login(ctx context.Context, in LoginInput) (*ent.User, *Tokens, error) {
	identifier := strings.ToLower(strings.TrimSpace(in.Identifier))
	if identifier == "" || in.Password == "" {
		return nil, nil, ErrInvalidCredentials
	}
	if !s.loginLimiter.Allow(in.IP+"|"+identifier, s.now()) {
		return nil, nil, errors.ResourceExhausted("login_rate_limited",
			"too many login attempts; retry later")
	}

	found, err := s.client.User.Query().
		Where(user.Or(user.EmailEQ(identifier), user.UsernameEQ(identifier))).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			// Spend comparable CPU to avoid a user enumeration oracle.
			_, _ = auth.VerifyPassword(dummyPasswordHash(), in.Password)
			s.audit(ctx, "", "login.failed", identifier, in.IP, map[string]string{"reason": "unknown_account"})
			return nil, nil, ErrInvalidCredentials
		}
		return nil, nil, internalError("user_lookup_failed", err)
	}

	cred, err := s.client.Credential.Query().
		Where(credential.UserIDEQ(found.ID)).
		Only(ctx)
	if err != nil {
		return nil, nil, internalError("credential_lookup_failed", err)
	}

	valid, verifyErr := auth.VerifyPassword(cred.PasswordHash, in.Password)
	if verifyErr != nil || !valid {
		s.audit(ctx, found.ID, "login.failed", identifier, in.IP, map[string]string{"reason": "bad_password"})
		return nil, nil, ErrInvalidCredentials
	}
	if found.Status != "active" {
		return nil, nil, ErrAccountDisabled
	}

	tokens, err := s.issueUserTokens(ctx, found, in.IP, in.UserAgent)
	if err != nil {
		return nil, nil, err
	}
	s.audit(ctx, found.ID, "login.success", identifier, in.IP, nil)
	return found, tokens, nil
}

// issueUserTokens creates a new refresh-token family and a matching access token.
func (s *Service) issueUserTokens(ctx context.Context, u *ent.User, ip, userAgent string) (*Tokens, error) {
	refresh, _, refreshExp, err := s.createSession(ctx, s.client, u.ID, uuid.NewString(), ip, userAgent)
	if err != nil {
		return nil, err
	}
	access, _, accessExp, err := s.signAccess(ctx, u.ID, auth.KindUser, "", []string{ScopeUser})
	if err != nil {
		return nil, err
	}
	return &Tokens{
		AccessToken:      access,
		RefreshToken:     refresh,
		AccessExpiresAt:  accessExp,
		RefreshExpiresAt: refreshExp,
		ExpiresIn:        int64(s.cfg.AccessTTL.Seconds()),
	}, nil
}

// GetUser returns a user, enforcing self-access or the users:read scope.
func (s *Service) GetUser(ctx context.Context, userID string) (*ent.User, error) {
	claims, err := auth.ClaimsOf(ctx)
	if err != nil {
		return nil, err
	}
	if userID == "" {
		userID = claims.Subject
	}

	switch claims.Kind {
	case auth.KindUser:
		if userID != claims.Subject && !claims.HasScope(ScopeUsersRead) {
			return nil, errors.PermissionDenied("user_access_denied", "cannot read another user's profile")
		}
	case auth.KindService:
		if !claims.HasScope(ScopeUsersRead) {
			return nil, errors.PermissionDenied("insufficient_scope", "service token lacks users:read")
		}
	default:
		return nil, errors.PermissionDenied("token_kind_not_allowed", "unsupported token kind")
	}

	found, err := s.client.User.Get(ctx, userID)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, errors.NotFound("user_not_found", "user does not exist")
		}
		return nil, internalError("user_lookup_failed", err)
	}
	return found, nil
}

// ChangePassword verifies the current password, stores a new hash and revokes
// every active session.
func (s *Service) ChangePassword(ctx context.Context, oldPassword, newPassword string) (int, error) {
	claims, err := auth.RequireUser(ctx)
	if err != nil {
		return 0, err
	}
	cred, err := s.client.Credential.Query().
		Where(credential.UserIDEQ(claims.Subject)).
		Only(ctx)
	if err != nil {
		return 0, internalError("credential_lookup_failed", err)
	}
	valid, verifyErr := auth.VerifyPassword(cred.PasswordHash, oldPassword)
	if verifyErr != nil || !valid {
		return 0, ErrInvalidCredentials
	}
	if err := auth.ValidatePassword(newPassword); err != nil {
		return 0, err
	}
	newHash, err := auth.HashPassword(newPassword)
	if err != nil {
		return 0, errors.Internal("password_hash_failed", "could not process password").WithCause(err)
	}

	now := s.now()
	revoked, err := s.client.Session.Update().
		Where(session.UserIDEQ(claims.Subject), session.RevokedAtIsNil()).
		SetRevokedAt(now).
		Save(ctx)
	if err != nil {
		return 0, internalError("session_revoke_failed", err)
	}
	if _, err := s.client.Credential.UpdateOneID(cred.ID).
		SetPasswordHash(newHash).
		Save(ctx); err != nil {
		return 0, internalError("credential_update_failed", err)
	}

	s.audit(ctx, claims.Subject, "user.password_changed", claims.Subject, "", map[string]string{
		"revoked_sessions": strconv.Itoa(revoked),
	})
	return revoked, nil
}

func validateEmail(email string) error {
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email || !strings.Contains(email, "@") || len(email) > 254 {
		return errors.Invalid("invalid_email", "email address is not valid")
	}
	return nil
}
