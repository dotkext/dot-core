// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package core

import (
	"context"
	"log/slog"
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
	createUser := tx.User.Create().
		SetID(userID).
		SetEmail(email).
		SetUsername(username).
		SetDisplayName(display).
		SetStatus("active")
	if !s.cfg.RequireEmailVerification {
		// Without the verification requirement, registration implies trust.
		createUser.SetEmailVerifiedAt(s.now())
	}
	created, err := createUser.Save(ctx)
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

	if s.cfg.RequireEmailVerification {
		token, tokenErr := s.issueEmailToken(ctx, userID, emailTokenVerify, "", s.cfg.VerifyTokenTTL)
		if tokenErr != nil {
			slog.ErrorContext(ctx, "could not create verification token", "error", tokenErr)
		} else if sendErr := s.sendVerificationEmail(ctx, created, token); sendErr != nil {
			slog.WarnContext(ctx, "could not send verification email", "error", sendErr)
		}
	}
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
	if s.cfg.RequireEmailVerification && found.EmailVerifiedAt == nil {
		s.audit(ctx, found.ID, "login.failed", identifier, in.IP, map[string]string{"reason": "email_unverified"})
		return nil, nil, ErrEmailUnverified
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
	access, jti, accessExp, err := s.signAccess(ctx, u.ID, auth.KindUser, "", []string{ScopeUser})
	if err != nil {
		return nil, err
	}
	refresh, _, refreshExp, err := s.createSession(ctx, s.client, u.ID, uuid.NewString(), ip, userAgent, jti, accessExp)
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
// every session with an immediate jti broadcast.
func (s *Service) ChangePassword(ctx context.Context, oldPassword, newPassword string) (int, error) {
	claims, err := auth.RequireUser(ctx)
	if err != nil {
		return 0, err
	}
	if err := s.verifyPasswordForUser(ctx, claims.Subject, oldPassword); err != nil {
		return 0, err
	}
	if err := auth.ValidatePassword(newPassword); err != nil {
		return 0, err
	}
	newHash, err := auth.HashPassword(newPassword)
	if err != nil {
		return 0, errors.Internal("password_hash_failed", "could not process password").WithCause(err)
	}

	u, err := s.client.User.Get(ctx, claims.Subject)
	if err != nil {
		return 0, internalError("user_lookup_failed", err)
	}
	revoked, err := s.revokeUserSessions(ctx, claims.Subject, "", "password_changed")
	if err != nil {
		return 0, err
	}
	if _, err := s.client.Credential.Update().
		Where(credential.UserIDEQ(claims.Subject)).
		SetPasswordHash(newHash).
		Save(ctx); err != nil {
		return 0, internalError("credential_update_failed", err)
	}

	s.sendPasswordChanged(ctx, u)
	s.audit(ctx, claims.Subject, "user.password_changed", claims.Subject, "", map[string]string{
		"revoked_sessions": strconv.Itoa(revoked),
	})
	return revoked, nil
}

// verifyPasswordForUser re-proves the current password for sensitive actions.
func (s *Service) verifyPasswordForUser(ctx context.Context, userID, password string) error {
	cred, err := s.client.Credential.Query().
		Where(credential.UserIDEQ(userID)).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return ErrInvalidCredentials
		}
		return internalError("credential_lookup_failed", err)
	}
	valid, verifyErr := auth.VerifyPassword(cred.PasswordHash, password)
	if verifyErr != nil || !valid {
		return ErrInvalidCredentials
	}
	return nil
}

func validateEmail(email string) error {
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email || !strings.Contains(email, "@") || len(email) > 254 {
		return errors.Invalid("invalid_email", "email address is not valid")
	}
	return nil
}
