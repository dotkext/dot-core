// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package core

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dotcore/dot-core/pkg/auth"
	"github.com/dotcore/dot-core/pkg/errors"
	"github.com/dotcore/dot-core/pkg/mail"
	"github.com/dotcore/dot-core/services/auth/ent"
	"github.com/dotcore/dot-core/services/auth/ent/credential"
	"github.com/dotcore/dot-core/services/auth/ent/emailtoken"
	"github.com/dotcore/dot-core/services/auth/ent/user"
)

// Email token kinds. The string values are internal but stable.
const (
	emailTokenVerify = "verify_email"
	emailTokenReset  = "reset_password"
	emailTokenChange = "change_email"
)

// ErrInvalidEmailToken is returned for missing, expired or already-used tokens.
// The message is intentionally identical for every failure mode.
var ErrInvalidEmailToken = errors.Invalid("invalid_token", "token is invalid or expired")

// issueEmailToken creates a new single-use token, invalidating outstanding
// tokens of the same kind for the user.
func (s *Service) issueEmailToken(ctx context.Context, userID, kind, target string, ttl time.Duration) (string, error) {
	plain, err := auth.RandomToken(32)
	if err != nil {
		return "", errors.Internal("random_failed", "could not generate token").WithCause(err)
	}
	now := s.now()
	if _, err := s.client.EmailToken.Update().
		Where(
			emailtoken.UserIDEQ(userID),
			emailtoken.KindEQ(kind),
			emailtoken.UsedAtIsNil(),
		).
		SetUsedAt(now).
		Save(ctx); err != nil {
		return "", internalError("email_token_invalidate_failed", err)
	}
	if _, err := s.client.EmailToken.Create().
		SetID(uuid.NewString()).
		SetUserID(userID).
		SetKind(kind).
		SetTokenHash(hashToken(plain)).
		SetTarget(target).
		SetExpiresAt(now.Add(ttl)).
		Save(ctx); err != nil {
		return "", internalError("email_token_create_failed", err)
	}
	return plain, nil
}

// consumeEmailToken atomically marks a token used and returns it with its user.
func (s *Service) consumeEmailToken(ctx context.Context, plain, kind string) (*ent.EmailToken, error) {
	plain = strings.TrimSpace(plain)
	if plain == "" {
		return nil, ErrInvalidEmailToken
	}
	token, err := s.client.EmailToken.Query().
		Where(
			emailtoken.TokenHashEQ(hashToken(plain)),
			emailtoken.KindEQ(kind),
		).
		WithUser().
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, ErrInvalidEmailToken
		}
		return nil, internalError("email_token_lookup_failed", err)
	}
	if token.UsedAt != nil || !s.now().Before(token.ExpiresAt) {
		return nil, ErrInvalidEmailToken
	}
	owner := token.Edges.User
	if owner == nil || owner.Status != "active" {
		return nil, ErrInvalidEmailToken
	}

	now := s.now()
	n, err := s.client.EmailToken.Update().
		Where(emailtoken.IDEQ(token.ID), emailtoken.UsedAtIsNil()).
		SetUsedAt(now).
		Save(ctx)
	if err != nil {
		return nil, internalError("email_token_consume_failed", err)
	}
	if n == 0 {
		// Lost a race with another consumer.
		return nil, ErrInvalidEmailToken
	}
	return token, nil
}

// VerifyEmail consumes a verification token and marks the address verified.
func (s *Service) VerifyEmail(ctx context.Context, token string) (*ent.User, error) {
	record, err := s.consumeEmailToken(ctx, token, emailTokenVerify)
	if err != nil {
		return nil, err
	}
	owner := record.Edges.User
	updated, err := s.client.User.UpdateOneID(owner.ID).
		SetEmailVerifiedAt(s.now()).
		Save(ctx)
	if err != nil {
		return nil, internalError("user_update_failed", err)
	}
	s.audit(ctx, owner.ID, "email.verified", owner.Email, "", nil)
	s.publishUserEvent(ctx, owner.ID, "verified")
	return updated, nil
}

// ResendVerification issues a fresh verification link. It never reveals whether
// the address exists.
func (s *Service) ResendVerification(ctx context.Context, emailAddr, ip string) error {
	emailAddr = strings.ToLower(strings.TrimSpace(emailAddr))
	if emailAddr == "" || !s.emailLimiter.Allow(ip+"|"+emailAddr, s.now()) {
		return nil
	}
	found, err := s.client.User.Query().
		Where(user.EmailEQ(emailAddr), user.DeletedAtIsNil()).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil
		}
		return internalError("user_lookup_failed", err)
	}
	if found.Status != "active" || found.EmailVerifiedAt != nil {
		return nil
	}
	token, err := s.issueEmailToken(ctx, found.ID, emailTokenVerify, "", s.cfg.VerifyTokenTTL)
	if err != nil {
		return err
	}
	if err := s.sendVerificationEmail(ctx, found, token); err != nil {
		slog.WarnContext(ctx, "verification email delivery failed", "user_id", found.ID, "error", err)
		return nil
	}
	s.audit(ctx, found.ID, "email.verification_resent", found.Email, ip, nil)
	return nil
}

// RequestPasswordReset emails a one-time reset link. It never reveals whether
// the address exists.
func (s *Service) RequestPasswordReset(ctx context.Context, emailAddr, ip string) error {
	emailAddr = strings.ToLower(strings.TrimSpace(emailAddr))
	if emailAddr == "" || !s.emailLimiter.Allow(ip+"|"+emailAddr, s.now()) {
		return nil
	}
	found, err := s.client.User.Query().
		Where(user.EmailEQ(emailAddr), user.DeletedAtIsNil()).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil
		}
		return internalError("user_lookup_failed", err)
	}
	if found.Status != "active" {
		return nil
	}
	token, err := s.issueEmailToken(ctx, found.ID, emailTokenReset, "", s.cfg.ResetTokenTTL)
	if err != nil {
		return err
	}
	if err := s.sendPasswordResetEmail(ctx, found, token); err != nil {
		slog.WarnContext(ctx, "reset email delivery failed", "user_id", found.ID, "error", err)
		return nil
	}
	s.audit(ctx, found.ID, "password_reset.requested", found.Email, ip, nil)
	return nil
}

// ResetPassword consumes a reset token, stores a new password and revokes every
// session (with immediate jti broadcasts).
func (s *Service) ResetPassword(ctx context.Context, token, newPassword string) (int, error) {
	if err := auth.ValidatePassword(newPassword); err != nil {
		return 0, err
	}
	record, err := s.consumeEmailToken(ctx, token, emailTokenReset)
	if err != nil {
		return 0, err
	}
	owner := record.Edges.User
	newHash, err := auth.HashPassword(newPassword)
	if err != nil {
		return 0, errors.Internal("password_hash_failed", "could not process password").WithCause(err)
	}
	if _, err := s.client.Credential.Update().
		Where(credential.UserIDEQ(owner.ID)).
		SetPasswordHash(newHash).
		Save(ctx); err != nil {
		return 0, internalError("credential_update_failed", err)
	}
	// Possession of the reset link proves control of the mailbox, so it also
	// verifies an address that was still pending.
	if owner.EmailVerifiedAt == nil {
		if _, err := s.client.User.UpdateOneID(owner.ID).
			SetEmailVerifiedAt(s.now()).
			Save(ctx); err != nil {
			return 0, internalError("user_update_failed", err)
		}
	}
	revoked, err := s.revokeUserSessions(ctx, owner.ID, "", "password_reset")
	if err != nil {
		return 0, err
	}
	s.sendPasswordChanged(ctx, owner)
	s.audit(ctx, owner.ID, "password.reset", owner.Email, "", nil)
	s.publishUserEvent(ctx, owner.ID, "password_changed")
	return revoked, nil
}

// ---- email rendering --------------------------------------------------------

func (s *Service) link(path, token string) string {
	base := strings.TrimRight(s.cfg.LinkBase, "/")
	return fmt.Sprintf("%s%s?token=%s", base, path, url.QueryEscape(token))
}

func (s *Service) sendMail(ctx context.Context, to, subject, body string) error {
	if err := s.mailer.Send(ctx, mail.Message{To: to, Subject: subject, Text: body}); err != nil {
		return fmt.Errorf("mail delivery: %w", err)
	}
	return nil
}

func (s *Service) sendVerificationEmail(ctx context.Context, u *ent.User, token string) error {
	body := fmt.Sprintf(`Welcome to dot.

Confirm your email address by opening this link:

%s

The link expires in %s. If you did not create this account, ignore this message.
`, s.link("/v1/auth/verify-email", token), s.cfg.VerifyTokenTTL)
	return s.sendMail(ctx, u.Email, "Verify your dot account", body)
}

func (s *Service) sendPasswordResetEmail(ctx context.Context, u *ent.User, token string) error {
	body := fmt.Sprintf(`Someone requested a password reset for your dot account.

Open this link to choose a new password:

%s

The link expires in %s and works once. If you did not request a reset, ignore
this message; your password remains unchanged.
`, s.link("/v1/auth/reset-password", token), s.cfg.ResetTokenTTL)
	return s.sendMail(ctx, u.Email, "Reset your dot password", body)
}

func (s *Service) sendPasswordChanged(ctx context.Context, u *ent.User) {
	if u == nil {
		return
	}
	body := `Your dot password was changed and every active session was signed out.

If this was not you, reset your password immediately and contact support.
`
	if err := s.sendMail(ctx, u.Email, "Your dot password was changed", body); err != nil {
		slog.WarnContext(ctx, "password-changed notification failed", "user_id", u.ID, "error", err)
	}
}

func (s *Service) sendEmailChangeConfirmation(ctx context.Context, newEmail, token string) error {
	body := fmt.Sprintf(`A change of email address was requested for your dot account.

Confirm the new address by opening this link:

%s

The link expires in %s and works once. The change only takes effect after it
is confirmed. If you did not request this, ignore this message.
`, s.link("/v1/auth/confirm-email-change", token), s.cfg.ResetTokenTTL)
	return s.sendMail(ctx, newEmail, "Confirm your new dot email address", body)
}

func (s *Service) sendEmailChangeNotice(ctx context.Context, oldEmail, newEmail string) {
	body := fmt.Sprintf(`A request was made to change the email address on your dot account
from %s to %s.

Nothing changes until the new address confirms the request. If this was not
you, change your password immediately.
`, oldEmail, newEmail)
	if err := s.sendMail(ctx, oldEmail, "Email change requested for your dot account", body); err != nil {
		slog.WarnContext(ctx, "email-change notice failed", "to", oldEmail, "error", err)
	}
}

func (s *Service) sendEmailChangedNotice(ctx context.Context, oldEmail, newEmail string) {
	body := fmt.Sprintf(`The email address on your dot account was changed from %s to %s.

If this was not you, contact support immediately.
`, oldEmail, newEmail)
	if err := s.sendMail(ctx, oldEmail, "Your dot email address was changed", body); err != nil {
		slog.WarnContext(ctx, "email-changed notice failed", "to", oldEmail, "error", err)
	}
}
