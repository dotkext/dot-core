// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package core

import (
	"context"
	"log/slog"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/dotcore/dot-core/pkg/auth"
	"github.com/dotcore/dot-core/pkg/errors"
	"github.com/dotcore/dot-core/services/auth/ent"
	"github.com/dotcore/dot-core/services/auth/ent/apikey"
	"github.com/dotcore/dot-core/services/auth/ent/auditlog"
	"github.com/dotcore/dot-core/services/auth/ent/credential"
	"github.com/dotcore/dot-core/services/auth/ent/emailtoken"
	"github.com/dotcore/dot-core/services/auth/ent/session"
	"github.com/dotcore/dot-core/services/auth/ent/user"
)

// ChangeEmail starts an address change. The confirmation link goes to the new
// address, and the old address receives a notice. The current password is
// required so a stolen access token cannot hijack the account.
func (s *Service) ChangeEmail(ctx context.Context, password, newEmail string) error {
	claims, err := auth.RequireUser(ctx)
	if err != nil {
		return err
	}
	owner, err := s.client.User.Get(ctx, claims.Subject)
	if err != nil {
		return internalError("user_lookup_failed", err)
	}
	if owner.Status != "active" {
		return ErrAccountDisabled
	}
	if err := s.verifyPasswordForUser(ctx, owner.ID, password); err != nil {
		return err
	}

	newEmail = strings.ToLower(strings.TrimSpace(newEmail))
	if err := validateEmail(newEmail); err != nil {
		return err
	}
	if newEmail == owner.Email {
		return errors.Invalid("same_email", "the new address matches the current one")
	}
	taken, err := s.client.User.Query().
		Where(user.EmailEQ(newEmail), user.IDNEQ(owner.ID), user.DeletedAtIsNil()).
		Exist(ctx)
	if err != nil {
		return internalError("user_lookup_failed", err)
	}
	if taken {
		return errors.AlreadyExists("email_taken", "the new address is already registered")
	}

	token, err := s.issueEmailToken(ctx, owner.ID, emailTokenChange, newEmail, s.cfg.ResetTokenTTL)
	if err != nil {
		return err
	}
	if err := s.sendEmailChangeConfirmation(ctx, newEmail, token); err != nil {
		return errors.Unavailable("mail_delivery_failed", "could not send the confirmation email")
	}
	s.sendEmailChangeNotice(ctx, owner.Email, newEmail)
	s.audit(ctx, owner.ID, "email.change_requested", newEmail, "", nil)
	return nil
}

// ConfirmEmailChange consumes the token sent to the new address. Clicking the
// link proves ownership, so the new address is marked verified.
func (s *Service) ConfirmEmailChange(ctx context.Context, token string) (*ent.User, error) {
	record, err := s.consumeEmailToken(ctx, token, emailTokenChange)
	if err != nil {
		return nil, err
	}
	owner := record.Edges.User
	target := strings.ToLower(strings.TrimSpace(record.Target))
	if err := validateEmail(target); err != nil {
		return nil, ErrInvalidEmailToken
	}
	taken, err := s.client.User.Query().
		Where(user.EmailEQ(target), user.IDNEQ(owner.ID), user.DeletedAtIsNil()).
		Exist(ctx)
	if err != nil {
		return nil, internalError("user_lookup_failed", err)
	}
	if taken {
		return nil, errors.AlreadyExists("email_taken", "the new address is already registered")
	}

	oldEmail := owner.Email
	updated, err := s.client.User.UpdateOneID(owner.ID).
		SetEmail(target).
		SetEmailVerifiedAt(s.now()).
		Save(ctx)
	if err != nil {
		if ent.IsConstraintError(err) {
			return nil, errors.AlreadyExists("email_taken", "the new address is already registered")
		}
		return nil, internalError("user_update_failed", err)
	}
	s.sendEmailChangedNotice(ctx, oldEmail, target)
	s.audit(ctx, owner.ID, "email.changed", target, "", map[string]string{"previous": oldEmail})
	s.publishUserEvent(ctx, owner.ID, "updated")
	return updated, nil
}

// DeleteAccount anonymizes the account after password proof. Sessions, API
// keys, credentials and outstanding email tokens are destroyed; the row remains
// as a pseudonymous tombstone and the address becomes reusable.
func (s *Service) DeleteAccount(ctx context.Context, password string) (bool, error) {
	claims, err := auth.RequireUser(ctx)
	if err != nil {
		return false, err
	}
	owner, err := s.client.User.Get(ctx, claims.Subject)
	if err != nil {
		if ent.IsNotFound(err) {
			return false, errors.Unauthenticated("account_not_found", "account no longer exists")
		}
		return false, internalError("user_lookup_failed", err)
	}
	if owner.Status == "deleted" {
		return false, errors.Unauthenticated("account_not_found", "account no longer exists")
	}
	if err := s.verifyPasswordForUser(ctx, owner.ID, password); err != nil {
		return false, err
	}

	revoked, err := s.revokeUserSessions(ctx, owner.ID, "", "account_deleted")
	if err != nil {
		return false, err
	}

	// Erase personal data. Failures here are fatal: a partially deleted account
	// must not continue to authenticate.
	if _, err := s.client.APIKey.Delete().Where(apikey.UserIDEQ(owner.ID)).Exec(ctx); err != nil {
		return false, internalError("api_key_delete_failed", err)
	}
	if _, err := s.client.EmailToken.Delete().Where(emailtoken.UserIDEQ(owner.ID)).Exec(ctx); err != nil {
		return false, internalError("email_token_delete_failed", err)
	}
	// Audit history stays for accountability but loses identifiers.
	if _, err := s.client.AuditLog.Update().
		Where(auditlog.ActorEQ(owner.ID)).
		SetTarget("").
		SetIP("").
		SetMetadata("{}").
		Save(ctx); err != nil {
		return false, internalError("audit_scrub_failed", err)
	}
	if _, err := s.client.Session.Delete().Where(session.UserIDEQ(owner.ID)).Exec(ctx); err != nil {
		return false, internalError("session_delete_failed", err)
	}
	if _, err := s.client.Credential.Delete().Where(credential.UserIDEQ(owner.ID)).Exec(ctx); err != nil {
		return false, internalError("credential_delete_failed", err)
	}

	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")
	tombstone := "deleted-" + suffix + "@invalid"
	if _, err := s.client.User.UpdateOneID(owner.ID).
		SetEmail(tombstone).
		SetUsername("deleted_" + suffix[:20]).
		SetDisplayName("Deleted user").
		SetStatus("deleted").
		SetDeletedAt(s.now()).
		ClearEmailVerifiedAt().
		Save(ctx); err != nil {
		return false, internalError("account_anonymize_failed", err)
	}

	s.audit(ctx, owner.ID, "account.deleted", "", "", map[string]string{
		"revoked_sessions": strconv.Itoa(revoked),
	})
	s.publishUserEvent(ctx, owner.ID, "deleted")
	slog.InfoContext(ctx, "account anonymized", "user_id", owner.ID)
	return true, nil
}
