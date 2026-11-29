// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package core

import (
	"context"

	"github.com/dotcore/dot-core/pkg/auth"
	"github.com/dotcore/dot-core/pkg/errors"
	"github.com/dotcore/dot-core/services/auth/ent"
	"github.com/dotcore/dot-core/services/auth/ent/session"
)

// Refresh rotates a refresh token into a new token pair. Presenting an already
// revoked token is treated as theft: the whole family is revoked.
func (s *Service) Refresh(ctx context.Context, refreshToken string) (*Tokens, error) {
	if refreshToken == "" {
		return nil, ErrInvalidRefresh
	}
	now := s.now()
	hash := hashToken(refreshToken)

	current, err := s.client.Session.Query().
		Where(session.TokenHashEQ(hash)).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, ErrInvalidRefresh
		}
		return nil, internalError("session_lookup_failed", err)
	}

	if current.RevokedAt != nil {
		// Reuse detection: a rotated-away token came back. Kill the family.
		if _, revokeErr := s.client.Session.Update().
			Where(session.FamilyIDEQ(current.FamilyID), session.RevokedAtIsNil()).
			SetRevokedAt(now).
			Save(ctx); revokeErr != nil {
			return nil, internalError("session_family_revoke_failed", revokeErr)
		}
		s.audit(ctx, current.UserID, "session.reuse_detected", current.FamilyID, current.IP, nil)
		return nil, ErrRefreshReused
	}
	if !now.Before(current.ExpiresAt) {
		return nil, ErrInvalidRefresh
	}

	u, err := s.client.User.Get(ctx, current.UserID)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, ErrInvalidRefresh
		}
		return nil, internalError("user_lookup_failed", err)
	}
	if u.Status != "active" {
		return nil, ErrAccountDisabled
	}

	tx, err := s.client.Tx(ctx)
	if err != nil {
		return nil, internalError("transaction_failed", err)
	}
	defer func() { _ = tx.Rollback() }()

	plain, newID, refreshExp, err := s.createSession(ctx, tx.Client(), u.ID, current.FamilyID, current.IP, current.UserAgent)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Session.UpdateOneID(current.ID).
		SetRevokedAt(now).
		SetReplacedBy(newID).
		Save(ctx); err != nil {
		return nil, internalError("session_rotate_failed", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, internalError("transaction_commit_failed", err)
	}

	access, _, accessExp, err := s.signAccess(ctx, u.ID, auth.KindUser, "", []string{ScopeUser})
	if err != nil {
		return nil, err
	}
	return &Tokens{
		AccessToken:      access,
		RefreshToken:     plain,
		AccessExpiresAt:  accessExp,
		RefreshExpiresAt: refreshExp,
		ExpiresIn:        int64(s.cfg.AccessTTL.Seconds()),
	}, nil
}

// Logout revokes the refresh session and, when supplied, the access token.
func (s *Service) Logout(ctx context.Context, refreshToken, accessToken string) (bool, error) {
	revoked := false
	now := s.now()

	if refreshToken != "" {
		hash := hashToken(refreshToken)
		current, err := s.client.Session.Query().
			Where(session.TokenHashEQ(hash)).
			Only(ctx)
		switch {
		case err == nil && current.RevokedAt == nil:
			if _, updateErr := s.client.Session.UpdateOneID(current.ID).
				SetRevokedAt(now).
				Save(ctx); updateErr == nil {
				revoked = true
			}
		case err != nil && !ent.IsNotFound(err):
			return false, internalError("session_lookup_failed", err)
		}
	}

	if accessToken != "" {
		if claims, err := s.verifier.Verify(ctx, accessToken); err == nil {
			s.revokeJTI(ctx, claims.JTI, claims.ExpiresAt, "logout")
			revoked = true
		}
	}
	return revoked, nil
}

// SessionsForUser counts active sessions (diagnostics / tests).
func (s *Service) SessionsForUser(ctx context.Context, userID string) (int, error) {
	count, err := s.client.Session.Query().
		Where(session.UserIDEQ(userID), session.RevokedAtIsNil()).
		Count(ctx)
	if err != nil {
		return 0, errors.Internal("session_count_failed", "could not count sessions").WithCause(err)
	}
	return count, nil
}
