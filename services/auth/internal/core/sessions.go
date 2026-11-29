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
// revoked token is treated as theft: the whole family is revoked and every live
// access token in it is broadcast for immediate invalidation.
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
		rows, queryErr := s.client.Session.Query().
			Where(session.FamilyIDEQ(current.FamilyID)).
			All(ctx)
		if queryErr != nil {
			return nil, internalError("session_family_lookup_failed", queryErr)
		}
		if _, revokeErr := s.revokeSessionRows(ctx, rows, "refresh_reuse"); revokeErr != nil {
			return nil, revokeErr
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
	if s.cfg.RequireEmailVerification && u.EmailVerifiedAt == nil {
		return nil, ErrEmailUnverified
	}

	access, jti, accessExp, err := s.signAccess(ctx, u.ID, auth.KindUser, "", []string{ScopeUser})
	if err != nil {
		return nil, err
	}

	tx, err := s.client.Tx(ctx)
	if err != nil {
		return nil, internalError("transaction_failed", err)
	}
	defer func() { _ = tx.Rollback() }()

	plain, newID, refreshExp, err := s.createSession(ctx, tx.Client(), u.ID, current.FamilyID, current.IP, current.UserAgent, jti, accessExp)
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

	return &Tokens{
		AccessToken:      access,
		RefreshToken:     plain,
		AccessExpiresAt:  accessExp,
		RefreshExpiresAt: refreshExp,
		ExpiresIn:        int64(s.cfg.AccessTTL.Seconds()),
	}, nil
}

// Logout revokes the refresh session family and, when supplied, the access token.
func (s *Service) Logout(ctx context.Context, refreshToken, accessToken string) (bool, error) {
	revoked := false

	if refreshToken != "" {
		hash := hashToken(refreshToken)
		current, err := s.client.Session.Query().
			Where(session.TokenHashEQ(hash)).
			Only(ctx)
		switch {
		case err == nil:
			rows, queryErr := s.client.Session.Query().
				Where(session.FamilyIDEQ(current.FamilyID)).
				All(ctx)
			if queryErr != nil {
				return false, internalError("session_family_lookup_failed", queryErr)
			}
			if n, revokeErr := s.revokeSessionRows(ctx, rows, "logout"); revokeErr != nil {
				return false, revokeErr
			} else if n > 0 {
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

// revokeSessionRows revokes the active rows and broadcasts every live access
// token jti found among them. It is the single primitive behind logout, reset,
// password change, deletion and explicit session revocation.
func (s *Service) revokeSessionRows(ctx context.Context, rows []*ent.Session, reason string) (int, error) {
	if len(rows) == 0 {
		return 0, nil
	}
	now := s.now()
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		if row.RevokedAt == nil {
			ids = append(ids, row.ID)
		}
		if row.LastJti != nil && row.LastJtiExpiresAt != nil && now.Before(*row.LastJtiExpiresAt) {
			s.revokeJTI(ctx, *row.LastJti, *row.LastJtiExpiresAt, reason)
		}
	}
	if len(ids) == 0 {
		return 0, nil
	}
	n, err := s.client.Session.Update().
		Where(session.IDIn(ids...)).
		SetRevokedAt(now).
		Save(ctx)
	if err != nil {
		return 0, internalError("session_revoke_failed", err)
	}
	return n, nil
}

// revokeUserSessions revokes every session for a user and broadcasts live jtis.
// When exceptJTI is non-empty the whole family that issued that access token is
// kept intact ("sign out other devices").
func (s *Service) revokeUserSessions(ctx context.Context, userID, exceptJTI, reason string) (int, error) {
	rows, err := s.client.Session.Query().
		Where(session.UserIDEQ(userID)).
		All(ctx)
	if err != nil {
		return 0, internalError("session_lookup_failed", err)
	}
	if exceptJTI != "" {
		exceptFamily := ""
		for _, row := range rows {
			if row.LastJti != nil && *row.LastJti == exceptJTI {
				exceptFamily = row.FamilyID
				break
			}
		}
		if exceptFamily != "" {
			filtered := rows[:0]
			for _, row := range rows {
				if row.FamilyID == exceptFamily {
					continue
				}
				filtered = append(filtered, row)
			}
			rows = filtered
		}
	}
	return s.revokeSessionRows(ctx, rows, reason)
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
