// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package core

import (
	"context"
	"strconv"
	"time"

	"github.com/dotcore/dot-core/pkg/auth"
	"github.com/dotcore/dot-core/pkg/errors"
	"github.com/dotcore/dot-core/services/auth/ent"
	"github.com/dotcore/dot-core/services/auth/ent/session"
)

// SessionView is the safe, user-facing projection of a session.
type SessionView struct {
	ID        string
	IP        string
	UserAgent string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// SessionList is the response for ListSessions.
type SessionList struct {
	Sessions         []SessionView
	CurrentSessionID string
}

// ListSessions returns the caller's active sessions, newest first, and marks the
// one that issued the current access token.
func (s *Service) ListSessions(ctx context.Context) (*SessionList, error) {
	claims, err := auth.RequireUser(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.client.Session.Query().
		Where(session.UserIDEQ(claims.Subject), session.RevokedAtIsNil()).
		Order(ent.Desc(session.FieldCreatedAt)).
		Limit(100).
		All(ctx)
	if err != nil {
		return nil, internalError("session_lookup_failed", err)
	}

	result := &SessionList{Sessions: make([]SessionView, 0, len(rows))}
	for _, row := range rows {
		if row.LastJti != nil && *row.LastJti == claims.JTI {
			result.CurrentSessionID = row.ID
		}
		result.Sessions = append(result.Sessions, SessionView{
			ID:        row.ID,
			IP:        row.IP,
			UserAgent: row.UserAgent,
			CreatedAt: row.CreatedAt,
			ExpiresAt: row.ExpiresAt,
		})
	}
	return result, nil
}

// RevokeSession signs out one session (device). The lookup is scoped to the
// caller, so a foreign id is indistinguishable from a missing one.
func (s *Service) RevokeSession(ctx context.Context, sessionID string) (revoked, revokedCurrent bool, err error) {
	claims, err := auth.RequireUser(ctx)
	if err != nil {
		return false, false, err
	}
	row, err := s.client.Session.Query().
		Where(session.IDEQ(sessionID), session.UserIDEQ(claims.Subject)).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return false, false, errors.NotFound("session_not_found", "session does not exist")
		}
		return false, false, internalError("session_lookup_failed", err)
	}
	revokedCurrent = row.LastJti != nil && *row.LastJti == claims.JTI

	rows, err := s.client.Session.Query().
		Where(session.FamilyIDEQ(row.FamilyID)).
		All(ctx)
	if err != nil {
		return false, revokedCurrent, internalError("session_lookup_failed", err)
	}
	n, err := s.revokeSessionRows(ctx, rows, "session_revoked")
	if err != nil {
		return false, revokedCurrent, err
	}
	if n > 0 {
		s.audit(ctx, claims.Subject, "session.revoked", sessionID, "", nil)
	}
	return n > 0, revokedCurrent, nil
}

// RevokeAllSessions signs out every session. With exceptCurrent the session that
// issued the caller's access token survives; its refresh token keeps working.
func (s *Service) RevokeAllSessions(ctx context.Context, exceptCurrent bool) (int, error) {
	claims, err := auth.RequireUser(ctx)
	if err != nil {
		return 0, err
	}
	except := ""
	if exceptCurrent {
		except = claims.JTI
	}
	revoked, err := s.revokeUserSessions(ctx, claims.Subject, except, "sessions_revoked")
	if err != nil {
		return 0, err
	}
	s.audit(ctx, claims.Subject, "sessions.revoked_all", claims.Subject, "", map[string]string{
		"revoked": strconv.Itoa(revoked),
	})
	return revoked, nil
}
