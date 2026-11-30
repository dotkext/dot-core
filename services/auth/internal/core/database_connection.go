// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package core

import (
	"context"
	"strings"

	"github.com/dotcore/dot-core/pkg/auth"
	"github.com/dotcore/dot-core/pkg/database"
	"github.com/dotcore/dot-core/pkg/errors"
	"github.com/dotcore/dot-core/services/auth/ent"
	"github.com/dotcore/dot-core/services/auth/ent/serviceidentity"
)

// GetDatabaseConnection returns the Postgres DSN provisioned for the calling
// service identity. Authorization is the service token itself: a service can
// only read its own configuration, and the DSN is never logged.
func (s *Service) GetDatabaseConnection(ctx context.Context) (string, error) {
	claims, err := auth.RequireService(ctx)
	if err != nil {
		return "", err
	}
	name := strings.ToLower(strings.TrimSpace(claims.Service))
	if name == "" {
		name = strings.ToLower(strings.TrimSpace(claims.Subject))
	}

	identity, err := s.client.ServiceIdentity.Query().
		Where(serviceidentity.NameEQ(name)).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return "", errors.Unauthenticated("unknown_service", "service identity is not registered")
		}
		return "", internalError("service_identity_lookup_failed", err)
	}
	if identity.Disabled {
		return "", errors.PermissionDenied("service_disabled", "service identity is disabled")
	}
	if identity.DatabaseURLEnc == "" {
		return "", errors.FailedPrecondition("database_not_configured",
			"no database connection has been provisioned for this service")
	}

	raw, err := s.keys.Open(identity.DatabaseURLEnc)
	if err != nil {
		return "", errors.Internal("database_config_unreadable", "could not decrypt database configuration").WithCause(err)
	}
	dsn, err := database.NormalizeURL(string(raw))
	if err != nil {
		return "", errors.Internal("database_config_invalid", "provisioned database configuration is invalid").WithCause(err)
	}

	s.audit(ctx, identity.ID, "database.connection_issued", identity.Name, "", nil)
	return dsn, nil
}
