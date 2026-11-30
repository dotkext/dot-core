// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

// Package dbconfig retrieves a service's Postgres connection string from the
// master auth service at runtime. Service repositories and deployments hold a
// service identity, never a database credential.
package dbconfig

import (
	"context"
	"fmt"
	"strings"

	"google.golang.org/grpc/metadata"

	authv1 "github.com/dotcore/dot-core/gen/dot/auth/v1"
	"github.com/dotcore/dot-core/pkg/auth"
	"github.com/dotcore/dot-core/pkg/database"
)

// Fetch asks the master for this service's DSN and validates it.
func Fetch(ctx context.Context, client authv1.AuthServiceClient, tokenSource auth.TokenSource) (string, error) {
	if client == nil {
		return "", fmt.Errorf("dbconfig: auth client is required")
	}
	if tokenSource == nil {
		return "", fmt.Errorf("dbconfig: token source is required")
	}
	token, err := tokenSource(ctx)
	if err != nil {
		return "", fmt.Errorf("dbconfig: service token: %w", err)
	}
	if strings.TrimSpace(token) == "" {
		return "", fmt.Errorf("dbconfig: empty service token")
	}

	md, _ := metadata.FromOutgoingContext(ctx)
	md = md.Copy()
	md.Set("authorization", "Bearer "+token)
	ctx = metadata.NewOutgoingContext(ctx, md)

	resp, err := client.GetDatabaseConnection(ctx, &authv1.GetDatabaseConnectionRequest{})
	if err != nil {
		return "", fmt.Errorf("dbconfig: fetch database connection: %w", err)
	}
	dsn, err := database.NormalizeURL(resp.GetUrl())
	if err != nil {
		return "", fmt.Errorf("dbconfig: master returned an invalid connection string: %w", err)
	}
	return dsn, nil
}

// Open fetches the DSN and opens the pool, with optional pool tuning.
func Open(ctx context.Context, client authv1.AuthServiceClient, tokenSource auth.TokenSource, opts ...database.Option) (*database.DB, error) {
	dsn, err := Fetch(ctx, client, tokenSource)
	if err != nil {
		return nil, err
	}
	return database.Open(ctx, dsn, opts...)
}
