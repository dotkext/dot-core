// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package bootstrap

import (
	"context"
	"fmt"
	"strings"

	authv1 "github.com/dotcore/dot-core/gen/dot/auth/v1"
	"github.com/dotcore/dot-core/pkg/config"
	"github.com/dotcore/dot-core/pkg/database"
	"github.com/dotcore/dot-core/pkg/dbconfig"
	"github.com/dotcore/dot-core/pkg/grpcx"
	"github.com/dotcore/dot-core/pkg/serviceauth"
)

// OpenDatabase returns the service database pool.
//
// When DOT_DB_URL is set (local development) it is used directly. Otherwise the
// service authenticates with its Ed25519 identity, asks the master auth service
// for its provisioned DSN, and opens it. That keeps connection strings out of
// service repositories and per-service deployment manifests.
//
// Optional grpcx.ClientOptions carry TLS credentials for the auth connection in
// production (the default is plaintext, matching a service mesh's local leg).
func OpenDatabase(ctx context.Context, base config.Base, clientOpts ...grpcx.ClientOptions) (*database.DB, error) {
	if strings.TrimSpace(base.DBURL) != "" {
		return database.Open(ctx, base.DBURL)
	}
	if base.AuthServiceAddr == "" {
		return nil, fmt.Errorf("bootstrap: DOT_DB_URL is unset and DOT_AUTH_SERVICE_ADDR is required for remote database retrieval")
	}
	if base.ServicePrivateKey == "" {
		return nil, fmt.Errorf("bootstrap: DOT_SERVICE_PRIVATE_KEY is required for remote database retrieval")
	}
	if strings.TrimSpace(base.ServiceName) == "" {
		return nil, fmt.Errorf("bootstrap: DOT_SERVICE_NAME is required for remote database retrieval")
	}

	opts := grpcx.ClientOptions{}
	if len(clientOpts) > 0 {
		opts = clientOpts[0]
	}
	conn, err := grpcx.Dial(ctx, base.AuthServiceAddr, opts)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: dial auth service: %w", err)
	}
	defer func() { _ = conn.Close() }()

	client := authv1.NewAuthServiceClient(conn)
	privateKey, err := serviceauth.ParsePrivateKey(base.ServicePrivateKey)
	if err != nil {
		return nil, err
	}
	tokenSource, err := serviceauth.NewTokenSource(client, serviceauth.Credentials{
		ServiceName: base.ServiceName,
		PrivateKey:  privateKey,
	})
	if err != nil {
		return nil, err
	}

	db, err := dbconfig.Open(ctx, client, tokenSource)
	if err != nil {
		return nil, fmt.Errorf("bootstrap: remote database: %w", err)
	}
	return db, nil
}
