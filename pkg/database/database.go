// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

// Package database opens the Postgres connection used by every dot service,
// applies production-safe pooling, and exposes an ent driver backed by the same
// pool so migrations, health checks and queries share connections.
package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"

	_ "github.com/jackc/pgx/v5/stdlib" // Postgres driver
)

// DB wraps the process-wide Postgres pool.
type DB struct {
	*sql.DB
	DSN string
}

type options struct {
	maxOpenConns    int
	maxIdleConns    int
	connMaxLifetime time.Duration
}

// Option customizes connection pooling.
type Option func(*options)

// WithPool overrides pool sizing.
func WithPool(maxOpen, maxIdle int) Option {
	return func(o *options) {
		if maxOpen > 0 {
			o.maxOpenConns = maxOpen
		}
		if maxIdle > 0 {
			o.maxIdleConns = maxIdle
		}
	}
}

// WithConnMaxLifetime bounds connection reuse.
func WithConnMaxLifetime(d time.Duration) Option {
	return func(o *options) { o.connMaxLifetime = d }
}

// Open validates the URL, opens a pgx pool, and verifies connectivity.
func Open(ctx context.Context, rawURL string, opts ...Option) (*DB, error) {
	dsn, err := NormalizeURL(rawURL)
	if err != nil {
		return nil, err
	}

	o := options{
		maxOpenConns:    20,
		maxIdleConns:    10,
		connMaxLifetime: 30 * time.Minute,
	}
	for _, opt := range opts {
		opt(&o)
	}

	pool, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("database: open postgres: %w", err)
	}
	pool.SetMaxOpenConns(o.maxOpenConns)
	pool.SetMaxIdleConns(o.maxIdleConns)
	pool.SetConnMaxLifetime(o.connMaxLifetime)

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.PingContext(pingCtx); err != nil {
		_ = pool.Close()
		return nil, fmt.Errorf("database: ping postgres: %w", err)
	}

	return &DB{DB: pool, DSN: dsn}, nil
}

// NormalizeURL validates that rawURL is a Postgres connection string and
// returns it unchanged. Exposed so tests can validate configuration without
// opening a connection.
func NormalizeURL(rawURL string) (string, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return "", errors.New("database: DOT_DB_URL is empty")
	}
	if !strings.HasPrefix(rawURL, "postgres://") && !strings.HasPrefix(rawURL, "postgresql://") {
		return "", fmt.Errorf(
			"database: unsupported URL %q: expected postgres:// or postgresql://", rawURL)
	}
	return rawURL, nil
}

// EntDriver returns an ent driver backed by this connection pool. Services
// pass it to their generated ent client so ent never opens a second pool:
//
//	client := ent.NewClient(ent.Driver(db.EntDriver()))
func (d *DB) EntDriver() *entsql.Driver {
	return entsql.OpenDB(dialect.Postgres, d.DB)
}

// HealthCheck is a readiness probe.
func (d *DB) HealthCheck(ctx context.Context) error {
	return d.PingContext(ctx)
}
