// Package database opens a database connection for either Postgres or SQLite
// from a single URL, applying engine-specific tuning so the rest of the code
// never branches on the engine.
//
// Compatibility contract: every repository in the ecosystem must run identically
// on both engines. The CI parity suite runs the same integration tests against
// SQLite and Postgres to enforce it.
package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"

	_ "github.com/jackc/pgx/v5/stdlib" // postgres driver
	_ "modernc.org/sqlite"             // pure-Go SQLite driver (CGO-free)
)

// Dialect identifies the database engine.
type Dialect string

const (
	Postgres Dialect = "postgres"
	SQLite   Dialect = "sqlite"
)

// DB wraps *sql.DB with engine metadata. ent clients are derived from the same
// pool via Ent(), so migrations, health checks and queries share connections.
type DB struct {
	*sql.DB
	Dialect Dialect
	Driver  string
	DSN     string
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

// Open parses url, opens the matching engine, verifies connectivity and applies
// production-safe defaults.
//
// Supported forms:
//
//	postgres://user:pass@host:5432/dbname?sslmode=require
//	postgresql://...
//	sqlite://./data/dot.db
//	sqlite://file:dot.db?_pragma=busy_timeout(5000)   (custom params pass through)
//	file:dot.db?mode=memory&cache=shared              (tests)
func Open(ctx context.Context, rawURL string, opts ...Option) (*DB, error) {
	dialect, driver, dsn, err := ParseURL(rawURL)
	if err != nil {
		return nil, err
	}

	o := options{
		maxOpenConns:    20,
		maxIdleConns:    10,
		connMaxLifetime: 30 * time.Minute,
	}
	if dialect == SQLite {
		// SQLite is a file engine: WAL gives concurrent readers, but write
		// concurrency is inherently single-writer. A modest pool plus
		// busy_timeout keeps contention graceful.
		o.maxOpenConns = 4
		o.maxIdleConns = 4
		o.connMaxLifetime = 0
	}
	for _, opt := range opts {
		opt(&o)
	}

	if dialect == SQLite {
		if err := ensureSQLiteDir(dsn); err != nil {
			return nil, err
		}
	}

	pool, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, fmt.Errorf("database: open %s: %w", dialect, err)
	}
	pool.SetMaxOpenConns(o.maxOpenConns)
	pool.SetMaxIdleConns(o.maxIdleConns)
	pool.SetConnMaxLifetime(o.connMaxLifetime)

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.PingContext(pingCtx); err != nil {
		_ = pool.Close()
		return nil, fmt.Errorf("database: ping %s: %w", dialect, err)
	}

	return &DB{DB: pool, Dialect: dialect, Driver: driver, DSN: dsn}, nil
}

// ParseURL returns the dialect, registered driver name and driver-ready DSN.
// Exposed so tests can assert dialect selection without opening a connection.
func ParseURL(rawURL string) (Dialect, string, string, error) {
	rawURL = strings.TrimSpace(rawURL)
	switch {
	case strings.HasPrefix(rawURL, "postgres://"), strings.HasPrefix(rawURL, "postgresql://"):
		return Postgres, "pgx", rawURL, nil

	case strings.HasPrefix(rawURL, "sqlite://"):
		rest := strings.TrimPrefix(rawURL, "sqlite://")
		dsn, err := sqliteDSN(rest)
		if err != nil {
			return "", "", "", err
		}
		return SQLite, "sqlite", dsn, nil

	case strings.HasPrefix(rawURL, "file:"):
		dsn, err := sqliteDSN(rawURL)
		if err != nil {
			return "", "", "", err
		}
		return SQLite, "sqlite", dsn, nil
	}
	return "", "", "", fmt.Errorf(
		"database: unsupported URL %q: use postgres:// or sqlite:// (or file: for SQLite)", rawURL)
}

func sqliteDSN(rest string) (string, error) {
	if rest == "" {
		return "", errors.New("database: sqlite URL has an empty path")
	}
	// Normalize to a file: URI so pragmas can be appended as query parameters.
	dsn := rest
	if !strings.HasPrefix(dsn, "file:") {
		dsn = "file:" + dsn
	}
	pragmas := []string{
		"journal_mode(WAL)",
		"busy_timeout(5000)",
		"foreign_keys(1)",
		"synchronous(NORMAL)",
	}
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	var b strings.Builder
	b.WriteString(dsn)
	b.WriteString(sep)
	for i, p := range pragmas {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString("_pragma=")
		b.WriteString(url.QueryEscape(p))
	}
	return b.String(), nil
}

func ensureSQLiteDir(dsn string) error {
	rest := strings.TrimPrefix(dsn, "file:")
	if i := strings.IndexAny(rest, "?"); i >= 0 {
		rest = rest[:i]
	}
	if rest == "" || rest == ":memory:" || strings.HasPrefix(rest, ":memory:") {
		return nil
	}
	// Shared-memory databases do not need a directory.
	if strings.Contains(dsn, "mode=memory") {
		return nil
	}
	dir := filepath.Dir(rest)
	if dir == "." || dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("database: create sqlite directory %q: %w", dir, err)
	}
	return nil
}

// EntDriver returns an ent driver backed by this connection pool. Services
// pass it to their generated ent client so ent never opens a second pool:
//
//	client := ent.NewClient(ent.Driver(db.EntDriver()))
func (d *DB) EntDriver() *entsql.Driver {
	return entsql.OpenDB(d.EntDialect(), d.DB)
}

// EntDialect is the ent dialect name for this engine.
func (d *DB) EntDialect() string {
	if d.Dialect == Postgres {
		return dialect.Postgres
	}
	return dialect.SQLite
}

// HealthCheck is a readiness probe.
func (d *DB) HealthCheck(ctx context.Context) error {
	return d.PingContext(ctx)
}

// Engine reports the dialect for logging and migration directory selection.
func (d *DB) Engine() string { return string(d.Dialect) }
