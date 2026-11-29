// Package migrate owns schema evolution. Development and tests use ent's
// schema-first auto-migration (identical semantics on Postgres and SQLite).
// Production deployments may switch to versioned SQL migrations, applied by
// Apply, once reviewed artifacts are generated with Atlas from the same ent
// schema (see Taskfile "migrate:diff").
package migrate

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"entgo.io/ent/dialect/sql/schema"

	"github.com/dotcore/dot-core/pkg/database"
)

// SchemaCreator is the generated ent client's schema builder.
type SchemaCreator interface {
	Create(ctx context.Context, opts ...schema.MigrateOption) error
}

// Auto migrates the schema to match the ent definitions. Safe for concurrent
// tests; intended for dev/test and simple deployments.
//
// On Postgres, migration is serialized across replicas with a session-level
// advisory lock, so rolling out a new version never runs two competing schema
// migrations at once. SQLite is single-node by definition and needs no lock.
func Auto(ctx context.Context, db *database.DB, s SchemaCreator, opts ...schema.MigrateOption) error {
	if db.Dialect == database.Postgres {
		conn, err := db.Conn(ctx)
		if err != nil {
			return fmt.Errorf("migrate: acquire lock connection: %w", err)
		}
		if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", advisoryLockKey); err != nil {
			_ = conn.Close()
			return fmt.Errorf("migrate: acquire advisory lock: %w", err)
		}
		defer func() {
			_, _ = conn.ExecContext(context.Background(), "SELECT pg_advisory_unlock($1)", advisoryLockKey)
			_ = conn.Close()
		}()
	}
	if err := s.Create(ctx, opts...); err != nil {
		return fmt.Errorf("migrate: auto migration: %w", err)
	}
	return nil
}

// advisoryLockKey is an arbitrary but stable 64-bit key shared by dot services.
const advisoryLockKey int64 = 0x646f74436f726500

// Apply runs versioned .sql files in lexical order from dir. If dir contains an
// engine subdirectory (postgres/ or sqlite/), that directory is used. Applied
// versions are tracked in schema_migrations.
//
// Each file is executed inside a transaction. Prefer one statement per file or
// rely on the driver's multi-statement support.
func Apply(ctx context.Context, db *database.DB, dir string) error {
	engineDir := filepath.Join(dir, db.Engine())
	if info, err := os.Stat(engineDir); err == nil && info.IsDir() {
		dir = engineDir
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("migrate: read %q: %w", dir, err)
	}
	files := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)

	if _, err := db.ExecContext(ctx,
		`CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY,
			applied_at TIMESTAMP NOT NULL
		)`); err != nil {
		return fmt.Errorf("migrate: ensure schema_migrations: %w", err)
	}

	for _, name := range files {
		applied, err := isApplied(ctx, db.DB, name)
		if err != nil {
			return err
		}
		if applied {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return fmt.Errorf("migrate: read %q: %w", name, err)
		}
		if err := applyFile(ctx, db.DB, name, string(body)); err != nil {
			return err
		}
	}
	return nil
}

func isApplied(ctx context.Context, db *sql.DB, version string) (bool, error) {
	var count int
	err := db.QueryRowContext(ctx,
		`SELECT COUNT(1) FROM schema_migrations WHERE version = $1`, version).Scan(&count)
	if err != nil {
		// SQLite also accepts $1; if not, fall back to positional compatibility.
		err = db.QueryRowContext(ctx,
			`SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, version).Scan(&count)
	}
	if err != nil {
		return false, fmt.Errorf("migrate: check %q: %w", version, err)
	}
	return count > 0, nil
}

func applyFile(ctx context.Context, db *sql.DB, name, body string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("migrate: begin %q: %w", name, err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, body); err != nil {
		return fmt.Errorf("migrate: apply %q: %w", name, err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_migrations (version, applied_at) VALUES ($1, $2)`,
		name, time.Now().UTC()); err != nil {
		if _, err2 := tx.ExecContext(ctx,
			`INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`,
			name, time.Now().UTC()); err2 != nil {
			return fmt.Errorf("migrate: record %q: %w", name, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("migrate: commit %q: %w", name, err)
	}
	return nil
}
