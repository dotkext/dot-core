// Package testing provides shared fixtures for dot services. Tests run against
// in-memory SQLite by default; setting DOT_TEST_POSTGRES_URL runs the same
// suite against Postgres, which is how engine compatibility is enforced.
package testing

import (
	"context"
	"os"
	"testing"

	"github.com/google/uuid"

	"github.com/dotcore/dot-core/pkg/database"
)

// PostgresURL returns the configured parity-test database or skips the test.
// It intentionally never fabricates a URL: CI decides whether to provide one.
func PostgresURL(t *testing.T) string {
	t.Helper()
	url := os.Getenv("DOT_TEST_POSTGRES_URL")
	if url == "" {
		t.Skip("DOT_TEST_POSTGRES_URL is not set; skipping Postgres parity run")
	}
	return url
}

// OpenDB opens an isolated database. Successive calls in one test binary are
// independent.
func OpenDB(t *testing.T, url string) *database.DB {
	t.Helper()
	ctx := context.Background()
	db, err := database.Open(ctx, url)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// SQLiteURL returns a unique in-memory SQLite URL. Every call creates its own
// shared-cache database, so parallel tests never see each other's rows.
func SQLiteURL(t *testing.T) string {
	t.Helper()
	return "sqlite://file:dot-" + uuid.NewString() + "?mode=memory&cache=shared"
}

// DB returns a fresh in-memory SQLite database for the test.
func DB(t *testing.T) *database.DB {
	t.Helper()
	return OpenDB(t, SQLiteURL(t))
}
