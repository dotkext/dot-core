// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

// Package testing provides shared fixtures for dot services. Database-backed
// tests require DOT_TEST_POSTGRES_URL and skip when it is unset.
//
// Every OpenDB call creates an isolated Postgres schema, so test packages can
// run in parallel against one database server without sharing rows.
package testing

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/dotcore/dot-core/pkg/database"
)

// PostgresURL returns the configured integration database or skips the test.
// It intentionally never fabricates a URL: CI and developers decide which
// database the suite runs against.
func PostgresURL(t *testing.T) string {
	t.Helper()
	url := os.Getenv("DOT_TEST_POSTGRES_URL")
	if url == "" {
		t.Skip("DOT_TEST_POSTGRES_URL is not set; skipping database-backed test")
	}
	return url
}

// OpenDB opens the integration database in a fresh schema and drops it when the
// test finishes.
func OpenDB(t *testing.T, url string) *database.DB {
	t.Helper()
	ctx := context.Background()

	admin, err := database.Open(ctx, url)
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}

	schema := "test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		_ = admin.Close()
		t.Fatalf("create test schema: %v", err)
	}

	db, err := database.Open(ctx, withSearchPath(url, schema))
	if err != nil {
		_, _ = admin.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE")
		_ = admin.Close()
		t.Fatalf("open isolated test schema: %v", err)
	}

	t.Cleanup(func() {
		_ = db.Close()
		_, _ = admin.ExecContext(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		_ = admin.Close()
	})
	return db
}

func withSearchPath(url, schema string) string {
	separator := "?"
	if strings.Contains(url, "?") {
		separator = "&"
	}
	return fmt.Sprintf("%s%ssearch_path=%s", url, separator, schema)
}
