// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package database_test

import (
	"os"
	"testing"

	"github.com/dotcore/dot-core/pkg/database"
)

func TestNormalizeURL(t *testing.T) {
	t.Parallel()
	valid := []string{
		"postgres://user:pass@localhost:5432/dot",
		"postgresql://localhost/dot",
		"  postgres://localhost/dot  ",
	}
	for _, input := range valid {
		input := input
		t.Run(input, func(t *testing.T) {
			t.Parallel()
			if _, err := database.NormalizeURL(input); err != nil {
				t.Fatalf("valid URL rejected: %v", err)
			}
		})
	}

	invalid := []string{
		"",
		"sqlite://./data/dot.db",
		"file:dot.db",
		"mysql://localhost/dot",
		"localhost:5432",
	}
	for _, input := range invalid {
		input := input
		t.Run("invalid_"+input, func(t *testing.T) {
			t.Parallel()
			if _, err := database.NormalizeURL(input); err == nil {
				t.Fatalf("invalid URL accepted: %q", input)
			}
		})
	}
}

func TestOpenPostgres(t *testing.T) {
	url := os.Getenv("DOT_TEST_POSTGRES_URL")
	if url == "" {
		t.Skip("DOT_TEST_POSTGRES_URL is not set; skipping Postgres integration test")
	}
	db, err := database.Open(t.Context(), url)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()
	if err := db.HealthCheck(t.Context()); err != nil {
		t.Fatalf("health check: %v", err)
	}
	if db.EntDriver() == nil {
		t.Fatal("ent driver is nil")
	}
}
