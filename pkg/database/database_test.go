package database_test

import (
	"strings"
	"testing"

	"github.com/dotcore/dot-core/pkg/database"
)

func TestParseURL(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		input   string
		dialect database.Dialect
		driver  string
		wantErr bool
	}{
		{"postgres", "postgres://user:pass@localhost:5432/dot", database.Postgres, "pgx", false},
		{"postgresql alias", "postgresql://localhost/dot", database.Postgres, "pgx", false},
		{"sqlite path", "sqlite://./data/dot.db", database.SQLite, "sqlite", false},
		{"sqlite file uri", "sqlite://file:dot.db?cache=shared", database.SQLite, "sqlite", false},
		{"file uri", "file:dot.db?mode=memory&cache=shared", database.SQLite, "sqlite", false},
		{"unknown", "mysql://localhost/dot", "", "", true},
		{"empty", "", "", "", true},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dialect, driver, _, err := database.ParseURL(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q", tc.input)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if dialect != tc.dialect || driver != tc.driver {
				t.Fatalf("got %s/%s want %s/%s", dialect, driver, tc.dialect, tc.driver)
			}
		})
	}
}

func TestSQLiteDSNAlwaysCarriesSafetyPragmas(t *testing.T) {
	t.Parallel()
	_, _, dsn, err := database.ParseURL("sqlite://./data/dot.db")
	if err != nil {
		t.Fatal(err)
	}
	for _, pragma := range []string{"journal_mode", "busy_timeout", "foreign_keys", "synchronous"} {
		if !strings.Contains(dsn, pragma) {
			t.Fatalf("dsn missing %s: %s", pragma, dsn)
		}
	}
}

func TestOpenInMemorySQLite(t *testing.T) {
	t.Parallel()
	db, err := database.Open(t.Context(), "sqlite://file:parse-test?mode=memory&cache=shared")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()
	if db.Engine() != "sqlite" || db.EntDialect() != "sqlite3" {
		t.Fatalf("unexpected engine metadata: %s/%s", db.Engine(), db.EntDialect())
	}
	if err := db.HealthCheck(t.Context()); err != nil {
		t.Fatalf("health check: %v", err)
	}
}
