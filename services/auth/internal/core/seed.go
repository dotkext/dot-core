// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package core

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	"github.com/google/uuid"

	"github.com/dotcore/dot-core/pkg/database"
	"github.com/dotcore/dot-core/services/auth/ent/serviceidentity"
)

// ServiceSeed declares a service identity to create or update on startup.
type ServiceSeed struct {
	Name      string   `json:"name"`
	PublicKey string   `json:"public_key"`
	Scopes    []string `json:"scopes"`
	// DatabaseURL is sealed with the master key and handed to the service at
	// startup. It never needs to live in the service repository.
	DatabaseURL string `json:"database_url"`
}

// ParseServiceSeeds decodes DOT_AUTH_SERVICE_SEEDS.
func ParseServiceSeeds(raw string) ([]ServiceSeed, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var seeds []ServiceSeed
	if err := json.Unmarshal([]byte(raw), &seeds); err != nil {
		return nil, fmt.Errorf("config: DOT_AUTH_SERVICE_SEEDS: %w", err)
	}
	return seeds, nil
}

// SeedServices idempotently registers service identities and provisions their
// database connection. Re-seeding updates the database DSN and scopes, which is
// how a connection string is rotated without editing any service project.
func (s *Service) SeedServices(ctx context.Context, seeds []ServiceSeed) error {
	for _, seed := range seeds {
		name := strings.ToLower(strings.TrimSpace(seed.Name))
		if name == "" {
			return fmt.Errorf("seed: service name is required")
		}
		publicKey, err := base64.StdEncoding.DecodeString(seed.PublicKey)
		if err != nil || len(publicKey) != ed25519.PublicKeySize {
			return fmt.Errorf("seed: service %q public_key must be a base64 Ed25519 public key", name)
		}

		sealed := ""
		if strings.TrimSpace(seed.DatabaseURL) != "" {
			dsn, err := database.NormalizeURL(seed.DatabaseURL)
			if err != nil {
				return fmt.Errorf("seed: service %q database_url: %w", name, err)
			}
			sealed, err = s.keys.Seal([]byte(dsn))
			if err != nil {
				return fmt.Errorf("seed: seal database_url for %q: %w", name, err)
			}
		}

		exists, err := s.client.ServiceIdentity.Query().
			Where(serviceidentity.NameEQ(name)).
			Exist(ctx)
		if err != nil {
			return fmt.Errorf("seed: lookup %q: %w", name, err)
		}

		if exists {
			update := s.client.ServiceIdentity.Update().
				Where(serviceidentity.NameEQ(name))
			changed := false
			if sealed != "" {
				update.SetDatabaseURLEnc(sealed)
				changed = true
			}
			if len(seed.Scopes) > 0 {
				update.SetScopes(marshalScopes(seed.Scopes))
				changed = true
			}
			if changed {
				if _, err := update.Save(ctx); err != nil {
					return fmt.Errorf("seed: update %q: %w", name, err)
				}
				slog.Info("service identity updated", "service", name)
			}
			continue
		}

		create := s.client.ServiceIdentity.Create().
			SetID(uuid.NewString()).
			SetName(name).
			SetPublicKey(seed.PublicKey).
			SetScopes(marshalScopes(seed.Scopes))
		if sealed != "" {
			create.SetDatabaseURLEnc(sealed)
		}
		if _, err := create.Save(ctx); err != nil {
			return fmt.Errorf("seed: create %q: %w", name, err)
		}
		slog.Info("service identity seeded", "service", name, "scopes", seed.Scopes)
	}
	return nil
}
