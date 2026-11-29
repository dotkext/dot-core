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

	"github.com/dotcore/dot-core/services/auth/ent/serviceidentity"
)

// ServiceSeed declares a service identity to create on startup when missing.
type ServiceSeed struct {
	Name      string   `json:"name"`
	PublicKey string   `json:"public_key"`
	Scopes    []string `json:"scopes"`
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

// SeedServices idempotently registers service identities. This is the bootstrap
// path for a fresh deployment; subsequent membership is managed administratively.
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
		exists, err := s.client.ServiceIdentity.Query().
			Where(serviceidentity.NameEQ(name)).
			Exist(ctx)
		if err != nil {
			return fmt.Errorf("seed: lookup %q: %w", name, err)
		}
		if exists {
			continue
		}
		if _, err := s.client.ServiceIdentity.Create().
			SetID(uuid.NewString()).
			SetName(name).
			SetPublicKey(seed.PublicKey).
			SetScopes(marshalScopes(seed.Scopes)).
			Save(ctx); err != nil {
			return fmt.Errorf("seed: create %q: %w", name, err)
		}
		slog.Info("service identity seeded", "service", name, "scopes", seed.Scopes)
	}
	return nil
}
