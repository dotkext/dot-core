// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package core_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	authpkg "github.com/dotcore/dot-core/pkg/auth"
	apperrors "github.com/dotcore/dot-core/pkg/errors"
	testingpkg "github.com/dotcore/dot-core/pkg/testing"
	"github.com/dotcore/dot-core/services/auth/ent/serviceidentity"
	"github.com/dotcore/dot-core/services/auth/internal/core"
)

func serviceAccessToken(t *testing.T, svc *core.Service, name string, privateKey ed25519.PrivateKey) string {
	t.Helper()
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("nonce: %v", err)
	}
	issuedAt := time.Now().UTC()
	token, err := svc.IssueServiceToken(context.Background(), core.ServiceTokenRequest{
		ServiceName: name,
		Nonce:       nonce,
		IssuedAt:    issuedAt,
		Signature:   authpkg.SignServiceChallenge(privateKey, name, issuedAt, nonce),
	})
	if err != nil {
		t.Fatalf("issue service token for %s: %v", name, err)
	}
	return token.AccessToken
}

func TestDatabaseConnectionProvisioning(t *testing.T) {
	db := testingpkg.OpenDB(t, testingpkg.PostgresURL(t))
	svc, _, client, _ := newFixture(t, db)
	ctx := context.Background()

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	if err := svc.SeedServices(ctx, []core.ServiceSeed{{
		Name:        "dot-worker",
		PublicKey:   base64.StdEncoding.EncodeToString(publicKey),
		Scopes:      []string{core.ScopeUsersRead},
		DatabaseURL: db.DSN,
	}}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// The DSN must be sealed at rest.
	row, err := client.ServiceIdentity.Query().
		Where(serviceidentity.NameEQ("dot-worker")).
		Only(ctx)
	if err != nil {
		t.Fatalf("read identity: %v", err)
	}
	if row.DatabaseURLEnc == "" || row.DatabaseURLEnc == db.DSN {
		t.Fatal("database URL is not encrypted at rest")
	}

	access := serviceAccessToken(t, svc, "dot-worker", privateKey)
	claims, err := svc.Verifier().Verify(ctx, access)
	if err != nil {
		t.Fatalf("verify service token: %v", err)
	}
	dsn, err := svc.GetDatabaseConnection(authpkg.WithClaims(ctx, claims))
	if err != nil {
		t.Fatalf("get database connection: %v", err)
	}
	if dsn != db.DSN {
		t.Fatalf("unexpected dsn: %q", dsn)
	}

	// Re-seeding rotates the provisioned DSN.
	rotated := db.DSN + "&application_name=rotated"
	if err := svc.SeedServices(ctx, []core.ServiceSeed{{
		Name:        "dot-worker",
		PublicKey:   base64.StdEncoding.EncodeToString(publicKey),
		Scopes:      []string{core.ScopeUsersRead},
		DatabaseURL: rotated,
	}}); err != nil {
		t.Fatalf("re-seed: %v", err)
	}
	dsn, err = svc.GetDatabaseConnection(authpkg.WithClaims(ctx, claims))
	if err != nil || dsn != rotated {
		t.Fatalf("rotated dsn: %q err=%v", dsn, err)
	}

	// A service without a provisioned database is rejected, not left guessing.
	otherPublic, otherPrivate, _ := ed25519.GenerateKey(rand.Reader)
	if err := svc.SeedServices(ctx, []core.ServiceSeed{{
		Name:      "dot-nodb",
		PublicKey: base64.StdEncoding.EncodeToString(otherPublic),
		Scopes:    []string{"*"},
	}}); err != nil {
		t.Fatalf("seed no-db service: %v", err)
	}
	noDBToken := serviceAccessToken(t, svc, "dot-nodb", otherPrivate)
	noDBClaims, _ := svc.Verifier().Verify(ctx, noDBToken)
	if _, err := svc.GetDatabaseConnection(authpkg.WithClaims(ctx, noDBClaims)); !apperrors.IsKind(err, apperrors.KindFailedPrecondition) {
		t.Fatalf("unprovisioned service: %v", err)
	}

	// A user token can never read database configuration.
	register(t, svc, "dbuser@example.com", "dbuser")
	tokens := login(t, svc, "dbuser", testPassword, "10.18.0.1")
	userCtx, _ := authedContext(t, svc, tokens.AccessToken)
	if _, err := svc.GetDatabaseConnection(userCtx); !apperrors.IsKind(err, apperrors.KindPermissionDenied) {
		t.Fatalf("user token fetched database config: %v", err)
	}
}
