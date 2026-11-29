// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package core_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	authpkg "github.com/dotcore/dot-core/pkg/auth"
	"github.com/dotcore/dot-core/pkg/config"
	"github.com/dotcore/dot-core/pkg/database"
	apperrors "github.com/dotcore/dot-core/pkg/errors"
	"github.com/dotcore/dot-core/pkg/migrate"
	testingpkg "github.com/dotcore/dot-core/pkg/testing"
	"github.com/dotcore/dot-core/services/auth/ent"
	"github.com/dotcore/dot-core/services/auth/internal/core"
	"github.com/dotcore/dot-core/services/auth/internal/keyring"
)

func newFixture(t *testing.T, db *database.DB, configure ...func(*core.Config)) (*core.Service, *keyring.Keyring, *ent.Client, *fakeMailer) {
	t.Helper()
	ctx := context.Background()
	client := ent.NewClient(ent.Driver(db.EntDriver()))
	t.Cleanup(func() { _ = client.Close() })
	if err := migrate.Auto(ctx, db, client.Schema); err != nil {
		t.Fatalf("auto migrate: %v", err)
	}

	masterKey := bytes.Repeat([]byte{7}, 32)
	keys := keyring.New(client, masterKey, 2*time.Hour, time.Hour)
	if _, err := keys.EnsureActive(ctx); err != nil {
		t.Fatalf("ensure signing key: %v", err)
	}

	cfg := &core.Config{
		Base: config.Base{
			Env:          "test",
			ServiceName:  "dot-auth",
			LogLevel:     "error",
			AuthIssuer:   "dot-auth",
			AuthAudience: "dot",
			DBURL:        db.DSN,
		},
		MasterKey:           base64.StdEncoding.EncodeToString(masterKey),
		AccessTTL:           time.Minute,
		RefreshTTL:          24 * time.Hour,
		KeyGrace:            2 * time.Hour,
		KeyRotationInterval: time.Hour,
		AllowRegistration:   true,
		APIKeyDefaultTTL:    time.Hour,
		ServiceClockSkew:    5 * time.Minute,
		VerifyTokenTTL:      time.Hour,
		ResetTokenTTL:       time.Hour,
		LinkBase:            "http://auth.test",
	}
	for _, apply := range configure {
		apply(cfg)
	}
	mailer := &fakeMailer{}
	svc := core.New(cfg, client, keys, nil, authpkg.NewDenylist(), core.WithMailer(mailer))
	return svc, keys, client, mailer
}

// TestAuthLifecycle runs the full identity scenario against Postgres. It skips
// unless DOT_TEST_POSTGRES_URL points at a disposable database.
func TestAuthLifecycle(t *testing.T) {
	scenario(t, testingpkg.OpenDB(t, testingpkg.PostgresURL(t)))
}

func scenario(t *testing.T, db *database.DB) {
	ctx := context.Background()
	svc, keys, _, _ := newFixture(t, db)

	// ---- registration ----
	alice, err := svc.Register(ctx, core.Registration{
		Email:       "Alice@Example.com",
		Username:    "Alice",
		Password:    "correct horse battery staple",
		DisplayName: "Alice",
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if alice.Email != "alice@example.com" || alice.Username != "alice" {
		t.Fatalf("registration did not normalize identity: %+v", alice)
	}
	if _, err := svc.Register(ctx, core.Registration{
		Email:    "alice@example.com",
		Username: "alice2",
		Password: "correct horse battery staple",
	}); !apperrors.IsKind(err, apperrors.KindAlreadyExists) {
		t.Fatalf("duplicate registration: got %v", err)
	}

	// ---- login failures ----
	if _, _, err := svc.Login(ctx, core.LoginInput{Identifier: "alice", Password: "wrong", IP: "10.0.0.1"}); !apperrors.IsKind(err, apperrors.KindUnauthenticated) {
		t.Fatalf("wrong password: got %v", err)
	}
	if _, _, err := svc.Login(ctx, core.LoginInput{Identifier: "nobody", Password: "whatever", IP: "10.0.0.1"}); !apperrors.IsKind(err, apperrors.KindUnauthenticated) {
		t.Fatalf("unknown account: got %v", err)
	}

	// ---- login ----
	user, tokens, err := svc.Login(ctx, core.LoginInput{
		Identifier: "alice", Password: "correct horse battery staple",
		IP: "10.0.0.2", UserAgent: "test",
	})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if user.ID != alice.ID || tokens.AccessToken == "" || tokens.RefreshToken == "" {
		t.Fatalf("unexpected login result: %+v", tokens)
	}

	claims, err := svc.Verifier().Verify(ctx, tokens.AccessToken)
	if err != nil {
		t.Fatalf("verify access token: %v", err)
	}
	if claims.Subject != alice.ID || claims.Kind != authpkg.KindUser || !claims.HasScope(core.ScopeUser) {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	authed := authpkg.WithClaims(ctx, claims)
	got, err := svc.GetUser(authed, "")
	if err != nil || got.ID != alice.ID {
		t.Fatalf("get self: %v %v", got, err)
	}
	if _, err := svc.GetUser(ctx, alice.ID); !apperrors.IsKind(err, apperrors.KindUnauthenticated) {
		t.Fatalf("unauthenticated GetUser: got %v", err)
	}

	// ---- refresh rotation and reuse detection ----
	rotated, err := svc.Refresh(ctx, tokens.RefreshToken)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if rotated.RefreshToken == tokens.RefreshToken {
		t.Fatal("refresh token was not rotated")
	}
	if _, err := svc.Refresh(ctx, tokens.RefreshToken); !errors.Is(err, core.ErrRefreshReused) {
		t.Fatalf("reused refresh token: got %v", err)
	}
	// The reuse revoked the whole family, including the rotated token; any
	// revoked refresh token is treated as reuse from then on.
	if _, err := svc.Refresh(ctx, rotated.RefreshToken); !errors.Is(err, core.ErrRefreshReused) {
		t.Fatalf("refresh after family revocation: got %v", err)
	}

	// ---- logout revokes the access token immediately ----
	_, tokens, err = svc.Login(ctx, core.LoginInput{
		Identifier: "alice@example.com", Password: "correct horse battery staple", IP: "10.0.0.3",
	})
	if err != nil {
		t.Fatalf("second login: %v", err)
	}
	revoked, err := svc.Logout(ctx, tokens.RefreshToken, tokens.AccessToken)
	if err != nil || !revoked {
		t.Fatalf("logout: revoked=%v err=%v", revoked, err)
	}
	introspection, err := svc.Introspect(ctx, tokens.AccessToken)
	if err != nil || introspection.Active {
		t.Fatalf("revoked token introspects active: %+v %v", introspection, err)
	}

	// ---- password change invalidates sessions and old credentials ----
	_, tokens, err = svc.Login(ctx, core.LoginInput{
		Identifier: "alice", Password: "correct horse battery staple", IP: "10.0.0.4",
	})
	if err != nil {
		t.Fatalf("login before password change: %v", err)
	}
	claims, _ = svc.Verifier().Verify(ctx, tokens.AccessToken)
	revokedSessions, err := svc.ChangePassword(authpkg.WithClaims(ctx, claims),
		"correct horse battery staple", "a brand new passphrase")
	if err != nil {
		t.Fatalf("change password: %v", err)
	}
	if revokedSessions < 1 {
		t.Fatalf("expected revoked sessions, got %d", revokedSessions)
	}
	if _, _, err := svc.Login(ctx, core.LoginInput{
		Identifier: "alice", Password: "correct horse battery staple", IP: "10.0.0.5",
	}); !apperrors.IsKind(err, apperrors.KindUnauthenticated) {
		t.Fatalf("old password still works: %v", err)
	}
	_, tokens, err = svc.Login(ctx, core.LoginInput{
		Identifier: "alice", Password: "a brand new passphrase", IP: "10.0.0.6",
	})
	if err != nil {
		t.Fatalf("login with new password: %v", err)
	}

	// ---- API keys ----
	claims, _ = svc.Verifier().Verify(ctx, tokens.AccessToken)
	apiKey, secret, err := svc.CreateAPIKey(authpkg.WithClaims(ctx, claims), core.CreateAPIKeyInput{
		Name: "ci-pipeline", Scopes: []string{core.ScopeUsersRead},
	})
	if err != nil {
		t.Fatalf("create api key: %v", err)
	}
	if apiKey.Prefix == "" || secret == "" {
		t.Fatal("api key material missing")
	}
	keyIntrospection, err := svc.Introspect(ctx, secret)
	if err != nil || !keyIntrospection.Active || keyIntrospection.Kind != "api_key" {
		t.Fatalf("api key introspect: %+v %v", keyIntrospection, err)
	}
	if _, err := svc.RevokeAPIKey(authpkg.WithClaims(ctx, claims), apiKey.ID); err != nil {
		t.Fatalf("revoke api key: %v", err)
	}
	keyIntrospection, _ = svc.Introspect(ctx, secret)
	if keyIntrospection.Active {
		t.Fatal("revoked api key still active")
	}

	// ---- service identities and signed challenges ----
	servicePub, servicePriv, _ := ed25519.GenerateKey(rand.Reader)
	if err := svc.SeedServices(ctx, []core.ServiceSeed{{
		Name:      "dot-billing",
		PublicKey: base64.StdEncoding.EncodeToString(servicePub),
		Scopes:    []string{core.ScopeUsersRead},
	}}); err != nil {
		t.Fatalf("seed service: %v", err)
	}
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	issuedAt := time.Now().UTC()
	serviceToken, err := svc.IssueServiceToken(ctx, core.ServiceTokenRequest{
		ServiceName: "dot-billing",
		Nonce:       nonce,
		IssuedAt:    issuedAt,
		Signature:   authpkg.SignServiceChallenge(servicePriv, "dot-billing", issuedAt, nonce),
		Scopes:      []string{core.ScopeUsersRead},
	})
	if err != nil {
		t.Fatalf("issue service token: %v", err)
	}
	serviceClaims, err := svc.Verifier().Verify(ctx, serviceToken.AccessToken)
	if err != nil {
		t.Fatalf("verify service token: %v", err)
	}
	if serviceClaims.Kind != authpkg.KindService || serviceClaims.Service != "dot-billing" ||
		!serviceClaims.HasScope(core.ScopeUsersRead) {
		t.Fatalf("unexpected service claims: %+v", serviceClaims)
	}
	if _, err := svc.IssueServiceToken(ctx, core.ServiceTokenRequest{
		ServiceName: "dot-billing",
		Nonce:       nonce,
		IssuedAt:    issuedAt,
		Signature:   authpkg.SignServiceChallenge(servicePriv, "dot-billing", issuedAt, nonce),
		Scopes:      []string{core.ScopeUsersRead},
	}); !apperrors.IsKind(err, apperrors.KindUnauthenticated) {
		t.Fatalf("nonce replay accepted: %v", err)
	}
	if _, err := svc.IssueServiceToken(ctx, core.ServiceTokenRequest{
		ServiceName: "dot-billing",
		Nonce:       nonce,
		IssuedAt:    issuedAt,
		Signature:   authpkg.SignServiceChallenge(servicePriv, "dot-billing", issuedAt, nonce),
		Scopes:      []string{"*"},
	}); !apperrors.IsKind(err, apperrors.KindUnauthenticated) {
		t.Fatalf("replayed nonce should fail before scope check: %v", err)
	}

	// ---- JWKS endpoint and remote verification (the cross-service path) ----
	jwksServer := httptest.NewServer(svc.JWKSHandler())
	defer jwksServer.Close()

	resp, err := http.Get(jwksServer.URL)
	if err != nil {
		t.Fatalf("fetch jwks: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	set, err := authpkg.ParseKeySet(body)
	if err != nil || set.Len() == 0 {
		t.Fatalf("parse jwks: len=%d err=%v", set.Len(), err)
	}

	remote, err := authpkg.NewRemoteVerifier(ctx, jwksServer.URL, "dot-auth", "dot")
	if err != nil {
		t.Fatalf("remote verifier: %v", err)
	}
	if _, err := remote.Verify(ctx, tokens.AccessToken); err != nil {
		t.Fatalf("remote verify: %v", err)
	}

	// ---- key rotation keeps live tokens verifiable ----
	before := tokens.AccessToken
	if _, err := keys.Rotate(ctx); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if _, err := remote.Verify(ctx, before); err != nil {
		t.Fatalf("token signed before rotation no longer verifies: %v", err)
	}
	_, freshTokens, err := svc.Login(ctx, core.LoginInput{
		Identifier: "alice", Password: "a brand new passphrase", IP: "10.0.0.7",
	})
	if err != nil {
		t.Fatalf("login after rotation: %v", err)
	}
	if _, err := svc.Verifier().Verify(ctx, freshTokens.AccessToken); err != nil {
		t.Fatalf("token after rotation: %v", err)
	}

	// ---- JWKS is valid JSON with an alg/kid ----
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("jwks is not json: %v", err)
	}
	if _, ok := doc["keys"]; !ok {
		t.Fatal("jwks lacks keys array")
	}
}
