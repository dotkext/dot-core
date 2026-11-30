// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package handler_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	stderrors "errors"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	authv1 "github.com/dotcore/dot-core/gen/dot/auth/v1"
	"github.com/dotcore/dot-core/pkg/auth"
	"github.com/dotcore/dot-core/pkg/config"
	"github.com/dotcore/dot-core/pkg/dbconfig"
	apperrors "github.com/dotcore/dot-core/pkg/errors"
	"github.com/dotcore/dot-core/pkg/grpcx"
	"github.com/dotcore/dot-core/pkg/migrate"
	"github.com/dotcore/dot-core/pkg/serviceauth"
	testingpkg "github.com/dotcore/dot-core/pkg/testing"
	"github.com/dotcore/dot-core/services/auth/ent"
	"github.com/dotcore/dot-core/services/auth/internal/core"
	"github.com/dotcore/dot-core/services/auth/internal/handler"
	"github.com/dotcore/dot-core/services/auth/internal/keyring"
)

// TestGRPCFlow exercises the real server: interceptors, automatic error
// translation, token verification and handler wiring over a real gRPC client.
func TestGRPCFlow(t *testing.T) {
	ctx := context.Background()
	db := testingpkg.OpenDB(t, testingpkg.PostgresURL(t))
	client := ent.NewClient(ent.Driver(db.EntDriver()))
	t.Cleanup(func() { _ = client.Close() })
	if err := migrate.Auto(ctx, db, client.Schema); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = 9
	}
	keys := keyring.New(client, masterKey, 2*time.Hour, time.Hour)
	if _, err := keys.EnsureActive(ctx); err != nil {
		t.Fatalf("ensure key: %v", err)
	}
	cfg := &core.Config{
		Base: config.Base{
			Env: "test", ServiceName: "dot-auth", LogLevel: "error",
			AuthIssuer: "dot-auth", AuthAudience: "dot", DBURL: db.DSN,
		},
		AccessTTL: time.Minute, RefreshTTL: time.Hour, KeyGrace: 2 * time.Hour,
		KeyRotationInterval: time.Hour, AllowRegistration: true,
		APIKeyDefaultTTL: time.Hour, ServiceClockSkew: 5 * time.Minute,
	}
	denylist := auth.NewDenylist()
	svc := core.New(cfg, client, keys, nil, denylist)

	// Provision a service identity with a database DSN for the end-to-end
	// retrieval test below.
	servicePublic, servicePrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("service key: %v", err)
	}
	if err := svc.SeedServices(ctx, []core.ServiceSeed{{
		Name:        "dot-e2e",
		PublicKey:   base64.StdEncoding.EncodeToString(servicePublic),
		Scopes:      []string{"*"},
		DatabaseURL: db.DSN,
	}}); err != nil {
		t.Fatalf("seed service: %v", err)
	}

	public := make(map[string]bool)
	for _, method := range handler.PublicMethods() {
		public[method] = true
	}
	server := grpcx.NewServer(grpcx.ServerOptions{
		ServiceName: "dot-auth", Verifier: svc.Verifier(), Denylist: denylist, PublicMethods: public,
	})
	authv1.RegisterAuthServiceServer(server, handler.New(svc))

	listener := bufconn.Listen(1 << 20)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return listener.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	authClient := authv1.NewAuthServiceClient(conn)

	// Public registration and login.
	reg, err := authClient.Register(ctx, &authv1.RegisterRequest{
		Email: "bob@example.com", Username: "bob",
		Password: "correct horse battery staple", DisplayName: "Bob",
	})
	if err != nil {
		t.Fatalf("register over grpc: %v", err)
	}
	if reg.GetUser().GetId() == "" {
		t.Fatal("register returned no user")
	}
	login, err := authClient.Login(ctx, &authv1.LoginRequest{
		Identifier: "bob", Password: "correct horse battery staple",
	})
	if err != nil {
		t.Fatalf("login over grpc: %v", err)
	}
	access := login.GetTokens().GetAccessToken()
	if access == "" {
		t.Fatal("login returned no access token")
	}

	// Protected call without a token must fail with Unauthenticated.
	if _, err := authClient.GetUser(ctx, &authv1.GetUserRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unauthenticated GetUser: got %v", status.Code(err))
	}

	// Protected call with a forwarded token succeeds.
	authedCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+access))
	me, err := authClient.GetUser(authedCtx, &authv1.GetUserRequest{})
	if err != nil {
		t.Fatalf("authenticated GetUser: %v", err)
	}
	if me.GetUser().GetUsername() != "bob" {
		t.Fatalf("unexpected user: %+v", me.GetUser())
	}
	if !me.GetUser().GetEmailVerified() {
		t.Fatal("registration without verification requirement should be verified")
	}

	// Session management over the real interceptor chain.
	sessions, err := authClient.ListSessions(authedCtx, &authv1.ListSessionsRequest{})
	if err != nil {
		t.Fatalf("list sessions: %v", err)
	}
	if len(sessions.GetSessions()) != 1 || sessions.GetCurrentSessionId() == "" {
		t.Fatalf("unexpected sessions: %+v", sessions.GetSessions())
	}

	// Domain errors survive the transport with code and kind intact.
	_, err = authClient.Login(ctx, &authv1.LoginRequest{Identifier: "bob", Password: "nope"})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("bad login code: %v", status.Code(err))
	}
	domain := apperrors.FromGRPC(err)
	var domainErr *apperrors.Error
	if !stderrors.As(domain, &domainErr) || domainErr.Code != "invalid_credentials" {
		t.Fatalf("error detail lost: %v", domain)
	}

	// Logout revokes the access token; the next protected call fails.
	if _, err := authClient.Logout(authedCtx, &authv1.LogoutRequest{
		RefreshToken: login.GetTokens().GetRefreshToken(),
		AccessToken:  access,
	}); err != nil {
		t.Fatalf("logout: %v", err)
	}
	if _, err := authClient.GetUser(authedCtx, &authv1.GetUserRequest{}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("revoked token still accepted: %v", status.Code(err))
	}

	// Service identity flow: obtain a service token, retrieve the provisioned
	// DSN and open a second pool with it.
	tokenSource, err := serviceauth.NewTokenSource(authClient, serviceauth.Credentials{
		ServiceName: "dot-e2e",
		PrivateKey:  servicePrivate,
	})
	if err != nil {
		t.Fatalf("token source: %v", err)
	}
	remoteDB, err := dbconfig.Open(ctx, authClient, tokenSource)
	if err != nil {
		t.Fatalf("open remote database: %v", err)
	}
	defer remoteDB.Close()
	if err := remoteDB.HealthCheck(ctx); err != nil {
		t.Fatalf("remote database health: %v", err)
	}
}
