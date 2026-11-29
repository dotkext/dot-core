// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

// Command auth is the master identity provider of the dot ecosystem.
//
// It authenticates humans and services, mints short-lived EdDSA access tokens,
// publishes the JWKS document other services verify against, and broadcasts
// revocations over NATS. It is the only service that ever sees credentials.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"

	"google.golang.org/grpc"

	authv1 "github.com/dotcore/dot-core/gen/dot/auth/v1"
	"github.com/dotcore/dot-core/pkg/auth"
	"github.com/dotcore/dot-core/pkg/bootstrap"
	"github.com/dotcore/dot-core/pkg/bus"
	"github.com/dotcore/dot-core/pkg/config"
	"github.com/dotcore/dot-core/pkg/database"
	"github.com/dotcore/dot-core/pkg/mail"
	"github.com/dotcore/dot-core/pkg/migrate"
	"github.com/dotcore/dot-core/services/auth/ent"
	"github.com/dotcore/dot-core/services/auth/internal/core"
	"github.com/dotcore/dot-core/services/auth/internal/handler"
	"github.com/dotcore/dot-core/services/auth/internal/keyring"
)

const version = "0.2.0"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "dot-auth:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load[core.Config]()
	if err != nil {
		return err
	}
	ctx := context.Background()

	// Storage: one pool shared by ent and health checks.
	db, err := database.Open(ctx, cfg.DBURL)
	if err != nil {
		return err
	}
	client := ent.NewClient(ent.Driver(db.EntDriver()))
	if err := migrate.Auto(ctx, db, client.Schema); err != nil {
		_ = db.Close()
		return err
	}

	// Signing keys: sealed with the master key so replicas share one keyset.
	masterKey, err := keyring.ParseMasterKey(cfg.MasterKey, cfg.IsDev())
	if err != nil {
		_ = db.Close()
		return err
	}
	keys := keyring.New(client, masterKey, cfg.KeyGrace, cfg.KeyRotationInterval)
	if _, err := keys.EnsureActive(ctx); err != nil {
		_ = db.Close()
		return err
	}

	// Events are optional: the service runs without NATS, minus revocation
	// broadcast (short token TTLs still bound the exposure).
	var eventBus *bus.Bus
	if cfg.NATSURL != "" {
		eventBus, err = bus.Connect(cfg.NATSURL, cfg.ServiceName, slog.Default())
		if err != nil {
			_ = db.Close()
			return err
		}
	}

	denylist := auth.NewDenylist()
	mailer, err := mail.FromConfig(cfg.Base, slog.Default())
	if err != nil {
		_ = db.Close()
		return err
	}
	svc := core.New(cfg, client, keys, eventBus, denylist, core.WithMailer(mailer))

	seeds, err := core.ParseServiceSeeds(cfg.ServiceSeeds)
	if err != nil {
		_ = db.Close()
		return err
	}
	if err := svc.SeedServices(ctx, seeds); err != nil {
		_ = db.Close()
		return err
	}

	// Public HTTP surface: JWKS for every verifying service, plus browser
	// endpoints that let emailed links work without a frontend.
	httpMux := http.NewServeMux()
	httpMux.Handle("GET /.well-known/jwks.json", svc.JWKSHandler())
	httpMux.HandleFunc("GET /v1/auth/verify-email", svc.HTTPVerifyEmail)
	httpMux.HandleFunc("GET /v1/auth/confirm-email-change", svc.HTTPConfirmEmailChange)
	httpMux.HandleFunc("GET /v1/auth/reset-password", svc.HTTPResetPasswordForm)
	httpMux.HandleFunc("POST /v1/auth/reset-password", svc.HTTPResetPassword)

	app := bootstrap.New("dot-auth", version, cfg.Base).
		WithDatabase(db).
		WithBus(eventBus).
		WithAuth(svc.Verifier(), denylist, handler.PublicMethods()...).
		WithGRPC(func(server *grpc.Server) {
			authv1.RegisterAuthServiceServer(server, handler.New(svc))
		}).
		WithHTTP(httpMux)

	return app.Run(ctx)
}
