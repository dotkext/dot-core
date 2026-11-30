// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

// Package config loads and validates 12-factor configuration shared by every
// dot service. Service-specific configs embed Base and are parsed with Load.
package config

import (
	"fmt"
	"strings"
	"time"

	"github.com/caarlos0/env/v11"
)

// Base is the configuration contract every dot service shares.
// Environment variable names are part of the platform contract: changing them
// is a breaking change for deployment manifests.
type Base struct {
	// Env is the deployment environment: dev, staging, prod.
	Env string `env:"DOT_ENV" envDefault:"dev"`
	// ServiceName identifies the process in telemetry and service tokens.
	ServiceName string `env:"DOT_SERVICE_NAME"`
	// LogLevel is one of debug, info, warn, error.
	LogLevel string `env:"DOT_LOG_LEVEL" envDefault:"info"`
	// GRPCAddr is the listen address for the gRPC server.
	GRPCAddr string `env:"DOT_GRPC_ADDR" envDefault:":50051"`
	// HTTPAddr serves health, metrics and public HTTP endpoints (like JWKS).
	HTTPAddr string `env:"DOT_HTTP_ADDR" envDefault:":8080"`
	// DBURL is the Postgres connection string. The bundled Compose stack
	// publishes 5433 to avoid clashing with a local Postgres on 5432.
	DBURL string `env:"DOT_DB_URL" envDefault:"postgres://dot:dot@localhost:5433/dot?sslmode=disable"`
	// NATSURL enables the event bus when non-empty.
	NATSURL string `env:"DOT_NATS_URL"`
	// OTLPEndpoint enables OTLP trace export when non-empty.
	OTLPEndpoint string `env:"DOT_OTLP_ENDPOINT"`
	// AuthIssuer is the expected JWT issuer (the master auth service).
	AuthIssuer string `env:"DOT_AUTH_ISSUER" envDefault:"dot-auth"`
	// AuthJWKSURL is where downstream services fetch the master public keys.
	AuthJWKSURL string `env:"DOT_AUTH_JWKS_URL"`
	// AuthAudience is the audience every dot access token is minted for.
	AuthAudience string `env:"DOT_AUTH_AUDIENCE" envDefault:"dot"`
	// AuthServiceAddr is the gRPC target of the master auth service. Services
	// use it (with DOT_SERVICE_PRIVATE_KEY) to retrieve runtime configuration
	// such as their database DSN.
	AuthServiceAddr string `env:"DOT_AUTH_SERVICE_ADDR"`
	// ServicePrivateKey is the base64 or hex Ed25519 private key this service
	// uses to obtain service tokens. It is a secret, but never a database
	// connection string.
	ServicePrivateKey string `env:"DOT_SERVICE_PRIVATE_KEY"`
	// SMTPHost enables outbound transactional email. When empty, services fall
	// back to a log mailer that prints messages to stdout (dev-friendly).
	SMTPHost string `env:"DOT_SMTP_HOST"`
	SMTPPort int    `env:"DOT_SMTP_PORT" envDefault:"587"`
	// SMTPUsername/SMTPPassword authenticate against the relay when set.
	SMTPUsername string `env:"DOT_SMTP_USERNAME"`
	SMTPPassword string `env:"DOT_SMTP_PASSWORD"`
	SMTPFrom     string `env:"DOT_SMTP_FROM" envDefault:"dot-auth@localhost"`
	// SMTPTLS is one of none, starttls or tls.
	SMTPTLS string `env:"DOT_SMTP_TLS" envDefault:"starttls"`
	// ShutdownTimeout bounds graceful shutdown.
	ShutdownTimeout time.Duration `env:"DOT_SHUTDOWN_TIMEOUT" envDefault:"15s"`
}

// IsDev reports whether the deployment is a development environment.
func (b Base) IsDev() bool {
	switch strings.ToLower(b.Env) {
	case "dev", "local", "test":
		return true
	}
	return false
}

// Validate performs shared validation.
func (b *Base) Validate() error {
	if b.Env == "" {
		return fmt.Errorf("config: DOT_ENV must not be empty")
	}
	switch strings.ToLower(b.LogLevel) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("config: DOT_LOG_LEVEL %q is not valid", b.LogLevel)
	}
	if b.GRPCAddr == "" {
		return fmt.Errorf("config: DOT_GRPC_ADDR must not be empty")
	}
	if b.HTTPAddr == "" {
		return fmt.Errorf("config: DOT_HTTP_ADDR must not be empty")
	}
	if b.DBURL == "" {
		return fmt.Errorf("config: DOT_DB_URL must not be empty")
	}
	if b.SMTPHost != "" {
		if b.SMTPPort <= 0 || b.SMTPPort > 65535 {
			return fmt.Errorf("config: DOT_SMTP_PORT must be between 1 and 65535")
		}
		switch strings.ToLower(b.SMTPTLS) {
		case "none", "starttls", "tls":
		default:
			return fmt.Errorf("config: DOT_SMTP_TLS %q is not valid", b.SMTPTLS)
		}
	}
	return nil
}

// Validator is implemented by service configs that need extra validation.
type Validator interface {
	Validate() error
}

// Load parses the environment into a service configuration and validates it
// fail-fast. Parsing is the only place environment variables are read.
func Load[T any]() (*T, error) {
	cfg := new(T)
	if err := env.Parse(cfg); err != nil {
		return nil, fmt.Errorf("config: parse environment: %w", err)
	}
	if v, ok := any(cfg).(Validator); ok {
		if err := v.Validate(); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}
