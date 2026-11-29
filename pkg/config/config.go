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
	// DBURL selects the database engine from its scheme:
	//   postgres://user:pass@host:5432/db    -> Postgres (production)
	//   sqlite://./data/dot.db               -> SQLite  (dev, test, edge)
	DBURL string `env:"DOT_DB_URL" envDefault:"sqlite://./data/dot.db"`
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
