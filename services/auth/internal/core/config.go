// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package core

import (
	"fmt"
	"net/url"
	"time"

	"github.com/dotcore/dot-core/pkg/config"
)

// Config is the complete configuration of the master auth service.
type Config struct {
	config.Base

	// MasterKey seals signing private keys at rest. Required outside dev.
	MasterKey string `env:"DOT_AUTH_MASTER_KEY"`
	// AccessTTL bounds how long an access token lives. Short TTLs limit the
	// blast radius of a leaked token and bound revocation latency.
	AccessTTL time.Duration `env:"DOT_AUTH_ACCESS_TTL" envDefault:"15m"`
	// RefreshTTL bounds the lifetime of a rotating refresh token.
	RefreshTTL time.Duration `env:"DOT_AUTH_REFRESH_TTL" envDefault:"720h"`
	// KeyGrace keeps retired signing keys in the JWKS after rotation so tokens
	// minted before rotation keep verifying.
	KeyGrace time.Duration `env:"DOT_AUTH_KEY_GRACE" envDefault:"720h"`
	// KeyRotationInterval is the maximum age of the active signing key.
	KeyRotationInterval time.Duration `env:"DOT_AUTH_KEY_ROTATION_INTERVAL" envDefault:"168h"`
	// AllowRegistration gates the public Register RPC.
	AllowRegistration bool `env:"DOT_AUTH_ALLOW_REGISTRATION" envDefault:"true"`
	// APIKeyDefaultTTL applies when a key request omits a TTL.
	APIKeyDefaultTTL time.Duration `env:"DOT_AUTH_API_KEY_TTL" envDefault:"2160h"`
	// ServiceClockSkew bounds the age of a service-token challenge.
	ServiceClockSkew time.Duration `env:"DOT_AUTH_SERVICE_CLOCK_SKEW" envDefault:"5m"`
	// ServiceSeeds is a JSON array of service identities created at startup
	// when missing: [{"name":"dot-billing","public_key":"<base64>","scopes":["users:read"]}]
	ServiceSeeds string `env:"DOT_AUTH_SERVICE_SEEDS"`
	// RequireEmailVerification blocks login until the address is verified and
	// sends a verification link at registration.
	RequireEmailVerification bool `env:"DOT_AUTH_REQUIRE_EMAIL_VERIFICATION" envDefault:"false"`
	// VerifyTokenTTL bounds email-verification links.
	VerifyTokenTTL time.Duration `env:"DOT_AUTH_VERIFY_TOKEN_TTL" envDefault:"24h"`
	// ResetTokenTTL bounds password-reset links.
	ResetTokenTTL time.Duration `env:"DOT_AUTH_RESET_TOKEN_TTL" envDefault:"1h"`
	// LinkBase is the public base URL used in emails; HTTP token endpoints live
	// underneath it.
	LinkBase string `env:"DOT_AUTH_LINK_BASE" envDefault:"http://localhost:8080"`
	// RedirectURL, when set, receives browser users after a token endpoint with
	// a status query parameter. Otherwise a small built-in page is rendered.
	RedirectURL string `env:"DOT_AUTH_REDIRECT_URL"`
}

// Validate fails fast on invalid configuration.
func (c *Config) Validate() error {
	if err := c.Base.Validate(); err != nil {
		return err
	}
	if !c.IsDev() && c.MasterKey == "" {
		return fmt.Errorf("config: DOT_AUTH_MASTER_KEY is required outside development")
	}
	if c.AccessTTL <= 0 || c.RefreshTTL <= 0 {
		return fmt.Errorf("config: token TTLs must be positive")
	}
	if c.RefreshTTL <= c.AccessTTL {
		return fmt.Errorf("config: DOT_AUTH_REFRESH_TTL must exceed DOT_AUTH_ACCESS_TTL")
	}
	if c.KeyGrace <= c.AccessTTL {
		return fmt.Errorf("config: DOT_AUTH_KEY_GRACE must exceed DOT_AUTH_ACCESS_TTL")
	}
	if c.KeyRotationInterval <= 0 {
		return fmt.Errorf("config: DOT_AUTH_KEY_ROTATION_INTERVAL must be positive")
	}
	if c.VerifyTokenTTL <= 0 || c.ResetTokenTTL <= 0 {
		return fmt.Errorf("config: email token TTLs must be positive")
	}
	if c.RequireEmailVerification && !c.IsDev() && c.SMTPHost == "" {
		return fmt.Errorf("config: DOT_AUTH_REQUIRE_EMAIL_VERIFICATION requires DOT_SMTP_HOST outside development")
	}
	if c.LinkBase != "" {
		if _, err := url.Parse(c.LinkBase); err != nil {
			return fmt.Errorf("config: DOT_AUTH_LINK_BASE is not a valid URL: %w", err)
		}
	}
	return nil
}
