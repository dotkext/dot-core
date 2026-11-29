// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"

	"github.com/dotcore/dot-core/pkg/errors"
)

// ArgonParams are the tunable argon2id cost parameters. They are encoded into
// every hash, so parameters can be raised later without invalidating existing
// credentials.
type ArgonParams struct {
	Memory      uint32 // KiB
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

// DefaultArgonParams follow OWASP guidance for interactive logins.
var DefaultArgonParams = ArgonParams{
	Memory:      64 * 1024,
	Iterations:  3,
	Parallelism: 4,
	SaltLength:  16,
	KeyLength:   32,
}

// ErrWeakPassword is returned by ValidatePassword.
var ErrWeakPassword = errors.Invalid("weak_password", "password does not meet the policy")

// ValidatePassword enforces the ecosystem-wide password policy: 10..128 bytes.
func ValidatePassword(password string) error {
	switch {
	case len(password) < 10:
		return ErrWeakPassword.WithMeta("reason", "shorter than 10 characters")
	case len(password) > 128:
		return ErrWeakPassword.WithMeta("reason", "longer than 128 characters")
	}
	return nil
}

// HashPassword derives an argon2id hash in PHC string format.
func HashPassword(password string) (string, error) {
	return hashPasswordWithParams(password, DefaultArgonParams)
}

func hashPasswordWithParams(password string, params ArgonParams) (string, error) {
	salt := make([]byte, params.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("auth: read salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, params.Iterations, params.Memory, params.Parallelism, params.KeyLength)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		params.Memory, params.Iterations, params.Parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// VerifyPassword checks password against a PHC-encoded argon2id hash in
// constant time. A malformed hash is reported as an error; a mismatch is
// (false, nil).
func VerifyPassword(encoded, password string) (bool, error) {
	params, salt, want, err := parsePHC(encoded)
	if err != nil {
		return false, err
	}
	got := argon2.IDKey([]byte(password), salt, params.Iterations, params.Memory, params.Parallelism, params.KeyLength)
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

func parsePHC(encoded string) (ArgonParams, []byte, []byte, error) {
	var params ArgonParams
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return params, nil, nil, fmt.Errorf("auth: malformed password hash")
	}
	if parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return params, nil, nil, fmt.Errorf("auth: unsupported argon2 version")
	}
	for _, field := range strings.Split(parts[3], ",") {
		kv := strings.SplitN(field, "=", 2)
		if len(kv) != 2 {
			return params, nil, nil, fmt.Errorf("auth: malformed password params")
		}
		value, convErr := strconv.ParseUint(kv[1], 10, 32)
		if convErr != nil {
			return params, nil, nil, fmt.Errorf("auth: malformed password params")
		}
		switch kv[0] {
		case "m":
			params.Memory = uint32(value)
		case "t":
			params.Iterations = uint32(value)
		case "p":
			if value > 255 {
				return params, nil, nil, fmt.Errorf("auth: malformed parallelism")
			}
			params.Parallelism = uint8(value)
		default:
			return params, nil, nil, fmt.Errorf("auth: unknown password param %q", kv[0])
		}
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return params, nil, nil, fmt.Errorf("auth: malformed salt")
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return params, nil, nil, fmt.Errorf("auth: malformed hash")
	}
	if params.Memory == 0 || params.Iterations == 0 || params.Parallelism == 0 || len(key) == 0 {
		return params, nil, nil, fmt.Errorf("auth: incomplete password params")
	}
	// PHC strings are bounded by the stored hash format; reject absurd sizes
	// before narrowing to uint32.
	if len(salt) > 1024 || len(key) > 1024 {
		return params, nil, nil, fmt.Errorf("auth: password hash parameters are unreasonable")
	}
	params.SaltLength = uint32(len(salt)) //nolint:gosec // bounded above
	params.KeyLength = uint32(len(key))   //nolint:gosec // bounded above
	return params, salt, key, nil
}

// RandomToken returns a URL-safe random secret with n bytes of entropy.
func RandomToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("auth: read random bytes: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
