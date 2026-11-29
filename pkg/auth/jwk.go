// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package auth

import (
	"crypto/ed25519"
	"fmt"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

// NewSigningKey builds a JWK for an Ed25519 private key, tagged with the key id
// that appears in token headers and JWKS documents.
func NewSigningKey(kid string, private ed25519.PrivateKey) (jwk.Key, error) {
	key, err := jwk.FromRaw(private)
	if err != nil {
		return nil, fmt.Errorf("auth: build signing key: %w", err)
	}
	if err := key.Set(jwk.KeyIDKey, kid); err != nil {
		return nil, fmt.Errorf("auth: set key id: %w", err)
	}
	if err := key.Set(jwk.AlgorithmKey, jwa.EdDSA); err != nil {
		return nil, fmt.Errorf("auth: set algorithm: %w", err)
	}
	if err := key.Set(jwk.KeyUsageKey, "sig"); err != nil {
		return nil, fmt.Errorf("auth: set key usage: %w", err)
	}
	return key, nil
}

// PublicKeySet derives the publishable JWKS from private signing keys.
func PublicKeySet(privateKeys ...jwk.Key) (jwk.Set, error) {
	set := jwk.NewSet()
	for _, key := range privateKeys {
		pub, err := jwk.PublicKeyOf(key)
		if err != nil {
			return nil, fmt.Errorf("auth: derive public key: %w", err)
		}
		if err := pub.Set(jwk.KeyIDKey, key.KeyID()); err != nil {
			return nil, fmt.Errorf("auth: set public key id: %w", err)
		}
		if err := pub.Set(jwk.AlgorithmKey, jwa.EdDSA); err != nil {
			return nil, fmt.Errorf("auth: set public algorithm: %w", err)
		}
		if err := pub.Set(jwk.KeyUsageKey, "sig"); err != nil {
			return nil, fmt.Errorf("auth: set public usage: %w", err)
		}
		if err := set.AddKey(pub); err != nil {
			return nil, fmt.Errorf("auth: add public key: %w", err)
		}
	}
	return set, nil
}

// ParseKeySet parses a JWKS document.
func ParseKeySet(data []byte) (jwk.Set, error) {
	set, err := jwk.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("auth: parse jwks: %w", err)
	}
	return set, nil
}
