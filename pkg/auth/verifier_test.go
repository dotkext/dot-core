// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package auth_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"

	"github.com/dotcore/dot-core/pkg/auth"
)

func mustKey(t *testing.T, kid string, priv ed25519.PrivateKey) jwk.Key {
	t.Helper()
	key, err := auth.NewSigningKey(kid, priv)
	if err != nil {
		t.Fatalf("signing key: %v", err)
	}
	return key
}

func signToken(t *testing.T, keyID string, priv ed25519.PrivateKey, issuer, audience string) string {
	t.Helper()
	key := mustKey(t, keyID, priv)
	tok := jwt.New()
	now := time.Now()
	_ = tok.Set(jwt.SubjectKey, "user-1")
	_ = tok.Set(jwt.IssuerKey, issuer)
	_ = tok.Set(jwt.AudienceKey, []string{audience})
	_ = tok.Set(jwt.JwtIDKey, "jti-1")
	_ = tok.Set(jwt.IssuedAtKey, now)
	_ = tok.Set(jwt.ExpirationKey, now.Add(time.Minute))
	_ = tok.Set("typ", auth.TokenTypeAccess)
	_ = tok.Set("kind", auth.KindUser)
	_ = tok.Set("scope", "user:self")

	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.EdDSA, key))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return string(signed)
}

func TestLocalVerifierRoundTrip(t *testing.T) {
	t.Parallel()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	set, err := auth.PublicKeySet(mustKey(t, "kid-1", priv))
	if err != nil {
		t.Fatalf("public set: %v", err)
	}
	verifier := auth.NewLocalVerifier(
		func(context.Context) (jwk.Set, error) { return set, nil },
		"dot-auth", "dot",
	)

	claims, err := verifier.Verify(context.Background(), signToken(t, "kid-1", priv, "dot-auth", "dot"))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if claims.Subject != "user-1" || claims.Kind != auth.KindUser || !claims.HasScope("user:self") {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if claims.Expired(time.Now()) {
		t.Fatal("fresh token reported expired")
	}
}

func TestVerifierRejectsWrongAudience(t *testing.T) {
	t.Parallel()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	set, _ := auth.PublicKeySet(mustKey(t, "kid-1", priv))
	verifier := auth.NewLocalVerifier(
		func(context.Context) (jwk.Set, error) { return set, nil },
		"dot-auth", "dot",
	)
	if _, err := verifier.Verify(context.Background(), signToken(t, "kid-1", priv, "dot-auth", "someone-else")); err == nil {
		t.Fatal("token with wrong audience verified")
	}
}

func TestRemoteVerifierFetchesJWKS(t *testing.T) {
	t.Parallel()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	set, err := auth.PublicKeySet(mustKey(t, "kid-remote", priv))
	if err != nil {
		t.Fatalf("public set: %v", err)
	}
	body, err := json.Marshal(set)
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/jwks.json" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	defer server.Close()

	verifier, err := auth.NewRemoteVerifier(context.Background(),
		server.URL+"/.well-known/jwks.json", "dot-auth", "dot")
	if err != nil {
		t.Fatalf("new remote verifier: %v", err)
	}
	claims, err := verifier.Verify(context.Background(), signToken(t, "kid-remote", priv, "dot-auth", "dot"))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if claims.Issuer != "dot-auth" {
		t.Fatalf("unexpected issuer %q", claims.Issuer)
	}
}
