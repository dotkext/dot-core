// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

// Package serviceauth obtains and caches short-lived service tokens from the
// master auth service. It is the client half of the service-identity flow.
package serviceauth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/dotcore/dot-core/gen/dot/auth/v1"
	"github.com/dotcore/dot-core/pkg/auth"
)

// Credentials identify a service to the master.
type Credentials struct {
	ServiceName string
	PrivateKey  ed25519.PrivateKey
}

// NewTokenSource returns a cached token source suitable for pkg/auth and
// pkg/grpcx client interceptors. Tokens are refreshed shortly before expiry.
func NewTokenSource(client authv1.AuthServiceClient, creds Credentials) (auth.TokenSource, error) {
	name := strings.ToLower(strings.TrimSpace(creds.ServiceName))
	if name == "" {
		return nil, fmt.Errorf("serviceauth: service name is required")
	}
	if client == nil {
		return nil, fmt.Errorf("serviceauth: auth client is required")
	}
	if len(creds.PrivateKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("serviceauth: private key has invalid length")
	}
	source := &tokenSource{
		client: client,
		creds:  Credentials{ServiceName: name, PrivateKey: creds.PrivateKey},
		now:    time.Now,
	}
	return source.token, nil
}

type tokenSource struct {
	client authv1.AuthServiceClient
	creds  Credentials
	now    func() time.Time

	mu            sync.Mutex
	cachedToken   string
	cachedExpires time.Time
}

func (s *tokenSource) token(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	if s.cachedToken != "" && now.Before(s.cachedExpires.Add(-30*time.Second)) {
		return s.cachedToken, nil
	}

	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("serviceauth: read nonce: %w", err)
	}
	issuedAt := now.UTC()
	signature := auth.SignServiceChallenge(s.creds.PrivateKey, s.creds.ServiceName, issuedAt, nonce)

	resp, err := s.client.IssueServiceToken(ctx, &authv1.IssueServiceTokenRequest{
		ServiceName: s.creds.ServiceName,
		Nonce:       nonce,
		IssuedAt:    timestamppb.New(issuedAt),
		Signature:   signature,
	})
	if err != nil {
		return "", fmt.Errorf("serviceauth: issue token: %w", err)
	}
	if resp.GetAccessToken() == "" {
		return "", fmt.Errorf("serviceauth: master returned an empty token")
	}

	expires := now.Add(time.Duration(resp.GetExpiresIn()) * time.Second)
	if resp.GetExpiresAt() != nil {
		expires = resp.GetExpiresAt().AsTime()
	}
	s.cachedToken = resp.GetAccessToken()
	s.cachedExpires = expires
	return s.cachedToken, nil
}

// ParsePrivateKey accepts a base64 or hex Ed25519 seed (32 bytes) or private key
// (64 bytes). It is the expected format of DOT_SERVICE_PRIVATE_KEY.
func ParsePrivateKey(raw string) (ed25519.PrivateKey, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("serviceauth: private key is empty")
	}
	decoders := []func(string) ([]byte, error){
		base64.StdEncoding.DecodeString,
		base64.RawStdEncoding.DecodeString,
		hex.DecodeString,
	}
	for _, decode := range decoders {
		decoded, err := decode(raw)
		if err != nil {
			continue
		}
		switch len(decoded) {
		case ed25519.PrivateKeySize:
			return ed25519.PrivateKey(decoded), nil
		case ed25519.SeedSize:
			return ed25519.NewKeyFromSeed(decoded), nil
		}
	}
	return nil, fmt.Errorf("serviceauth: private key must be a 32-byte seed or 64-byte key (base64 or hex)")
}
