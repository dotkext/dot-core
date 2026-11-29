// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package auth

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"time"
)

// ServiceChallengeMessage is the canonical string a service signs to request a
// short-lived service token. Clients and the master must build it identically;
// keeping the helper here makes that automatic.
func ServiceChallengeMessage(service string, issuedAt time.Time, nonce []byte) []byte {
	return []byte(fmt.Sprintf("dot-service-token:v1:%s:%d:%s",
		service, issuedAt.Unix(), hex.EncodeToString(nonce)))
}

// SignServiceChallenge signs a challenge with the service's Ed25519 key.
func SignServiceChallenge(privateKey ed25519.PrivateKey, service string, issuedAt time.Time, nonce []byte) []byte {
	return ed25519.Sign(privateKey, ServiceChallengeMessage(service, issuedAt, nonce))
}
