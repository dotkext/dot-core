// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package serviceauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func TestParsePrivateKey(t *testing.T) {
	t.Parallel()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	seed := privateKey.Seed()

	cases := map[string]string{
		"key base64":  base64.StdEncoding.EncodeToString(privateKey),
		"key rawb64":  base64.RawStdEncoding.EncodeToString(privateKey),
		"seed base64": base64.StdEncoding.EncodeToString(seed),
		"seed hex":    hex.EncodeToString(seed),
	}
	for name, encoded := range cases {
		parsed, err := ParsePrivateKey(encoded)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !parsed.Public().(ed25519.PublicKey).Equal(publicKey) {
			t.Fatalf("%s: wrong key", name)
		}
	}

	if _, err := ParsePrivateKey(""); err == nil {
		t.Fatal("empty key accepted")
	}
	if _, err := ParsePrivateKey(base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Fatal("short key accepted")
	}
}
