// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package auth

import (
	"strings"
	"testing"
)

func TestPasswordRoundTrip(t *testing.T) {
	t.Parallel()
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("unexpected hash format: %q", hash)
	}
	ok, err := VerifyPassword(hash, "correct horse battery staple")
	if err != nil || !ok {
		t.Fatalf("verify correct password: ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword(hash, "wrong password")
	if err != nil {
		t.Fatalf("verify wrong password: %v", err)
	}
	if ok {
		t.Fatal("wrong password verified")
	}
}

func TestPasswordHashIsSalted(t *testing.T) {
	t.Parallel()
	first, _ := HashPassword("same password")
	second, _ := HashPassword("same password")
	if first == second {
		t.Fatal("hashes are deterministic; salt is missing")
	}
}

func TestVerifyMalformedHash(t *testing.T) {
	t.Parallel()
	if _, err := VerifyPassword("not-a-phc-string", "x"); err == nil {
		t.Fatal("expected error for malformed hash")
	}
}

func TestPasswordPolicy(t *testing.T) {
	t.Parallel()
	if err := ValidatePassword("short"); err == nil {
		t.Fatal("short password accepted")
	}
	if err := ValidatePassword("long-enough-password"); err != nil {
		t.Fatalf("valid password rejected: %v", err)
	}
}
