// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

// Package keyring owns token-signing keys for the master auth service.
//
// Private keys are generated in-process, sealed with AES-256-GCM using the
// deployment master key, and persisted so every auth replica signs with the
// same keyset. Rotation keeps old public keys published for a grace window so
// tokens signed before the rotation keep verifying.
package keyring

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"

	"github.com/dotcore/dot-core/pkg/auth"
	"github.com/dotcore/dot-core/services/auth/ent"
	"github.com/dotcore/dot-core/services/auth/ent/signingkey"
)

// Signer is the key currently used for minting access tokens.
type Signer struct {
	KID  string
	Key  jwk.Key
	Born time.Time
}

// Keyring manages signing keys.
type Keyring struct {
	client    *ent.Client
	masterKey []byte
	grace     time.Duration
	rotateFor time.Duration

	mu      sync.RWMutex
	current *Signer
}

// New creates a keyring. grace is how long retired keys stay in the JWKS;
// rotateFor is the maximum age of the active key.
func New(client *ent.Client, masterKey []byte, grace, rotateFor time.Duration) *Keyring {
	if grace <= 0 {
		grace = 7 * 24 * time.Hour
	}
	return &Keyring{
		client:    client,
		masterKey: masterKey,
		grace:     grace,
		rotateFor: rotateFor,
	}
}

// EnsureActive loads the active signing key, creates one on first boot, or
// rotates it when older than the configured interval.
func (k *Keyring) EnsureActive(ctx context.Context) (*Signer, error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	if k.current != nil && time.Since(k.current.Born) < k.rotateFor {
		return k.current, nil
	}

	row, err := k.client.SigningKey.Query().
		Where(signingkey.ActiveEQ(true)).
		Order(ent.Desc(signingkey.FieldCreatedAt)).
		First(ctx)
	switch {
	case err == nil:
		signer, loadErr := k.signerFromRow(row)
		if loadErr != nil {
			return nil, loadErr
		}
		if time.Since(row.CreatedAt) >= k.rotateFor {
			return k.rotateLocked(ctx)
		}
		k.current = signer
		return signer, nil
	case ent.IsNotFound(err):
		return k.rotateLocked(ctx)
	default:
		return nil, fmt.Errorf("keyring: load active key: %w", err)
	}
}

// Active returns the signing key, rotating it when due.
func (k *Keyring) Active(ctx context.Context) (*Signer, error) {
	return k.EnsureActive(ctx)
}

// Rotate forces a new active key.
func (k *Keyring) Rotate(ctx context.Context) (*Signer, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.rotateLocked(ctx)
}

func (k *Keyring) rotateLocked(ctx context.Context) (*Signer, error) {
	now := time.Now().UTC()

	kid, privateKey, err := newKeyMaterial()
	if err != nil {
		return nil, err
	}
	signingJWK, err := auth.NewSigningKey(kid, privateKey)
	if err != nil {
		return nil, err
	}
	sealed, err := seal(k.masterKey, privateKey)
	if err != nil {
		return nil, err
	}
	pub, err := jwk.PublicKeyOf(signingJWK)
	if err != nil {
		return nil, fmt.Errorf("keyring: derive public key: %w", err)
	}
	pubJSON, err := json.Marshal(pub)
	if err != nil {
		return nil, fmt.Errorf("keyring: marshal public key: %w", err)
	}

	// Create the replacement first: a failure here leaves the current key
	// active, so token issuance keeps working.
	if _, err := k.client.SigningKey.Create().
		SetID(kid).
		SetAlgorithm("EdDSA").
		SetPrivateKeyEnc(sealed).
		SetPublicJwk(string(pubJSON)).
		SetActive(true).
		Save(ctx); err != nil {
		return nil, fmt.Errorf("keyring: persist key: %w", err)
	}

	if _, err := k.client.SigningKey.Update().
		Where(signingkey.ActiveEQ(true), signingkey.IDNEQ(kid)).
		SetActive(false).
		SetRetiredAt(now.Add(k.grace)).
		Save(ctx); err != nil {
		return nil, fmt.Errorf("keyring: retire previous keys: %w", err)
	}

	signer := &Signer{KID: kid, Key: signingJWK, Born: now}
	k.current = signer
	slog.Info("signing key rotated", "kid", kid, "published_until", now.Add(k.grace))
	return signer, nil
}

func (k *Keyring) signerFromRow(row *ent.SigningKey) (*Signer, error) {
	raw, err := open(k.masterKey, row.PrivateKeyEnc)
	if err != nil {
		return nil, fmt.Errorf("keyring: decrypt key %q: %w", row.ID, err)
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("keyring: key %q has invalid length", row.ID)
	}
	key, err := auth.NewSigningKey(row.ID, ed25519.PrivateKey(raw))
	if err != nil {
		return nil, err
	}
	return &Signer{KID: row.ID, Key: key, Born: row.CreatedAt}, nil
}

// PublicSet returns every key that must remain in the published JWKS: the
// active key plus retired keys still inside their grace window.
func (k *Keyring) PublicSet(ctx context.Context) (jwk.Set, error) {
	now := time.Now().UTC()
	rows, err := k.client.SigningKey.Query().
		Where(signingkey.Or(
			signingkey.ActiveEQ(true),
			signingkey.RetiredAtGT(now),
		)).
		Order(ent.Desc(signingkey.FieldCreatedAt)).
		All(ctx)
	if err != nil {
		return nil, fmt.Errorf("keyring: list public keys: %w", err)
	}

	set := jwk.NewSet()
	for _, row := range rows {
		key, parseErr := jwk.ParseKey([]byte(row.PublicJwk))
		if parseErr != nil {
			return nil, fmt.Errorf("keyring: parse public key %q: %w", row.ID, parseErr)
		}
		if addErr := set.AddKey(key); addErr != nil {
			return nil, fmt.Errorf("keyring: add public key %q: %w", row.ID, addErr)
		}
	}
	return set, nil
}

// Seal encrypts a secret with the deployment master key.
func (k *Keyring) Seal(plaintext []byte) (string, error) {
	return seal(k.masterKey, plaintext)
}

// Open decrypts a secret produced by Seal.
func (k *Keyring) Open(encoded string) ([]byte, error) {
	return open(k.masterKey, encoded)
}

func newKeyMaterial() (string, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, fmt.Errorf("keyring: generate key: %w", err)
	}
	kid := hex.EncodeToString(pub[:8])
	return kid, priv, nil
}

// ParseMasterKey accepts a 32-byte master key encoded as standard/raw base64 or
// hex. In dev, an ephemeral key is generated when unset (with a loud warning);
// production refuses to start without one.
func ParseMasterKey(raw string, dev bool) ([]byte, error) {
	if raw == "" {
		if !dev {
			return nil, fmt.Errorf("DOT_AUTH_MASTER_KEY is required outside development")
		}
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("keyring: generate ephemeral master key: %w", err)
		}
		slog.Warn("DOT_AUTH_MASTER_KEY is unset; using an ephemeral key. Signing keys will not survive a restart.")
		return key, nil
	}
	if decoded, err := base64.StdEncoding.DecodeString(raw); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	if decoded, err := base64.RawStdEncoding.DecodeString(raw); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	if decoded, err := hex.DecodeString(raw); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	return nil, fmt.Errorf("DOT_AUTH_MASTER_KEY must be 32 bytes encoded as base64 or 64 hex characters")
}

func seal(masterKey, plaintext []byte) (string, error) {
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return "", fmt.Errorf("keyring: cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("keyring: gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("keyring: nonce: %w", err)
	}
	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func open(masterKey []byte, encoded string) ([]byte, error) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("keyring: decode sealed key: %w", err)
	}
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, fmt.Errorf("keyring: cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("keyring: gcm: %w", err)
	}
	if len(data) < gcm.NonceSize() {
		return nil, fmt.Errorf("keyring: sealed key too short")
	}
	nonce, ciphertext := data[:gcm.NonceSize()], data[gcm.NonceSize():]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("keyring: open sealed key: %w", err)
	}
	return plaintext, nil
}
