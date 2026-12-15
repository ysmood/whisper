// Package deterministic derives a key from a passphrase.
package deterministic

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"

	"golang.org/x/crypto/argon2"
)

// Key derives the key without checking the strength of the passphrase.
//
// It's the same as in whisper v0.13. It can't change, or people will lose their keys.
func Key(passphrase string) (ed25519.PrivateKey, error) {
	salt := sha256.Sum256([]byte(passphrase))
	derived := argon2.IDKey([]byte(passphrase), salt[:], 1, 64*1024, 4, 32)

	seed, err := hkdf.Key(sha256.New, derived, nil, "", ed25519.SeedSize)
	if err != nil {
		return nil, fmt.Errorf("failed to derive the key: %w", err)
	}

	return ed25519.NewKeyFromSeed(seed), nil
}
