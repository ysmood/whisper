package whisper

import (
	"crypto"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/ssh"
)

const (
	minPassphraseChars = 16
	minPassphraseSteps = 11
)

// CheckDeterministicPassphrase returns [ErrWeakPassphrase] if the passphrase is too weak for a deterministic key.
//
// It catches patterns, such as "1234" and repeated words, by counting the different steps between the neighboring
// characters. It can't catch everything that is easy to guess, such as a famous quote.
func CheckDeterministicPassphrase(passphrase string) error {
	chars := []rune(passphrase)

	if len(chars) < minPassphraseChars {
		return fmt.Errorf("%w: it has %d characters, use at least %d", ErrWeakPassphrase, len(chars), minPassphraseChars)
	}

	steps := map[rune]struct{}{}
	for i := 1; i < len(chars); i++ {
		steps[chars[i]-chars[i-1]] = struct{}{}
	}

	if len(steps) < minPassphraseSteps {
		return fmt.Errorf("%w: it isn't random enough, use random characters or at least 5 random words", ErrWeakPassphrase)
	}

	return nil
}

// DeterministicKey returns the key that is derived from the passphrase.
// The same passphrase always gives the same key, so the passphrase is the only protection of it.
func DeterministicKey(passphrase string) (*PrivateKey, error) {
	err := CheckDeterministicPassphrase(passphrase)
	if err != nil {
		return nil, err
	}

	return deriveDeterministicKey(passphrase)
}

// The derivation can't change, or people will lose their keys.
func deriveDeterministicKey(passphrase string) (*PrivateKey, error) {
	salt := sha256.Sum256([]byte(passphrase))
	derived := argon2.IDKey([]byte(passphrase), salt[:], 1, 64*1024, 4, 32)

	seed, err := hkdf.Key(sha256.New, derived, nil, "", ed25519.SeedSize)
	if err != nil {
		return nil, fmt.Errorf("failed to derive the key: %w", err)
	}

	return NewPrivateKey(ed25519.NewKeyFromSeed(seed))
}

// GenerateOptions for [GenerateKey].
type GenerateOptions struct {
	Comment string

	// Passphrase to protect the private key file, it's optional if the key isn't deterministic.
	Passphrase string

	// Deterministic derives the key from the passphrase, see [DeterministicKey].
	Deterministic bool
}

// GenerateKey returns a new Ed25519 private key file and its public key file.
func GenerateKey(opts GenerateOptions) (private, public []byte, err error) {
	var key *PrivateKey

	if opts.Deterministic {
		key, err = DeterministicKey(opts.Passphrase)
	} else {
		_, raw, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return nil, nil, fmt.Errorf("failed to generate the key: %w", genErr)
		}

		key, err = NewPrivateKey(raw)
	}
	if err != nil {
		return nil, nil, err
	}

	var block *pem.Block

	raw := crypto.PrivateKey(key.Signer())
	if opts.Passphrase == "" {
		block, err = ssh.MarshalPrivateKey(raw, opts.Comment)
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(raw, opts.Comment, []byte(opts.Passphrase))
	}
	if err != nil {
		return nil, nil, fmt.Errorf("failed to encode the private key: %w", err)
	}

	pub := key.PublicKey()
	pub.Comment = opts.Comment

	private = pem.EncodeToMemory(block)
	if private == nil {
		return nil, nil, errors.New("failed to encode the private key")
	}

	return private, []byte(pub.String() + "\n"), nil
}
