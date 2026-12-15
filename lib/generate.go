package whisper

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/ysmood/whisper/v2/internal/deterministic"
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

	key, err := deterministic.Key(passphrase)
	if err != nil {
		return nil, err
	}

	return NewPrivateKey(key)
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
