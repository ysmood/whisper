package whisper

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// Identity is someone who can decrypt and sign.
// It's implemented by [PrivateKey] and by the client of the agent, which never gets the private key.
type Identity interface {
	// PublicKey of the identity.
	PublicKey() PublicKey

	// Unwrap returns the file key.
	// It returns [ErrNotRecipient] if the file isn't encrypted for the identity.
	Unwrap(h *Header) ([]byte, error)

	// Sign a chunk message.
	// It refuses to sign anything else, so that the signature can't be used for other purposes.
	Sign(message []byte) ([]byte, error)
}

var pssOptions = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}

// PrivateKey is an unlocked SSH private key.
type PrivateKey struct {
	key crypto.Signer
	pub PublicKey
}

var _ Identity = &PrivateKey{}

// NewPrivateKey from an [ed25519.PrivateKey], [*ecdsa.PrivateKey], or [*rsa.PrivateKey].
func NewPrivateKey(key crypto.Signer) (*PrivateKey, error) {
	pub, err := NewPublicKey(key.Public())
	if err != nil {
		return nil, err
	}

	return &PrivateKey{key: key, pub: pub}, nil
}

// ParsePrivateKey from the content of a private key file.
// The passphrase is ignored if the key isn't protected by one.
// It returns [ErrPassphraseRequired] if the passphrase is missing, or [ErrWrongPassphrase] if it's wrong.
func ParsePrivateKey(data []byte, passphrase string) (*PrivateKey, error) {
	raw, err := ssh.ParseRawPrivateKey(data)

	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		if passphrase == "" {
			return nil, ErrPassphraseRequired
		}

		raw, err = ssh.ParseRawPrivateKeyWithPassphrase(data, []byte(passphrase))
		if errors.Is(err, x509.IncorrectPasswordError) {
			return nil, ErrWrongPassphrase
		}
	}

	if err != nil {
		return nil, fmt.Errorf("failed to parse the private key: %w", err)
	}

	if key, ok := raw.(*ed25519.PrivateKey); ok {
		raw = *key
	}

	key, ok := raw.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%w: %T", ErrUnsupportedKey, raw)
	}

	return NewPrivateKey(key)
}

// PublicKeyOf returns the public key of a private key file without its passphrase.
// It returns [ErrPassphraseRequired] if the file format doesn't allow it.
func PublicKeyOf(data []byte) (PublicKey, error) {
	key, err := ParsePrivateKey(data, "")
	if err == nil {
		return key.PublicKey(), nil
	}

	if !errors.Is(err, ErrPassphraseRequired) {
		return PublicKey{}, err
	}

	var missing *ssh.PassphraseMissingError

	_, parseErr := ssh.ParseRawPrivateKey(data)
	if errors.As(parseErr, &missing) && missing.PublicKey != nil {
		return fromSSH(missing.PublicKey)
	}

	return PublicKey{}, err
}

// PublicKey of the private key.
func (k *PrivateKey) PublicKey() PublicKey { return k.pub }

// Signer returns the raw private key.
func (k *PrivateKey) Signer() crypto.Signer { return k.key }

// Unwrap implements [Identity].
func (k *PrivateKey) Unwrap(h *Header) ([]byte, error) {
	err := ErrNotRecipient

	for _, r := range h.Recipients {
		if r.Type != k.pub.typ || r.ID != k.pub.ID() {
			continue
		}

		// Two keys can have the same ID, so the next one might be the right one.
		err = corrupted("can't unwrap the file key")

		fileKey, unwrapErr := k.unwrapKey(r.WrappedKey)
		if unwrapErr == nil && h.verifyMAC(fileKey) {
			return fileKey, nil
		}
	}

	return nil, err
}

// Sign implements [Identity].
func (k *PrivateKey) Sign(message []byte) ([]byte, error) {
	if !isChunkMessage(message) {
		return nil, errors.New("refuse to sign, it's not a whisper message")
	}

	digest := sha256.Sum256(message)

	switch key := k.key.(type) {
	case ed25519.PrivateKey:
		return ed25519.Sign(key, message), nil
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
		if err != nil {
			return nil, fmt.Errorf("failed to sign: %w", err)
		}

		signature := make([]byte, k.pub.SignatureSize())
		half := len(signature) / 2
		r.FillBytes(signature[:half])
		s.FillBytes(signature[half:])

		return signature, nil
	case *rsa.PrivateKey:
		signature, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest[:], pssOptions)
		if err != nil {
			return nil, fmt.Errorf("failed to sign: %w", err)
		}

		return signature, nil
	default:
		return nil, fmt.Errorf("%w: %T", ErrUnsupportedKey, key)
	}
}

// ecdh returns the key used to unwrap the file key, it's not for RSA.
func (k *PrivateKey) ecdh() (*ecdh.PrivateKey, error) {
	switch key := k.key.(type) {
	case ed25519.PrivateKey:
		// See https://words.filippo.io/using-ed25519-keys-for-encryption
		sum := sha512.Sum512(key.Seed())
		return ecdh.X25519().NewPrivateKey(sum[:32])
	case *ecdsa.PrivateKey:
		return key.ECDH()
	default:
		return nil, fmt.Errorf("%w: %T", ErrUnsupportedKey, k.key)
	}
}
