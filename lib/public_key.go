package whisper

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"math/big"
	"strings"

	"filippo.io/edwards25519"
	"golang.org/x/crypto/ssh"
)

// KeyType is the type of a key in the file format.
type KeyType byte

// The supported key types.
const (
	KeyEd25519 KeyType = iota + 1
	KeyP256
	KeyP384
	KeyP521
	KeyRSA
)

func (t KeyType) String() string {
	switch t {
	case KeyEd25519:
		return "ed25519"
	case KeyP256:
		return "ecdsa-p256"
	case KeyP384:
		return "ecdsa-p384"
	case KeyP521:
		return "ecdsa-p521"
	case KeyRSA:
		return "rsa"
	default:
		return fmt.Sprintf("unknown-%d", byte(t))
	}
}

const (
	minRSABits = 2048
	maxRSABits = maxSignatureSize * 8
)

// KeyID is the start of the SHA-256 fingerprint of a public key.
// It's a hint to find a key, two keys can have the same ID.
type KeyID [8]byte

// String returns the part of the fingerprint from "ssh-keygen -lf" that the ID covers.
func (id KeyID) String() string {
	// 8 bytes are 10 full base64 characters, the 11th one depends on the next byte.
	return "SHA256:" + base64Raw(id[:])[:10]
}

// PublicKey is an SSH public key that can be used to encrypt data and to verify signatures.
type PublicKey struct {
	// Label says where the key comes from, such as "@jack".
	// It's public, and empty for a local key.
	Label string

	// Comment of the key in the authorized_keys format.
	Comment string

	typ  KeyType
	key  crypto.PublicKey
	wire []byte
}

// NewPublicKey from an [ed25519.PublicKey], [*ecdsa.PublicKey], or [*rsa.PublicKey].
func NewPublicKey(key crypto.PublicKey) (PublicKey, error) {
	k := PublicKey{key: key}

	switch pub := key.(type) {
	case ed25519.PublicKey:
		k.typ = KeyEd25519

		if _, err := k.ecdh(); err != nil {
			return PublicKey{}, err
		}

	case *ecdsa.PublicKey:
		switch pub.Params().BitSize {
		case 256:
			k.typ = KeyP256
		case 384:
			k.typ = KeyP384
		case 521:
			k.typ = KeyP521
		default:
			return PublicKey{}, fmt.Errorf("%w: curve %s", ErrUnsupportedKey, pub.Params().Name)
		}

	case *rsa.PublicKey:
		if bits := pub.N.BitLen(); bits < minRSABits || bits > maxRSABits {
			return PublicKey{}, fmt.Errorf("%w: RSA with %d bits, it must have %d to %d",
				ErrUnsupportedKey, bits, minRSABits, maxRSABits)
		}

		k.typ = KeyRSA

	default:
		return PublicKey{}, fmt.Errorf("%w: %T", ErrUnsupportedKey, key)
	}

	sshKey, err := ssh.NewPublicKey(key)
	if err != nil {
		return PublicKey{}, fmt.Errorf("%w: %w", ErrUnsupportedKey, err)
	}

	k.wire = sshKey.Marshal()

	return k, nil
}

// UnmarshalPublicKey from the SSH wire format, it's the reverse of [PublicKey.Marshal].
func UnmarshalPublicKey(wire []byte) (PublicKey, error) {
	key, err := ssh.ParsePublicKey(wire)
	if err != nil {
		return PublicKey{}, fmt.Errorf("failed to parse the public key: %w", err)
	}

	return fromSSH(key)
}

// Only the plain key types are supported. Such as the private key of a "sk-" key
// is in a hardware token that can't decrypt, and a certificate isn't a key.
func fromSSH(key ssh.PublicKey) (PublicKey, error) {
	switch key.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSA:
	default:
		return PublicKey{}, fmt.Errorf("%w: %s", ErrUnsupportedKey, key.Type())
	}

	cryptoKey, ok := key.(ssh.CryptoPublicKey)
	if !ok {
		return PublicKey{}, fmt.Errorf("%w: %s", ErrUnsupportedKey, key.Type())
	}

	return NewPublicKey(cryptoKey.CryptoPublicKey())
}

// ParsePublicKeys returns all the supported keys in the authorized_keys format.
// It fails if there is none.
func ParsePublicKeys(data []byte) ([]PublicKey, error) {
	keys := []PublicKey{}

	var lastErr error

	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(nil, 1<<20)

	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 || line[0] == '#' {
			continue
		}

		sshKey, comment, _, _, err := ssh.ParseAuthorizedKey(line)
		if err != nil {
			lastErr = err
			continue
		}

		key, err := fromSSH(sshKey)
		if err != nil {
			lastErr = err
			continue
		}

		key.Comment = comment
		keys = append(keys, key)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to read the public keys: %w", err)
	}

	if len(keys) == 0 {
		if lastErr != nil {
			return nil, fmt.Errorf("no supported public key found: %w", lastErr)
		}

		return nil, fmt.Errorf("%w: no public key found", ErrUnsupportedKey)
	}

	return keys, nil
}

// Type of the key.
func (k PublicKey) Type() KeyType { return k.typ }

// Marshal returns the key in the SSH wire format.
func (k PublicKey) Marshal() []byte { return bytes.Clone(k.wire) }

// Equal reports whether the keys are the same, the label and the comment are ignored.
func (k PublicKey) Equal(other PublicKey) bool { return bytes.Equal(k.wire, other.wire) }

// ID of the key.
func (k PublicKey) ID() KeyID {
	sum := sha256.Sum256(k.wire)
	return KeyID(sum[:8])
}

// Fingerprint returns the same as "ssh-keygen -lf".
func (k PublicKey) Fingerprint() string {
	sum := sha256.Sum256(k.wire)
	return "SHA256:" + base64Raw(sum[:])
}

// String returns the key in the authorized_keys format.
func (k PublicKey) String() string {
	if k.wire == nil {
		return ""
	}

	key, err := ssh.ParsePublicKey(k.wire)
	if err != nil {
		return ""
	}

	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	if k.Comment != "" {
		line += " " + k.Comment
	}

	return line
}

// SignatureSize returns the size of the signatures of the key.
func (k PublicKey) SignatureSize() int {
	switch key := k.key.(type) {
	case ed25519.PublicKey:
		return ed25519.SignatureSize
	case *ecdsa.PublicKey:
		return 2 * ((key.Params().BitSize + 7) / 8)
	case *rsa.PublicKey:
		return key.Size()
	default:
		return 0
	}
}

// Verify the signature of a chunk message.
func (k PublicKey) Verify(message, signature []byte) bool {
	if len(signature) != k.SignatureSize() {
		return false
	}

	digest := sha256.Sum256(message)

	switch key := k.key.(type) {
	case ed25519.PublicKey:
		return ed25519.Verify(key, message, signature)
	case *ecdsa.PublicKey:
		half := len(signature) / 2
		r, s := new(big.Int).SetBytes(signature[:half]), new(big.Int).SetBytes(signature[half:])
		return ecdsa.Verify(key, digest[:], r, s)
	case *rsa.PublicKey:
		return rsa.VerifyPSS(key, crypto.SHA256, digest[:], signature, pssOptions) == nil
	default:
		return false
	}
}

// ecdh returns the key used to wrap the file key, it's not for RSA.
func (k PublicKey) ecdh() (*ecdh.PublicKey, error) {
	switch key := k.key.(type) {
	case ed25519.PublicKey:
		// See https://words.filippo.io/using-ed25519-keys-for-encryption
		point, err := new(edwards25519.Point).SetBytes(key)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid Ed25519 key: %w", ErrUnsupportedKey, err)
		}

		return ecdh.X25519().NewPublicKey(point.BytesMontgomery())
	case *ecdsa.PublicKey:
		return key.ECDH()
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedKey, k.typ)
	}
}
