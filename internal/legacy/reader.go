// Package legacy reads the files and the config of whisper v0.13. It's only for "whisper migrate".
//
// These files have no integrity check. Someone could have changed them, and there is no way to know.
package legacy

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/md5" //nolint: gosec
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"

	"filippo.io/edwards25519"
	"github.com/klauspost/compress/zstd"
	whisper "github.com/ysmood/whisper/lib"
)

// Format is the only version of the file format that is supported. It's from v0.12.0 to v0.13.x.
const Format = 10

const (
	flagCompressed = 1 << iota
	flagSigned
	flagLongHash
)

const (
	shortHashSize = 4

	// The start of the IV is repeated in the encrypted data, so that a wrong key can be detected.
	guardSize = 4
)

// ErrMalformed means that it isn't a valid old file.
var ErrMalformed = fmt.Errorf("malformed old whisper file: %w", whisper.ErrCorrupted)

// File of whisper v0.13.
type File struct {
	// Signed reports whether the file is signed. The signature isn't verified.
	Signed bool

	compressed bool
	hashes     [][]byte
	payload    []byte
}

// IsOld reports whether the data is a file of whisper v0.13 or older.
func IsOld(data []byte) bool {
	var old *whisper.OldFormatError

	_, err := whisper.ReadHeader(bytes.NewReader(data))

	return errors.As(err, &old)
}

// The last release that reads the older formats.
var releases = map[byte]string{9: "v0.11.1", 8: "v0.10.3"}

// Parse the file.
func Parse(data []byte) (*File, error) {
	if len(data) == 0 {
		return nil, ErrMalformed
	}

	if data[0] != Format {
		if release, has := releases[data[0]]; has {
			return nil, fmt.Errorf("the format %d is too old, decrypt it with whisper %s", data[0], release)
		}

		return nil, fmt.Errorf("the format %d isn't supported", data[0])
	}

	r := &reader{data: data[1:]}

	flags := r.next(1)
	if r.failed {
		return nil, ErrMalformed
	}

	f := &File{compressed: flags[0]&flagCompressed != 0, Signed: flags[0]&flagSigned != 0}

	if f.Signed {
		r.frame() // The label of the signer.
	}

	hashSize := shortHashSize
	if flags[0]&flagLongHash != 0 {
		hashSize = md5.Size
	}

	for range r.count() {
		hash := r.next(hashSize)
		r.frame() // The label of the recipient.

		if r.failed {
			return nil, ErrMalformed
		}

		f.hashes = append(f.hashes, hash)
	}

	if r.failed {
		return nil, ErrMalformed
	}

	f.payload = r.data

	return f, nil
}

// IsRecipient reports whether the file claims to be encrypted for the key.
func (f *File) IsRecipient(key whisper.PublicKey) bool { return len(f.indexes(key)) > 0 }

func (f *File) indexes(key whisper.PublicKey) []int {
	sum := md5.Sum(key.Marshal()) //nolint: gosec
	list := []int{}

	for i, hash := range f.hashes {
		if bytes.HasPrefix(sum[:], hash) {
			list = append(list, i)
		}
	}

	return list
}

// Decrypt the file. It returns [whisper.ErrNotRecipient] if it's not for the key.
func (f *File) Decrypt(key *whisper.PrivateKey) ([]byte, error) {
	indexes := f.indexes(key.PublicKey())
	if len(indexes) == 0 {
		return nil, whisper.ErrNotRecipient
	}

	payload := f.payload

	if f.Signed {
		var err error

		payload, err = unframe(payload)
		if err != nil {
			return nil, err
		}
	}

	r := &reader{data: payload}
	wrapped := [][]byte{}

	for range r.count() {
		wrapped = append(wrapped, r.frame())

		if r.failed {
			return nil, ErrMalformed
		}
	}

	for _, i := range indexes {
		if i >= len(wrapped) {
			return nil, ErrMalformed
		}

		fileKey, err := unwrap(key.Signer(), wrapped[i])
		if err != nil {
			continue
		}

		data, err := decryptCTR(fileKey, r.data, guardSize)
		if err != nil {
			continue
		}

		if !f.compressed {
			return data, nil
		}

		return decompress(data)
	}

	return nil, fmt.Errorf("%w: can't decrypt it", ErrMalformed)
}

// unframe removes the signature. The data is a list of frames, each one is followed by an empty frame.
// The last data frame is empty, and is followed by the signature.
func unframe(payload []byte) ([]byte, error) {
	r := &reader{data: payload}
	data := []byte{}

	for {
		part, signature := r.frame(), r.frame()
		if r.failed {
			return nil, fmt.Errorf("%w: the signature is missing", ErrMalformed)
		}

		data = append(data, part...)

		if len(signature) > 0 {
			if len(r.data) > 0 {
				return nil, fmt.Errorf("%w: unexpected data after the signature", ErrMalformed)
			}

			return data, nil
		}
	}
}

func decompress(data []byte) ([]byte, error) {
	decoder, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, fmt.Errorf("failed to create the decompressor: %w", err)
	}
	defer decoder.Close()

	data, err = decoder.DecodeAll(data, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to decompress: %w", ErrMalformed, err)
	}

	return data, nil
}

// decryptCTR the IV, the guard, and the data.
func decryptCTR(secret, data []byte, guard int) ([]byte, error) {
	if len(data) < aes.BlockSize+guard {
		return nil, ErrMalformed
	}

	key := sha256.Sum256(secret)

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("failed to create the cipher: %w", err)
	}

	iv := data[:aes.BlockSize]
	plain := make([]byte, len(data)-aes.BlockSize)
	cipher.NewCTR(block, iv).XORKeyStream(plain, data[aes.BlockSize:])

	if !bytes.Equal(plain[:guard], iv[:guard]) {
		return nil, ErrMalformed
	}

	return plain[guard:], nil
}

func unwrap(key crypto.Signer, wrapped []byte) ([]byte, error) {
	var (
		private *ecdh.PrivateKey
		public  *ecdh.PublicKey
		size    int
		err     error
	)

	switch k := key.(type) {
	case *rsa.PrivateKey:
		return rsa.DecryptOAEP(sha256.New(), nil, k, wrapped, nil)

	case *ecdsa.PrivateKey:
		size = 2 * ((k.Params().BitSize + 7) / 8)
		if len(wrapped) < size {
			return nil, ErrMalformed
		}

		private, err = k.ECDH()
		if err != nil {
			return nil, err
		}

		// The prefix of an uncompressed point.
		public, err = private.Curve().NewPublicKey(append([]byte{4}, wrapped[:size]...))

	case ed25519.PrivateKey:
		size = ed25519.PublicKeySize
		if len(wrapped) < size {
			return nil, ErrMalformed
		}

		sum := sha512.Sum512(k.Seed())

		private, err = ecdh.X25519().NewPrivateKey(sum[:32])
		if err != nil {
			return nil, err
		}

		point, pointErr := new(edwards25519.Point).SetBytes(wrapped[:size])
		if pointErr != nil {
			return nil, pointErr
		}

		public, err = ecdh.X25519().NewPublicKey(point.BytesMontgomery())

	default:
		return nil, fmt.Errorf("%w: %T", whisper.ErrUnsupportedKey, key)
	}

	if err != nil {
		return nil, err
	}

	secret, err := private.ECDH(public)
	if err != nil {
		return nil, err
	}

	return decryptCTR(secret, wrapped[size:], 0)
}

// reader never goes out of the bounds of the data. After a failure it only returns empty values.
type reader struct {
	data   []byte
	failed bool
}

func (r *reader) next(n int) []byte {
	if r.failed || n < 0 || n > len(r.data) {
		r.failed = true
		return nil
	}

	b := r.data[:n]
	r.data = r.data[n:]

	return b
}

// frame is the length and the data.
func (r *reader) frame() []byte {
	size, n := binary.Uvarint(r.data)
	if r.failed || n <= 0 || size > uint64(len(r.data)) {
		r.failed = true
		return nil
	}

	r.data = r.data[n:]

	return r.next(int(size)) //nolint: gosec
}

// count is a frame that has a number.
func (r *reader) count() int {
	count, n := binary.Uvarint(r.frame())
	if n <= 0 || count > uint64(len(r.data)) {
		r.failed = true
		return 0
	}

	return int(count) //nolint: gosec
}
