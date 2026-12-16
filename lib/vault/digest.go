package vault

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"slices"

	whisper "github.com/ysmood/whisper/lib"
)

// ErrSaltRequired means that the digests were created with a salt, but there is no salt now.
// Without this error, all the files would be encrypted again, and the hashes of the values could be guessed.
var ErrSaltRequired = errors.New("the digest was created with a salt, but no salt is set")

const (
	digestDomain = "whisper/vault/digest\x00"

	digestLinePrefix = "# digest: "
	digestPlain      = "sha256:"
	digestSalted     = "hmac-sha256:"
)

// digester calculates the content of a digest file while a file is being read.
//
// The last line of the digest file decides whether the file needs to be encrypted again.
// It covers the recipients and the content. For a dotenv, JSON, TOML, or YAML file,
// the lines before it show which values changed.
type digester struct {
	salt []byte
	hash hash.Hash

	// values returns the hashes of the values in the content. It's nil if the file type isn't supported.
	values func(salt, content []byte) ([]byte, bool)

	// The content is only kept for the values function, and only if it isn't larger than maxValuesSize.
	content bytes.Buffer
}

// The limit of the content, and of the hashes of its values. Files that people edit are much smaller.
const maxValuesSize = 1 << 20

func valuesDigest(file string) func(salt, content []byte) ([]byte, bool) {
	// Check it first, because ".env.json" is JSON.
	if parse := dataParser(file); parse != nil {
		return func(salt, content []byte) ([]byte, bool) { return dataValuesDigest(salt, content, parse) }
	}

	if isEnvFile(file) {
		return envValuesDigest
	}

	return nil
}

func newDigester(salt []byte, file string, recipients []whisper.PublicKey) *digester {
	d := &digester{salt: salt, hash: newHash(salt), values: valuesDigest(file)}

	keys := [][]byte{}
	for _, key := range recipients {
		keys = append(keys, key.Marshal())
	}

	slices.SortFunc(keys, bytes.Compare)
	keys = slices.CompactFunc(keys, bytes.Equal)

	header := []byte(digestDomain)
	header = binary.BigEndian.AppendUint32(header, uint32(len(keys))) //nolint: gosec

	for _, key := range keys {
		header = binary.BigEndian.AppendUint32(header, uint32(len(key))) //nolint: gosec
		header = append(header, key...)
	}

	_, _ = d.hash.Write(header)

	return d
}

func newHash(salt []byte) hash.Hash {
	if len(salt) > 0 {
		return hmac.New(sha256.New, salt)
	}

	return sha256.New()
}

func (d *digester) Write(p []byte) (int, error) {
	if d.values != nil {
		_, _ = d.content.Write(p)

		if d.content.Len() > maxValuesSize {
			d.values, d.content = nil, bytes.Buffer{}
		}
	}

	return d.hash.Write(p)
}

// line returns the last line of the digest file.
func (d *digester) line() []byte {
	kind := digestPlain
	if len(d.salt) > 0 {
		kind = digestSalted
	}

	return []byte(digestLinePrefix + kind + hex.EncodeToString(d.hash.Sum(nil)) + "\n")
}

// file returns the content of the digest file.
func (d *digester) file() []byte {
	if d.values == nil {
		return d.line()
	}

	values, ok := d.values(d.salt, d.content.Bytes())
	if !ok {
		return d.line()
	}

	if len(values) > 0 && !bytes.HasSuffix(values, []byte("\n")) {
		values = append(values, '\n')
	}

	return append(values, d.line()...)
}

// lastLine returns the last line of a digest file, including the line break.
func lastLine(digest []byte) []byte {
	start := bytes.LastIndexByte(bytes.TrimSuffix(digest, []byte("\n")), '\n') + 1
	return digest[start:]
}

func isSalted(digest []byte) bool {
	return bytes.HasPrefix(lastLine(digest), []byte(digestLinePrefix+digestSalted))
}
