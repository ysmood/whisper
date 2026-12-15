package whisper

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/cryptobyte"
)

const (
	// Format is the version of the file format. The versions before it are from whisper v0.13 and older.
	Format = 11

	// Magic is how a whisper file starts. The last byte is the [Format].
	Magic = "wsp\x0b"

	// MagicBase64 is how a whisper file starts if it's encoded as base64.
	MagicBase64 = "d3NwC"

	maxHeaderSize    = 1 << 20
	maxLabelSize     = 1024
	maxSignatureSize = 2048
	macSize          = sha256.Size

	// The size of the magic and the header length.
	prefixSize = len(Magic) + 3
)

// The version bytes that the files of whisper v0.13 and older start with.
const (
	oldFormatMin = 4
	oldFormatMax = 10
)

const (
	flagCompressed = 1 << iota
	flagSigned
)

// Header of a whisper file. It can be read without a private key.
//
// The header isn't verified until the file is decrypted.
// Even then, a label is only a claim by whoever created the file.
type Header struct {
	// Compressed reports whether the data is compressed.
	Compressed bool

	// Signer is nil if the file isn't signed.
	Signer *Signer

	Recipients []Recipient

	// raw is everything before the MAC.
	raw []byte
	mac []byte
}

// Signer is who claims to have signed the file.
type Signer struct {
	Type          KeyType
	ID            KeyID
	Label         string
	SignatureSize int
}

// Recipient is someone who can decrypt the file.
type Recipient struct {
	Type       KeyType
	ID         KeyID
	Label      string
	WrappedKey []byte
}

// ReadHeader reads exactly the header from the src, the rest of the src is the payload.
func ReadHeader(src io.Reader) (*Header, error) {
	prefix := make([]byte, prefixSize)

	_, err := io.ReadFull(src, prefix[:len(Magic)])
	if err != nil && !isEOF(err) {
		return nil, fmt.Errorf("failed to read the header: %w", err)
	}

	if string(prefix[:len(Magic)]) != Magic {
		if f := prefix[0]; f >= oldFormatMin && f <= oldFormatMax {
			return nil, &OldFormatError{f}
		}

		return nil, ErrNotWhisperFile
	}

	err = readHeaderPart(src, prefix[len(Magic):])
	if err != nil {
		return nil, err
	}

	size := int(prefix[4])<<16 | int(prefix[5])<<8 | int(prefix[6])
	if size > maxHeaderSize {
		return nil, corrupted("the header is too large")
	}

	b := make([]byte, prefixSize+size+macSize)
	copy(b, prefix)

	err = readHeaderPart(src, b[prefixSize:])
	if err != nil {
		return nil, err
	}

	return parseHeader(b)
}

func readHeaderPart(src io.Reader, b []byte) error {
	_, err := io.ReadFull(src, b)
	if isEOF(err) {
		return corrupted("the header is cut short")
	}
	if err != nil {
		return fmt.Errorf("failed to read the header: %w", err)
	}

	return nil
}

func isEOF(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// Bytes returns the encoded header, it can be parsed by [ReadHeader].
func (h *Header) Bytes() []byte {
	return append(append([]byte{}, h.raw...), h.mac...)
}

// IsRecipient reports whether the file claims to be encrypted for the key.
func (h *Header) IsRecipient(key PublicKey) bool {
	for _, r := range h.Recipients {
		if r.Type == key.typ && r.ID == key.ID() {
			return true
		}
	}

	return false
}

func (h *Header) verifyMAC(fileKey []byte) bool {
	if len(fileKey) != fileKeySize {
		return false
	}

	mac, err := headerMAC(fileKey, h.raw)

	return err == nil && hmac.Equal(mac, h.mac)
}

// parseHeader parses the magic, the header length, the header, and the MAC.
// The sizes of them are already checked by [ReadHeader].
func parseHeader(b []byte) (*Header, error) {
	macStart := len(b) - macSize
	h := &Header{raw: b[:macStart], mac: b[macStart:]}
	s := cryptobyte.String(b[prefixSize:macStart])

	var flags uint8
	if !s.ReadUint8(&flags) || flags&^(flagCompressed|flagSigned) != 0 {
		return nil, corrupted("invalid header flags")
	}

	h.Compressed = flags&flagCompressed != 0

	if flags&flagSigned != 0 {
		signer := &Signer{}

		var size uint16
		if !readKeyInfo(&s, &signer.Type, &signer.ID, &signer.Label) || !s.ReadUint16(&size) ||
			size == 0 || size > maxSignatureSize {
			return nil, corrupted("invalid signer")
		}

		signer.SignatureSize = int(size)
		h.Signer = signer
	}

	var count uint16
	if !s.ReadUint16(&count) || count == 0 {
		return nil, corrupted("invalid recipient count")
	}

	for range count {
		r := Recipient{}

		var wrapped cryptobyte.String
		if !readKeyInfo(&s, &r.Type, &r.ID, &r.Label) || !s.ReadUint16LengthPrefixed(&wrapped) {
			return nil, corrupted("invalid recipient")
		}

		r.WrappedKey = wrapped
		h.Recipients = append(h.Recipients, r)
	}

	if !s.Empty() {
		return nil, corrupted("unexpected data in the header")
	}

	return h, nil
}

func readKeyInfo(s *cryptobyte.String, typ *KeyType, id *KeyID, label *string) bool {
	var l cryptobyte.String
	if !s.ReadUint8((*uint8)(typ)) || !s.CopyBytes(id[:]) || !s.ReadUint16LengthPrefixed(&l) {
		return false
	}

	*label = string(l)

	return isValidLabel(*label)
}

// isValidLabel rejects the labels that could inject escape codes into a terminal.
func isValidLabel(label string) bool {
	if len(label) > maxLabelSize || !utf8.ValidString(label) {
		return false
	}

	for _, r := range label {
		// Cf includes the characters that change the text direction.
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == ' ' || r == ' ' {
			return false
		}
	}

	return true
}

// newHeader creates the header and its MAC.
func newHeader(fileKey []byte, compressed bool, signer *Signer, to []PublicKey) (*Header, error) {
	h := &Header{Compressed: compressed, Signer: signer}

	for _, key := range to {
		wrapped, err := key.wrapKey(fileKey)
		if err != nil {
			return nil, err
		}

		h.Recipients = append(h.Recipients, Recipient{key.typ, key.ID(), key.Label, wrapped})
	}

	if len(h.Recipients) > 0xffff {
		return nil, errors.New("too many recipients")
	}

	body := cryptobyte.NewBuilder(nil)

	var flags uint8
	if compressed {
		flags |= flagCompressed
	}
	if signer != nil {
		flags |= flagSigned
	}

	body.AddUint8(flags)

	if signer != nil {
		addKeyInfo(body, signer.Type, signer.ID, signer.Label)
		body.AddUint16(uint16(signer.SignatureSize)) //nolint: gosec
	}

	body.AddUint16(uint16(len(h.Recipients))) //nolint: gosec

	for _, r := range h.Recipients {
		addKeyInfo(body, r.Type, r.ID, r.Label)
		body.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(r.WrappedKey) })
	}

	encoded, err := body.Bytes()
	if err != nil {
		return nil, fmt.Errorf("failed to encode the header: %w", err)
	}

	if len(encoded) > maxHeaderSize {
		return nil, fmt.Errorf("too many recipients: the header has %d bytes, the limit is %d", len(encoded), maxHeaderSize)
	}

	raw := cryptobyte.NewBuilder([]byte(Magic))
	raw.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(encoded) })

	h.raw, err = raw.Bytes()
	if err != nil {
		return nil, fmt.Errorf("failed to encode the header: %w", err)
	}

	h.mac, err = headerMAC(fileKey, h.raw)
	if err != nil {
		return nil, err
	}

	return h, nil
}

func addKeyInfo(b *cryptobyte.Builder, typ KeyType, id KeyID, label string) {
	if !isValidLabel(label) {
		b.SetError(fmt.Errorf("invalid label: %q", label))
		return
	}

	b.AddUint8(uint8(typ))
	b.AddBytes(id[:])
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(label)) })
}
