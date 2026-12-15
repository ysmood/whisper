package whisper

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
)

// The limit protects the reader from using too much memory.
const maxWindowSize = 8 << 20

// EncryptOptions for [Encrypt].
type EncryptOptions struct {
	// To is who can decrypt the data. It can't be empty. The duplicates are ignored.
	To []PublicKey

	// Signer is optional.
	Signer Identity

	// SignerLabel says who the signer is, such as "@jack". It's public.
	SignerLabel string

	// NoCompress turns off the compression.
	NoCompress bool
}

// Encrypt returns a writer that encrypts the data written to it and writes the result to the dst.
// The result is only complete after the writer is closed without an error. It doesn't close the dst.
func Encrypt(dst io.Writer, opts EncryptOptions) (io.WriteCloser, error) {
	to := uniqueKeys(opts.To)
	if len(to) == 0 {
		return nil, ErrNoRecipients
	}

	var signer *Signer

	if opts.Signer != nil {
		key := opts.Signer.PublicKey()
		signer = &Signer{key.Type(), key.ID(), opts.SignerLabel, key.SignatureSize()}
	}

	fileKey := make([]byte, fileKeySize)
	_, _ = rand.Read(fileKey) // It never returns an error.

	header, err := newHeader(fileKey, !opts.NoCompress, signer, to)
	if err != nil {
		return nil, err
	}

	aead, err := newAEAD(fileKey)
	if err != nil {
		return nil, err
	}

	encoded := header.Bytes()

	_, err = dst.Write(encoded)
	if err != nil {
		return nil, fmt.Errorf("failed to write the header: %w", err)
	}

	chunks := &chunkWriter{
		dst:        dst,
		aead:       aead,
		signer:     opts.Signer,
		headerHash: sha256.Sum256(encoded),
		buf:        make([]byte, 0, chunkSize),
	}

	if opts.NoCompress {
		return chunks, nil
	}

	compressor, err := zstd.NewWriter(chunks, zstd.WithWindowSize(maxWindowSize), zstd.WithZeroFrames(true))
	if err != nil {
		return nil, fmt.Errorf("failed to create the compressor: %w", err)
	}

	return &compressWriter{compressor, chunks}, nil
}

type compressWriter struct {
	*zstd.Encoder

	chunks *chunkWriter
}

func (w *compressWriter) Close() error {
	err := w.Encoder.Close()
	if err != nil {
		return fmt.Errorf("failed to compress: %w", err)
	}

	return w.chunks.Close()
}

func uniqueKeys(keys []PublicKey) []PublicKey {
	seen := map[string]struct{}{}
	unique := []PublicKey{}

	for _, key := range keys {
		if _, has := seen[string(key.wire)]; !has {
			seen[string(key.wire)] = struct{}{}
			unique = append(unique, key)
		}
	}

	return unique
}

// DecryptOptions for [Decrypt].
type DecryptOptions struct {
	// Identity to decrypt the data.
	Identity Identity

	// From is who must have signed the data. It's one of the keys, such as all the keys of a GitHub user.
	// If it's empty, the signature isn't verified.
	From []PublicKey
}

// Reader of the decrypted data.
//
// It only returns data that is verified, but a problem in a later part of the file, such as that it was cut short,
// is found after the previous parts are returned. So the data is only complete when Read returns [io.EOF].
type Reader struct {
	header *Header
	chunks *chunkReader
	data   io.Reader
	close  func()
}

// Decrypt returns a reader of the decrypted data. It doesn't close the src.
func Decrypt(src io.Reader, opts DecryptOptions) (*Reader, error) {
	header, err := ReadHeader(src)
	if err != nil {
		return nil, err
	}

	return header.Decrypt(src, opts)
}

// Decrypt the payload. Use it instead of [Decrypt] to choose the identity based on the header.
func (h *Header) Decrypt(payload io.Reader, opts DecryptOptions) (*Reader, error) {
	if opts.Identity == nil {
		return nil, errors.New("no private key to decrypt with")
	}

	fileKey, err := opts.Identity.Unwrap(h)
	if err != nil {
		return nil, err
	}

	// The identity can be remote, don't rely on it to check the header.
	if !h.verifyMAC(fileKey) {
		return nil, corrupted("the header is invalid")
	}

	chunks := &chunkReader{
		src:        bufio.NewReaderSize(payload, 4096),
		headerHash: sha256.Sum256(h.Bytes()),
	}

	if h.Signer != nil {
		chunks.sigSize = h.Signer.SignatureSize
	}

	if len(opts.From) > 0 {
		chunks.signer, err = h.findSigner(opts.From)
		if err != nil {
			return nil, err
		}
	}

	chunks.aead, err = newAEAD(fileKey)
	if err != nil {
		return nil, err
	}

	reader := &Reader{header: h, chunks: chunks, data: chunks, close: func() {}}

	if h.Compressed {
		// Without the concurrency it doesn't read ahead, so the errors are returned in order.
		decompressor, err := zstd.NewReader(chunks, zstd.WithDecoderMaxWindow(maxWindowSize), zstd.WithDecoderConcurrency(1))
		if err != nil {
			return nil, fmt.Errorf("failed to create the decompressor: %w", err)
		}

		reader.data, reader.close = decompressor, decompressor.Close
	}

	return reader, nil
}

func (h *Header) findSigner(from []PublicKey) (*PublicKey, error) {
	if h.Signer == nil {
		return nil, fmt.Errorf("%w: it has no signature", ErrSignature)
	}

	for _, key := range from {
		if h.Signer.Type == key.Type() && h.Signer.ID == key.ID() && h.Signer.SignatureSize == key.SignatureSize() {
			return &key, nil
		}
	}

	return nil, ErrSignature
}

// Header of the file. It's verified, but if [DecryptOptions.From] is empty, the signer isn't.
func (r *Reader) Header() *Header { return r.header }

func (r *Reader) Read(p []byte) (int, error) {
	n, err := r.data.Read(p)
	if err == nil {
		return n, nil
	}

	// The error from the chunks is the cause of the error from the decompressor.
	if r.chunks.err != nil && !errors.Is(r.chunks.err, io.EOF) {
		return n, r.chunks.err
	}

	if errors.Is(err, io.EOF) {
		if !r.chunks.last || len(r.chunks.buf) > 0 {
			return n, corrupted("unexpected data at the end")
		}

		return n, io.EOF
	}

	return n, corrupted("failed to decompress: %v", err)
}

// Close releases the resources, it doesn't close the src.
func (r *Reader) Close() error {
	r.close()
	return nil
}

// EncryptBytes is a shortcut of [Encrypt].
func EncryptBytes(data []byte, opts EncryptOptions) ([]byte, error) {
	buf := &bytes.Buffer{}

	w, err := Encrypt(buf, opts)
	if err != nil {
		return nil, err
	}

	_, err = w.Write(data)
	if err != nil {
		return nil, err
	}

	err = w.Close()
	if err != nil {
		return nil, err
	}

	return buf.Bytes(), nil
}

// DecryptBytes is a shortcut of [Decrypt].
func DecryptBytes(data []byte, opts DecryptOptions) ([]byte, error) {
	r, err := Decrypt(bytes.NewReader(data), opts)
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()

	return io.ReadAll(r)
}
