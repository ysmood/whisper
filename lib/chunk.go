package whisper

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	chunkSize = 64 * 1024
	tagSize   = 16

	signPrefix = "whisper/v11/sign\x00"

	// The prefix, the header hash, the chunk index, the last flag, and the data hash.
	chunkMessageSize = len(signPrefix) + sha256.Size + 8 + 1 + sha256.Size
)

func newAEAD(fileKey []byte) (cipher.AEAD, error) {
	key, err := deriveKey(fileKey, infoPayload)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create the cipher: %w", err)
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create the cipher: %w", err)
	}

	return aead, nil
}

func lastFlag(last bool) byte {
	if last {
		return 1
	}

	return 0
}

// The key is only used for one file, so a nonce is never reused.
func chunkNonce(index uint64, last bool) []byte {
	nonce := make([]byte, 3, 12)
	nonce = binary.BigEndian.AppendUint64(nonce, index)

	return append(nonce, lastFlag(last))
}

// chunkMessage is what the signer signs.
func chunkMessage(headerHash [sha256.Size]byte, index uint64, last bool, data []byte) []byte {
	message := make([]byte, 0, chunkMessageSize)
	message = append(message, signPrefix...)
	message = append(message, headerHash[:]...)
	message = binary.BigEndian.AppendUint64(message, index)
	message = append(message, lastFlag(last))
	sum := sha256.Sum256(data)

	return append(message, sum[:]...)
}

func isChunkMessage(message []byte) bool {
	return len(message) == chunkMessageSize && bytes.HasPrefix(message, []byte(signPrefix))
}

// chunkWriter splits the data into chunks, then signs and encrypts them.
type chunkWriter struct {
	dst        io.Writer
	aead       cipher.AEAD
	signer     Identity
	headerHash [sha256.Size]byte

	buf   []byte
	index uint64
	err   error
}

var errClosed = errors.New("already closed")

func (w *chunkWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}

	written := 0

	for len(p) > 0 {
		// A full chunk is only flushed when there is more data, because it might be the last one.
		if len(w.buf) == chunkSize {
			w.err = w.flush(false)
			if w.err != nil {
				return written, w.err
			}
		}

		n := min(len(p), chunkSize-len(w.buf))
		w.buf = append(w.buf, p[:n]...)
		p = p[n:]
		written += n
	}

	return written, nil
}

// Close writes the last chunk, it doesn't close the dst.
func (w *chunkWriter) Close() error {
	if w.err != nil {
		return w.err
	}

	err := w.flush(true)
	w.err = errClosed

	return err
}

func (w *chunkWriter) flush(last bool) error {
	var signature []byte

	if w.signer != nil {
		var err error

		signature, err = w.signer.Sign(chunkMessage(w.headerHash, w.index, last, w.buf))
		if err != nil {
			return fmt.Errorf("failed to sign: %w", err)
		}

		if len(signature) != w.signer.PublicKey().SignatureSize() {
			return errors.New("failed to sign: unexpected signature size")
		}
	}

	plain := append(signature, w.buf...)

	_, err := w.dst.Write(w.aead.Seal(nil, chunkNonce(w.index, last), plain, nil))
	if err != nil {
		return fmt.Errorf("failed to write the encrypted data: %w", err)
	}

	w.buf = w.buf[:0]
	w.index++

	return nil
}

// chunkReader is the reverse of the [chunkWriter].
// It only returns data from the chunks that are verified.
type chunkReader struct {
	src        *bufio.Reader
	aead       cipher.AEAD
	signer     *PublicKey
	sigSize    int
	headerHash [sha256.Size]byte

	buf   []byte
	index uint64
	last  bool
	err   error
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	for len(r.buf) == 0 {
		if r.err != nil {
			return 0, r.err
		}

		if r.last {
			r.err = io.EOF
			return 0, r.err
		}

		r.buf, r.err = r.next()
	}

	n := copy(p, r.buf)
	r.buf = r.buf[n:]

	return n, nil
}

func (r *chunkReader) next() ([]byte, error) {
	chunk := make([]byte, r.sigSize+chunkSize+tagSize)

	n, err := io.ReadFull(r.src, chunk)
	if err != nil && !isEOF(err) {
		return nil, fmt.Errorf("failed to read the encrypted data: %w", err)
	}

	chunk = chunk[:n]

	_, err = r.src.Peek(1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("failed to read the encrypted data: %w", err)
	}

	r.last = err != nil

	plain, err := r.aead.Open(chunk[:0], chunkNonce(r.index, r.last), chunk, nil)
	if err != nil || len(plain) < r.sigSize {
		return nil, corrupted("chunk %d is invalid", r.index)
	}

	signature, data := plain[:r.sigSize], plain[r.sigSize:]

	if r.last && r.index > 0 && len(data) == 0 {
		return nil, corrupted("the last chunk is empty")
	}

	if r.signer != nil && !r.signer.Verify(chunkMessage(r.headerHash, r.index, r.last, data), signature) {
		return nil, ErrSignature
	}

	r.index++

	return data, nil
}
