package whisper

import (
	"errors"
	"fmt"
)

var (
	// ErrNotWhisperFile means that the data doesn't start like a whisper file.
	ErrNotWhisperFile = errors.New("not a whisper file")

	// ErrCorrupted means that the file was changed, cut short, or is malformed.
	ErrCorrupted = errors.New("the file is corrupted or was tampered with")

	// ErrNotRecipient means that the file isn't encrypted for the private key.
	ErrNotRecipient = errors.New("not a recipient, the file isn't encrypted for your key")

	// ErrSignature means that the file isn't signed by the expected signer.
	ErrSignature = errors.New("the file isn't signed by the expected key")

	// ErrNoRecipients means that there is no one to encrypt the data for.
	ErrNoRecipients = errors.New("no recipients")

	// ErrUnsupportedKey means that the type or the size of the key isn't supported.
	ErrUnsupportedKey = errors.New("unsupported key")

	// ErrPassphraseRequired means that the private key is protected by a passphrase.
	ErrPassphraseRequired = errors.New("the private key needs a passphrase")

	// ErrWrongPassphrase means that the passphrase of the private key is wrong.
	ErrWrongPassphrase = errors.New("wrong passphrase")

	// ErrWeakPassphrase means that the passphrase is too weak for a deterministic key.
	ErrWeakPassphrase = errors.New("the passphrase is too weak for a deterministic key")
)

// OldFormatError means that the file was created by whisper v0.13 or older.
type OldFormatError struct {
	// Format is the version byte of the file.
	Format byte
}

func (e *OldFormatError) Error() string {
	return fmt.Sprintf("the file was created by whisper v0.13 or older (format %d)", e.Format)
}

// corrupted returns an [ErrCorrupted] with the detail of what is wrong.
func corrupted(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrCorrupted, fmt.Sprintf(format, args...))
}
