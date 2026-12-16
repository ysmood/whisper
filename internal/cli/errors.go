package cli

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/ysmood/whisper/lib/agent"
	"github.com/ysmood/whisper/lib/vault"

	whisper "github.com/ysmood/whisper/lib"
)

// The exit codes are documented in the README.
const (
	exitOK           = 0
	exitError        = 1
	exitUsage        = 2
	exitNotRecipient = 3
	exitInvalid      = 4
	exitOutOfDate    = 5
)

type usageError struct {
	message string
	hint    string
}

func (e *usageError) Error() string { return e.message }

// hintError adds a hint to an error.
type hintError struct {
	error

	hint string
}

func (e *hintError) Unwrap() error { return e.error }

var errOutOfDate = errors.New("the vault is out of date")

var errMismatch = errors.New("the digests don't match the encrypted files")

func exitCodeOf(err error) int {
	var usage *usageError

	switch {
	case errors.As(err, &usage):
		return exitUsage
	// A broken file is more important than the ones that are for others.
	case errors.Is(err, whisper.ErrCorrupted), errors.Is(err, whisper.ErrSignature), errors.Is(err, errMismatch):
		return exitInvalid
	case errors.Is(err, whisper.ErrNotRecipient):
		return exitNotRecipient
	case errors.Is(err, errOutOfDate):
		return exitOutOfDate
	default:
		return exitError
	}
}

// hintOf returns how to fix the error, or an empty string.
func hintOf(err error) string {
	var (
		usage *usageError
		hint  *hintError
		old   *whisper.OldFormatError
	)

	switch {
	case errors.As(err, &usage):
		return usage.hint
	case errors.As(err, &hint):
		return hint.hint
	case errors.As(err, &old):
		return "Try: whisper migrate"
	case errors.Is(err, vault.ErrOldConfig):
		return "Try: whisper migrate"
	case errors.Is(err, vault.ErrSaltRequired):
		return fmt.Sprintf("Set the env var %s, or delete the %s files to stop using a salt.", envSalt, vault.DigestExt)
	case errors.Is(err, vault.ErrNoLockFile):
		return `To use a lock file, add its path to the config, such as "lockFile": "vault/whisper.lock" .`
	case errors.Is(err, vault.ErrWouldOverwrite):
		return "Use --force to overwrite them."
	case errors.Is(err, errOutOfDate):
		return "Run: whisper vault encrypt"
	case errors.Is(err, errMismatch):
		return "Don't trust the diff of these digests. Check who changed the files, then encrypt them again."
	case errors.Is(err, agent.ErrProtocol):
		return "Run: whisper agent stop"
	case errors.Is(err, agent.ErrNotRunning):
		return "Run: whisper agent start"
	case errors.Is(err, whisper.ErrNotRecipient):
		return "Use whisper inspect to see who can decrypt a file, and whisper key list to see your keys."
	case errors.Is(err, whisper.ErrKeyNotFound):
		return "Use whisper key show to see the available keys."
	case errors.Is(err, whisper.ErrPassphraseRequired), errors.Is(err, errNoTerminal):
		return fmt.Sprintf("Run whisper agent add in a terminal first, or set the env var %s.", envPassphrase)
	default:
		return ""
	}
}

func isNotExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }
