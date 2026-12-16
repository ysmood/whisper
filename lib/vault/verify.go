package vault

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	whisper "github.com/ysmood/whisper/lib"
)

// The reason of a [StateOutdated] file, because the digest covers the recipients.
const reasonRecipients = "the recipients changed"

// Verify that the digests match the encrypted files. People review the changes of the digests,
// so this finds the files that were changed without their digests, and the other way around.
// It decrypts the files in memory, and doesn't use the local files.
//
// The state of each file is one of [StateVerified], [StateMismatch], [StateSkipped], [StateOutdated],
// and [StateUnlisted]. Only the first one means that the digest is right.
//
// Without a salt anyone can create a digest that matches. With a salt only the people who know it can.
// Even then it can't detect that a file and its digest were both replaced by the ones of an older version,
// or of another file with the same recipients.
func (v *Vault) Verify() ([]FileStatus, error) {
	files, err := v.EncryptedFiles()
	if err != nil {
		return nil, err
	}

	if len(files) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrEmpty, v.outDir())
	}

	keys, err := v.newKeyStore()
	if err != nil {
		return nil, err
	}

	list := []FileStatus{}

	for _, file := range files {
		s := FileStatus{Path: file}

		s.State, s.Reason, err = v.verifyFile(file, keys)
		if err != nil {
			return nil, fmt.Errorf("failed to verify %s: %w", file, err)
		}

		list = append(list, s)
	}

	return list, nil
}

func (v *Vault) verifyFile(file string, keys *keyStore) (State, string, error) {
	members := v.conf.members(file)
	if len(members) == 0 {
		return StateUnlisted, "the config doesn't cover it", nil
	}

	previous, err := os.ReadFile(v.digestPath(file))
	if errors.Is(err, fs.ErrNotExist) {
		return StateMismatch, "the digest is missing", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("failed to read the digest: %w", err)
	}

	switch salted := isSalted(previous); {
	case salted && len(v.opts.Salt) == 0:
		return "", "", ErrSaltRequired
	case !salted && len(v.opts.Salt) > 0:
		// Someone who doesn't know the salt can create such a digest.
		return StateMismatch, "the digest was created without a salt", nil
	}

	recipients, err := keys.find(members)
	if err != nil {
		return "", "", err
	}

	digest := newDigester(v.opts.Salt, file, recipients)

	err = v.open(file, func(r io.Reader) error {
		_, err := io.Copy(digest, r)
		return err
	})

	var old *whisper.OldFormatError

	switch {
	case errors.Is(err, whisper.ErrNotRecipient):
		return StateSkipped, "not a recipient", nil
	case errors.Is(err, whisper.ErrCorrupted), errors.Is(err, whisper.ErrNotWhisperFile):
		return StateMismatch, err.Error(), nil
	case errors.As(err, &old):
		return StateOutdated, err.Error(), nil
	case err != nil:
		return "", "", err
	}

	// The digest covers the keys of the recipients, but the file only has their IDs.
	// So it can only be calculated if they are the same as the ones of the config.
	reason, err := v.checkHeader(file, recipients)
	if err != nil {
		return "", "", err
	}

	if reason != "" {
		return StateOutdated, reason, nil
	}

	if !bytes.Equal(lastLine(previous), digest.line()) {
		return StateMismatch, "the digest doesn't match the content", nil
	}

	// The digests from v0.14.0 don't have the hashes of the values for all the file types.
	if !bytes.Equal(previous, digest.file()) && !bytes.Equal(previous, digest.line()) {
		return StateMismatch, "the hashes of the values in the digest don't match the content", nil
	}

	return StateVerified, "", nil
}
