package vault

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/ysmood/whisper/v2/internal/fileutil"
	whisper "github.com/ysmood/whisper/v2/lib"
)

// Decrypt all the files that the identity can read to their original paths.
//
// If it would overwrite local files that are different, it calls the confirm function with their paths.
// If that returns false, no file is written and it returns [ErrWouldOverwrite].
//
// It returns [whisper.ErrNotRecipient] if all the files are for others.
func (v *Vault) Decrypt(confirm func(changed []string) bool) error {
	files, err := v.EncryptedFiles()
	if err != nil {
		return err
	}

	if len(files) == 0 {
		return fmt.Errorf("%w: %s", ErrEmpty, v.outDir())
	}

	pending := []string{}
	changed := []string{}
	done := 0

	var errs []error

	for _, file := range files {
		state, err := v.compare(file)

		switch {
		case errors.Is(err, whisper.ErrNotRecipient):
			v.emit(EventNotRecipient, file, "")
		case err != nil:
			errs = append(errs, fmt.Errorf("failed to decrypt %s: %w", file, err))
		case state == localSame:
			done++

			v.emit(EventUnchanged, file, "")
		default:
			pending = append(pending, file)
			if state == localDifferent {
				changed = append(changed, file)
			}
		}
	}

	if len(changed) > 0 && (confirm == nil || !confirm(changed)) {
		return errors.Join(append(errs, ErrWouldOverwrite)...)
	}

	for _, file := range pending {
		err := v.decryptFile(file)
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to decrypt %s: %w", file, err))
			continue
		}

		done++

		v.emit(EventDecrypted, file, "")
	}

	if done == 0 && len(errs) == 0 {
		return whisper.ErrNotRecipient
	}

	return errors.Join(errs...)
}

type localState int

const (
	localMissing localState = iota
	localSame
	localDifferent
)

// compare the encrypted file with the local one, without writing anything to the disk.
func (v *Vault) compare(file string) (localState, error) {
	state := localMissing

	err := v.open(file, func(r io.Reader) error {
		local, err := os.Open(v.plainPath(file))
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("failed to open the local file: %w", err)
		}
		defer func() { _ = local.Close() }()

		same, err := sameContent(r, local)
		if err != nil {
			return err
		}

		state = localDifferent
		if same {
			state = localSame
		}

		return nil
	})

	return state, err
}

func sameContent(a, b io.Reader) (bool, error) {
	ra, rb := bufio.NewReader(a), bufio.NewReader(b)
	bufA, bufB := make([]byte, 32*1024), make([]byte, 32*1024)

	for {
		na, errA := io.ReadFull(ra, bufA)
		if errA != nil && !errors.Is(errA, io.EOF) && !errors.Is(errA, io.ErrUnexpectedEOF) {
			return false, errA
		}

		nb, errB := io.ReadFull(rb, bufB)
		if errB != nil && !errors.Is(errB, io.EOF) && !errors.Is(errB, io.ErrUnexpectedEOF) {
			return false, errB
		}

		if !bytes.Equal(bufA[:na], bufB[:nb]) {
			return false, nil
		}

		if errA != nil {
			return true, nil
		}
	}
}

func (v *Vault) decryptFile(file string) error {
	path := v.plainPath(file)

	err := os.MkdirAll(filepath.Dir(path), 0o755)
	if err != nil {
		return fmt.Errorf("failed to create the folder of the file: %w", err)
	}

	return v.open(file, func(r io.Reader) error {
		return fileutil.WriteFile(path, 0o600, func(w io.Writer) error {
			_, err := io.Copy(w, r)
			return err
		})
	})
}

func (v *Vault) open(file string, read func(r io.Reader) error) error {
	f, err := os.Open(v.EncryptedPath(file))
	if err != nil {
		return fmt.Errorf("failed to open the encrypted file: %w", err)
	}
	defer func() { _ = f.Close() }()

	h, err := whisper.ReadHeader(f)
	if err != nil {
		return err
	}

	id, err := v.opts.Identity(h)
	if err != nil {
		return err
	}

	r, err := h.Decrypt(f, whisper.DecryptOptions{Identity: id})
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()

	return read(r)
}
