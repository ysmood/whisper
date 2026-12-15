// Package fileutil writes files atomically.
package fileutil

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// The temp files that are being written.
var tempFiles sync.Map

// RemoveTempFiles deletes the temp files that are being written.
// Call it before the process is killed, because they can have secrets.
func RemoveTempFiles() {
	tempFiles.Range(func(path, _ any) bool {
		_ = os.Remove(path.(string))
		return true
	})
}

// WriteFile calls the write function with a temp file, then renames the file to the path.
// If anything fails, the path isn't touched, and no partial file is left behind.
//
// If the path exists its permission is kept. If it's a symlink, the file it points to is replaced.
func WriteFile(path string, perm fs.FileMode, write func(w io.Writer) error) (err error) {
	target, err := filepath.EvalSymlinks(path)
	if err == nil {
		path = target

		stat, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("failed to check the output file: %w", err)
		}

		if !stat.Mode().IsRegular() {
			return writeSpecial(path, write)
		}

		perm = stat.Mode().Perm()
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("failed to check the output file: %w", err)
	}

	// Its permission is 0600 until the rename.
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("failed to create a temp file: %w", err)
	}

	tempFiles.Store(tmp.Name(), nil)

	defer func() {
		tempFiles.Delete(tmp.Name())

		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()

	err = write(tmp)
	if err != nil {
		return err
	}

	err = tmp.Chmod(perm)
	if err != nil && !errors.Is(err, errors.ErrUnsupported) {
		return fmt.Errorf("failed to set the permission of the output file: %w", err)
	}

	err = tmp.Sync()
	if err != nil {
		return fmt.Errorf("failed to save the output file: %w", err)
	}

	err = tmp.Close()
	if err != nil {
		return fmt.Errorf("failed to save the output file: %w", err)
	}

	err = os.Rename(tmp.Name(), path)
	if err != nil {
		return fmt.Errorf("failed to save the output file: %w", err)
	}

	return nil
}

// writeSpecial writes to something that can't be replaced, such as /dev/null or a pipe.
func writeSpecial(path string, write func(w io.Writer) error) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("failed to open the output file: %w", err)
	}

	err = write(f)

	return errors.Join(err, f.Close())
}

// WriteBytes is a shortcut of [WriteFile].
func WriteBytes(path string, perm fs.FileMode, data []byte) error {
	return WriteFile(path, perm, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}
