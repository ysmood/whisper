package fileutil_test

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/ysmood/got"
	"github.com/ysmood/whisper/v2/internal/fileutil"
)

func TestWriteFile(t *testing.T) {
	g := got.T(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "a.txt")

	count := func() int {
		list, err := os.ReadDir(dir)
		g.E(err)
		return len(list)
	}

	broken := errors.New("broken")
	fail := func(w io.Writer) error {
		_, _ = w.Write([]byte("partial"))
		return broken
	}

	// A failure leaves nothing behind.
	g.Is(fileutil.WriteFile(path, 0o600, fail), broken)
	g.Eq(count(), 0)

	g.E(fileutil.WriteBytes(path, 0o600, []byte("a")))
	g.Eq(g.Read(path).String(), "a")

	g.Is(fileutil.WriteFile(path, 0o600, fail), broken)
	g.Eq(g.Read(path).String(), "a")
	g.Eq(count(), 1)

	if runtime.GOOS == "windows" {
		return
	}

	_ = fileutil.WriteFile(path, 0o600, func(io.Writer) error {
		g.Eq(count(), 2)
		fileutil.RemoveTempFiles()
		g.Eq(count(), 1)
		return broken
	})

	// The permission and the symlink are kept.
	g.E(os.Chmod(path, 0o640))
	link := filepath.Join(dir, "link")
	g.E(os.Symlink("a.txt", link))
	g.E(fileutil.WriteBytes(link, 0o600, []byte("b")))
	g.Eq(g.Read(path).String(), "b")
	stat, err := os.Lstat(link)
	g.E(err)
	g.Eq(stat.Mode().Type(), os.ModeSymlink)
	stat, err = os.Stat(path)
	g.E(err)
	g.Eq(stat.Mode().Perm(), os.FileMode(0o640))

	g.E(fileutil.WriteBytes("/dev/null", 0o600, []byte("b")))
	stat, err = os.Stat("/dev/null")
	g.E(err)
	g.False(stat.Mode().IsRegular())

	g.Err(fileutil.WriteBytes(filepath.Join(dir, "missing", "a"), 0o600, nil))
}
