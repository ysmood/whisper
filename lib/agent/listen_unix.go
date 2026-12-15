//go:build !windows

package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// The limit of macOS, on Linux it's 108. Both include the zero byte at the end.
const maxSocketPath = 104

// DefaultAddr of the agent of the current user. It's a unix socket.
func DefaultAddr() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("failed to get the cache directory: %w", err)
	}

	return filepath.Join(dir, "whisper", "key-agent.sock"), nil
}

func dial(addr string) (net.Conn, error) {
	return net.Dial("unix", addr)
}

// The umask belongs to the whole process.
var umaskLock sync.Mutex

// CheckAddr returns an error if the agent can't use the address.
func CheckAddr(addr string) error {
	if len(addr) >= maxSocketPath {
		return fmt.Errorf("the agent address is too long, the limit is %d bytes: %s", maxSocketPath-1, addr)
	}

	return nil
}

// Listen on the address, only the current user can connect to it.
func Listen(addr string) (net.Listener, error) {
	err := CheckAddr(addr)
	if err != nil {
		return nil, err
	}

	err = os.MkdirAll(filepath.Dir(addr), 0o700)
	if err != nil {
		return nil, fmt.Errorf("failed to create the directory of the agent: %w", err)
	}

	err = removeStaleSocket(addr)
	if err != nil {
		return nil, err
	}

	umaskLock.Lock()
	defer umaskLock.Unlock()

	old := syscall.Umask(0o177)
	defer syscall.Umask(old)

	l, err := net.Listen("unix", addr)
	if err != nil {
		return nil, fmt.Errorf("failed to listen on the agent address: %w", err)
	}

	return l, nil
}

// A socket file is left behind if the agent was killed.
func removeStaleSocket(addr string) error {
	stat, err := os.Lstat(addr)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to check the agent address: %w", err)
	}

	if stat.Mode().Type() != fs.ModeSocket {
		return fmt.Errorf("the agent address is used by a file that isn't a socket: %s", addr)
	}

	conn, err := dial(addr)
	if err == nil {
		_ = conn.Close()
		return ErrAlreadyRunning
	}

	err = os.Remove(addr)
	if err != nil {
		return fmt.Errorf("failed to remove the old socket of the agent: %w", err)
	}

	return nil
}
