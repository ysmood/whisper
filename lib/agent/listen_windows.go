//go:build windows

package agent

import (
	"fmt"
	"net"
	"os/user"
	"strings"

	"github.com/Microsoft/go-winio"
)

// DefaultAddr of the agent of the current user. It's a named pipe.
func DefaultAddr() (string, error) {
	u, err := user.Current()
	if err != nil {
		return "", fmt.Errorf("failed to get the current user: %w", err)
	}

	// The name is usually "DOMAIN\User", and a pipe name can't have a backslash.
	name := u.Username
	if i := strings.LastIndex(name, `\`); i >= 0 {
		name = name[i+1:]
	}

	return `\\.\pipe\whisper-key-agent-` + name, nil
}

func dial(addr string) (net.Conn, error) {
	return winio.DialPipe(addr, nil)
}

// CheckAddr returns an error if the agent can't use the address.
func CheckAddr(addr string) error {
	if !strings.HasPrefix(addr, `\\.\pipe\`) {
		return fmt.Errorf(`the agent address must start with \\.\pipe\ : %s`, addr)
	}

	return nil
}

// Listen on the address, only the current user can connect to it.
func Listen(addr string) (net.Listener, error) {
	err := CheckAddr(addr)
	if err != nil {
		return nil, err
	}

	if conn, err := dial(addr); err == nil {
		_ = conn.Close()
		return nil, ErrAlreadyRunning
	}

	// A protected DACL that only allows the owner of the pipe.
	l, err := winio.ListenPipe(addr, &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;OW)"})
	if err != nil {
		return nil, fmt.Errorf("failed to listen on the agent address: %w", err)
	}

	return l, nil
}
