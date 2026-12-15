//go:build !windows

package cli

import (
	"os"
	"syscall"
)

func openTerminal() (in, out *os.File, err error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}

	return tty, tty, nil
}

// The agent must keep running after the terminal is closed.
func detached() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true}
}
