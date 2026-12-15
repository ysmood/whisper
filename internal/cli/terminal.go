package cli

import (
	"bufio"
	"fmt"
	"strings"
	"sync"

	"golang.org/x/term"
)

// Terminal asks questions. The methods return errNoTerminal if there is none.
type Terminal interface {
	// ReadPassword doesn't show what people type.
	ReadPassword(prompt string) (string, error)
	ReadLine(prompt string) (string, error)
}

type terminal struct {
	lock  sync.Mutex
	fd    int
	state *term.State
}

func (t *terminal) ReadPassword(prompt string) (string, error) {
	in, out, err := openTerminal()
	if err != nil {
		return "", errNoTerminal
	}
	defer func() { _, _ = in.Close(), out.Close() }()

	fd := int(in.Fd())

	state, err := term.GetState(fd)
	if err != nil {
		return "", errNoTerminal
	}

	t.setState(fd, state)
	defer t.setState(0, nil)

	_, _ = fmt.Fprint(out, prompt)

	password, err := term.ReadPassword(fd)

	_, _ = fmt.Fprintln(out)

	if err != nil {
		return "", fmt.Errorf("failed to read from the terminal: %w", err)
	}

	return string(password), nil
}

func (t *terminal) ReadLine(prompt string) (string, error) {
	in, out, err := openTerminal()
	if err != nil {
		return "", errNoTerminal
	}
	defer func() { _, _ = in.Close(), out.Close() }()

	_, _ = fmt.Fprint(out, prompt)

	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("failed to read from the terminal: %w", err)
	}

	return strings.TrimSpace(line), nil
}

func (t *terminal) setState(fd int, state *term.State) {
	t.lock.Lock()
	defer t.lock.Unlock()

	t.fd, t.state = fd, state
}

// restore the terminal if the process is killed while it's reading a password.
func (t *terminal) restore() {
	t.lock.Lock()
	defer t.lock.Unlock()

	if t.state != nil {
		_ = term.Restore(t.fd, t.state)
	}
}
