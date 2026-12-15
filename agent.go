package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"time"

	whisper "github.com/ysmood/whisper/v2/internal/v1"
	"github.com/ysmood/whisper/v2/internal/v1/secure"
)

func agent() whisper.AgentClient {
	return whisper.NewAgentClientFunc(WHISPER_AGENT_ADDR, func() (net.Conn, error) {
		return dialAgent(WHISPER_AGENT_ADDR)
	})
}

func runAsAgentServer() {
	l, err := listenAgent(WHISPER_AGENT_ADDR)
	if err != nil {
		exit(fmt.Errorf("failed to listen on agent address %s: %w", WHISPER_AGENT_ADDR, err))
	}

	fmt.Fprintf(os.Stderr, "whisper agent started on %s, version: %s\n", WHISPER_AGENT_ADDR, whisper.APIVersion)

	whisper.NewAgentServer().Listen(l)
}

func isAgentServerRunning() bool {
	running, err := agent().IsServerRunning(whisper.APIVersion)
	if err != nil {
		exit(err)
	}

	return running
}

func launchAgentServer() {
	if isAgentServerRunning() {
		return
	}

	exePath, err := os.Executable()
	if err != nil {
		exit(err)
	}

	cmd := exec.Command(exePath, "-"+AS_AGENT_FLAG)

	err = cmd.Start()
	if err != nil {
		exit(err)
	}

	err = cmd.Process.Release()
	if err != nil {
		exit(err)
	}

	fmt.Fprintln(os.Stderr, "wait for background whisper agent to start ...")

	for !isAgentServerRunning() {
		time.Sleep(time.Millisecond * 100)
	}

	fmt.Fprintln(os.Stderr, "background whisper agent started")
}

func agentCheckPassphrase(prv whisper.PrivateKey) bool {
	r, err := agent().IsPassphraseRight(prv)
	if err != nil {
		exit(err)
	}
	return r
}

func agentWhisper(conf whisper.Config, in io.ReadCloser, out io.WriteCloser) error {
	defer func() { _ = in.Close() }()
	defer func() { _ = out.Close() }()

	err := agent().Whisper(conf, in, out)
	if conf.Sign == nil && errors.Is(err, secure.ErrSignMismatch) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("agent whisper operation failed: %w", err)
	}
	return nil
}

var ErrWrongPassphrase = errors.New("wrong passphrase")

func agentAddPassphrase(path string) {
	launchAgentServer()

	prv, err := whisper.ReadKey(path)
	if err != nil {
		exit(fmt.Errorf("failed to read private key: %w", err))
	}

	if !agentCheckPassphrase(whisper.PrivateKey{
		Data:       prv,
		Passphrase: getPassphrase(path),
	}) {
		exit(ErrWrongPassphrase)
	}
}
