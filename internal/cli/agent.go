package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/urfave/cli/v3"
	"github.com/ysmood/whisper/v2/lib/agent"
)

const agentStartTimeout = 5 * time.Second

func (a *App) agentCommand() *cli.Command {
	return &cli.Command{
		Name:     "agent",
		Category: "Agent",
		Usage:    "Keep unlocked private keys in memory, so you don't have to enter the passphrase again",
		Description: "A private key never leaves the agent. Other commands send it work and get the result back.\n" +
			"Use the env var " + envAgentAddr + " to change its address.",
		Commands: []*cli.Command{
			{
				Name:      "add",
				Usage:     "Unlock a private key and keep it in the agent, it starts the agent if it isn't running",
				ArgsUsage: "<path>",
				Action:    a.agentAdd,
			},
			{
				Name:      "remove",
				Usage:     "Remove a key from the agent, or all of them if there is no path",
				ArgsUsage: "[path]",
				Action:    a.agentRemove,
			},
			{Name: "start", Usage: "Start the agent in the background", Action: a.agentStart},
			{Name: "stop", Usage: "Stop the agent, it forgets all the keys", Action: a.agentStop},
			{
				Name:   "status",
				Usage:  "Show if the agent is running and the keys that it has",
				Flags:  []cli.Flag{jsonFlag()},
				Action: a.agentStatus,
			},
			{Name: "serve", Usage: "Run the agent in the foreground", Hidden: true, Action: a.agentServe},
		},
	}
}

func agentAddr() (string, error) {
	if addr := os.Getenv(envAgentAddr); addr != "" {
		return addr, nil
	}

	return agent.DefaultAddr()
}

func (a *App) agentClient() *agent.Client {
	// If there is no address, the connection will fail the same way as when the agent isn't running.
	addr, _ := agentAddr()
	return agent.NewClient(addr)
}

func (a *App) agentAdd(_ context.Context, cmd *cli.Command) error {
	list, err := args(cmd, 1, 1)
	if err != nil {
		return err
	}

	path, err := filepath.Abs(expandHome(list[0]))
	if err != nil {
		return fmt.Errorf("failed to get the path of the key: %w", err)
	}

	if !isFile(path) {
		return fmt.Errorf("there is no private key: %s", path)
	}

	err = a.startAgent()
	if err != nil && !errors.Is(err, agent.ErrAlreadyRunning) {
		return err
	}

	err = a.withPassphrase(path, func(passphrase string) error { return a.agentClient().Add(path, passphrase) })
	if err != nil {
		return err
	}

	a.info("The agent has the key: %s", path)

	return nil
}

func (a *App) agentRemove(_ context.Context, cmd *cli.Command) error {
	path, err := optionalArg(cmd)
	if err != nil {
		return err
	}

	if path == "" {
		return a.agentClient().RemoveAll()
	}

	keys, err := readPublicKeys(expandHome(path))
	if err != nil {
		return err
	}

	return a.agentClient().Remove(keys[0])
}

func (a *App) agentStart(_ context.Context, cmd *cli.Command) error {
	if _, err := args(cmd, 0, 0); err != nil {
		return err
	}

	err := a.startAgent()
	if errors.Is(err, agent.ErrAlreadyRunning) {
		a.info("The agent is already running.")
		return nil
	}
	if err != nil {
		return err
	}

	a.info("The agent started.")

	return nil
}

func (a *App) startAgent() error {
	addr, err := agentAddr()
	if err != nil {
		return err
	}

	err = agent.CheckAddr(addr)
	if err != nil {
		return err
	}

	client := agent.NewClient(addr)

	err = client.Ping()
	if err == nil {
		return agent.ErrAlreadyRunning
	}
	if !errors.Is(err, agent.ErrNotRunning) {
		return err
	}

	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("failed to start the agent: %w", err)
	}

	process := exec.Command(exe, "agent", "serve")
	process.SysProcAttr = detached()

	err = process.Start()
	if err != nil {
		return fmt.Errorf("failed to start the agent: %w", err)
	}

	exited := make(chan struct{})

	go func() {
		_ = process.Wait()

		close(exited)
	}()

	timeout := time.After(agentStartTimeout)

	for {
		if client.Ping() == nil {
			return nil
		}

		select {
		case <-exited:
			// Another process might have started it at the same time.
			if client.Ping() == nil {
				return nil
			}

			return &hintError{errors.New("the agent stopped right after it started"), "To see why, run: whisper agent serve"}
		case <-timeout:
			_ = process.Process.Kill()
			return &hintError{errors.New("the agent didn't start in time"), "To see why, run: whisper agent serve"}
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (a *App) agentStop(_ context.Context, cmd *cli.Command) error {
	if _, err := args(cmd, 0, 0); err != nil {
		return err
	}

	err := a.agentClient().Stop()
	if errors.Is(err, agent.ErrNotRunning) {
		a.info("The agent isn't running.")
		return nil
	}

	return err
}

type agentResult struct {
	Running bool        `json:"running"`
	Keys    []keyResult `json:"keys"`
}

func (a *App) agentStatus(_ context.Context, cmd *cli.Command) error {
	if _, err := args(cmd, 0, 0); err != nil {
		return err
	}

	keys, err := a.agentClient().List()
	running := !errors.Is(err, agent.ErrNotRunning)

	if err != nil && running {
		return err
	}

	res := agentResult{Running: running, Keys: []keyResult{}}
	rows := [][]string{}

	for _, key := range keys {
		pub := key.PublicKey
		res.Keys = append(res.Keys, keyResult{
			Path: key.Path, Type: pub.Type().String(), Fingerprint: pub.Fingerprint(), PublicKey: pub.String(),
		})
		rows = append(rows, []string{key.Path, pub.Type().String(), pub.Fingerprint()})
	}

	if cmd.Bool("json") {
		return a.printJSON(res)
	}

	if !running {
		a.info("The agent isn't running.")
		return nil
	}

	a.info("The agent is running with %d keys.", len(keys))

	return a.printTable(rows)
}

func (a *App) agentServe(_ context.Context, cmd *cli.Command) error {
	if _, err := args(cmd, 0, 0); err != nil {
		return err
	}

	addr, err := agentAddr()
	if err != nil {
		return err
	}

	l, err := agent.Listen(addr)
	if err != nil {
		return err
	}

	a.info("The agent is listening on %s", addr)

	return agent.NewServer().Serve(l)
}
