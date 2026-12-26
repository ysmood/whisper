// Package cli is the whisper command.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/urfave/cli/v3"
	"github.com/ysmood/whisper/internal/fileutil"
	"github.com/ysmood/whisper/internal/version"
	"github.com/ysmood/whisper/skills"
	"golang.org/x/term"
)

const repoURL = "https://github.com/ysmood/whisper"

// The environment variables.
const (
	envKeyPath    = "WHISPER_KEY_PATH"
	envKey        = "WHISPER_KEY"
	envDTMKey     = "WHISPER_DTM_KEY"
	envPassphrase = "WHISPER_PASSPHRASE" //nolint: gosec
	envAgentAddr  = "WHISPER_AGENT_ADDR"
	envSalt       = "WHISPER_SALT"
)

// App is the whisper command. The fields can be replaced to test it without a process.
type App struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer

	// StdoutIsTerminal reports whether people would see the output directly.
	StdoutIsTerminal bool

	// Terminal to ask questions. It's not the stdin, because the stdin can be a file to encrypt.
	Terminal Terminal

	HTTPClient *http.Client
}

// Main runs the command of the current process, and returns the exit code.
func Main() int {
	tty := &terminal{}

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-signals
		// Don't leave secrets on the disk, or a terminal that doesn't show what people type.
		fileutil.RemoveTempFiles()
		tty.restore()
		os.Exit(130)
	}()

	app := &App{
		Stdin:            os.Stdin,
		Stdout:           os.Stdout,
		Stderr:           os.Stderr,
		StdoutIsTerminal: term.IsTerminal(int(os.Stdout.Fd())),
		Terminal:         tty,
		HTTPClient:       &http.Client{Timeout: time.Minute},
	}

	return app.Run(context.Background(), os.Args[1:])
}

// Run the command with the arguments, and returns the exit code.
func (a *App) Run(ctx context.Context, args []string) int {
	err := a.command().Run(ctx, append([]string{"whisper"}, args...))
	if err == nil {
		return exitOK
	}

	a.info("Error: %v", err)

	if hint := hintOf(err); hint != "" {
		a.info("%s", hint)
	}

	return exitCodeOf(err)
}

func (a *App) command() *cli.Command {
	cli.VersionPrinter = func(cmd *cli.Command) {
		_, _ = fmt.Fprintln(cmd.Root().Writer, cmd.Root().Version)
	}

	root := &cli.Command{
		Name:                  "whisper",
		Usage:                 "Encrypt files for SSH and GitHub keys",
		Version:               version.Describe(),
		Reader:                a.Stdin,
		Writer:                a.Stdout,
		ErrWriter:             a.Stderr,
		EnableShellCompletion: true,
		ConfigureShellCompletionCommand: func(cmd *cli.Command) {
			cmd.Hidden = false
			cmd.Usage = "Print the completion script for bash, zsh, fish, or pwsh"
		},
		// The errors are printed by App.Run .
		ExitErrHandler: func(context.Context, *cli.Command, error) {},
		Description: "A KEY is a path, or one of @jack, @jack:selector, @https://host/x.keys, @https://host/x.keys#selector .\n" +
			"@jack means all the SSH keys of the GitHub user jack. A selector is a part of the key line, such as ed25519.\n\n" +
			"Examples:\n" +
			"  whisper encrypt secret.txt --to @jack --to @tim   # writes secret.txt.wsp\n" +
			"  whisper decrypt secret.txt.wsp                    # prints to stdout\n" +
			"  whisper decrypt secret.txt.wsp -o secret.txt      # writes a file\n" +
			"  whisper vault encrypt                             # encrypts the files in whisper.json\n\n" +
			"Docs and issues: " + repoURL,
		Commands: []*cli.Command{
			a.encryptCommand(),
			a.decryptCommand(),
			a.inspectCommand(),
			a.vaultCommand(),
			a.keyCommand(),
			a.agentCommand(),
			a.migrateCommand(),
			a.skillCommand(),
			{
				Name:  "version",
				Usage: "Print the version",
				Action: func(_ context.Context, cmd *cli.Command) error {
					cli.ShowVersion(cmd)
					return nil
				},
			},
		},
	}

	configure(root)

	return root
}

func (a *App) skillCommand() *cli.Command {
	return &cli.Command{
		Name:  "skill",
		Usage: "Print the skill that teaches an AI agent to use whisper",
		Description: "The output is a SKILL.md for this version of whisper, see https://agentskills.io .\n" +
			"An AI agent can read it directly, or you can install it, such as for Claude Code:\n\n" +
			"  mkdir -p ~/.claude/skills/whisper-cli\n" +
			"  whisper skill > ~/.claude/skills/whisper-cli/SKILL.md",
		Action: func(_ context.Context, cmd *cli.Command) error {
			if _, err := args(cmd, 0, 0); err != nil {
				return err
			}

			_, err := io.WriteString(a.Stdout, skills.WhisperCLI())

			return err
		},
	}
}

// configure the settings that aren't inherited by the subcommands.
func configure(cmd *cli.Command) {
	// The default prints the whole help before the error.
	cmd.OnUsageError = func(_ context.Context, cmd *cli.Command, err error, _ bool) error {
		return &usageError{err.Error(), fmt.Sprintf("Run: %s --help", cmd.FullName())}
	}

	// "--to a,b" is one value.
	cmd.DisableSliceFlagSeparator = true

	// Allow "-bo file".
	cmd.UseShortOptionHandling = true

	// Without an action a mistyped command isn't an error.
	if cmd.Action == nil {
		cmd.Action = showHelp
	}

	for _, sub := range cmd.Commands {
		configure(sub)
	}
}

func showHelp(_ context.Context, cmd *cli.Command) error {
	if !cmd.Args().Present() {
		if cmd.Root() == cmd {
			return cli.ShowRootCommandHelp(cmd)
		}

		return cli.ShowSubcommandHelp(cmd)
	}

	name := cmd.Args().First()
	hint := fmt.Sprintf("Run: %s --help", cmd.FullName())

	if path := expandHome(name); cmd.Root() == cmd && isFile(path) {
		hint = fmt.Sprintf("Try: whisper encrypt %s --to KEY", name)
		if strings.HasSuffix(name, fileExt) {
			hint = fmt.Sprintf("Try: whisper decrypt %s", name)
		}
	} else if similar := cli.SuggestCommand(cmd.Commands, name); similar != "" {
		hint = fmt.Sprintf("Did you mean: %s %s", cmd.FullName(), similar)
	}

	return &usageError{fmt.Sprintf("unknown command %q", name), hint}
}

// args returns the arguments of the command, and fails if there are too many or too few of them.
func args(cmd *cli.Command, minimum, maximum int) ([]string, error) {
	list := cmd.Args().Slice()

	if len(list) < minimum {
		return nil, &usageError{"missing " + cmd.ArgsUsage, fmt.Sprintf("Run: %s --help", cmd.FullName())}
	}

	if maximum >= 0 && len(list) > maximum {
		return nil, &usageError{
			fmt.Sprintf("unexpected argument %q", list[maximum]),
			fmt.Sprintf("Run: %s --help", cmd.FullName()),
		}
	}

	return list, nil
}

// optionalArg returns the only argument, or an empty string.
func optionalArg(cmd *cli.Command) (string, error) {
	list, err := args(cmd, 0, 1)
	if err != nil || len(list) == 0 {
		return "", err
	}

	return list[0], nil
}

// info prints a message for people. The stdout is only for data.
func (a *App) info(format string, args ...any) {
	_, _ = fmt.Fprintf(a.Stderr, format+"\n", args...)
}

func isFile(path string) bool {
	stat, err := os.Stat(path)
	return err == nil && !stat.IsDir()
}

var errNoTerminal = errors.New("there is no terminal to ask for it")
