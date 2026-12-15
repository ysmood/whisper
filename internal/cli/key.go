package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/urfave/cli/v3"
	whisper "github.com/ysmood/whisper/v2/lib"
)

func (a *App) keyCommand() *cli.Command {
	return &cli.Command{
		Name:     "key",
		Category: "Keys",
		Usage:    "Manage keys",
		Commands: []*cli.Command{
			{
				Name:      "generate",
				Usage:     "Create an Ed25519 key pair",
				ArgsUsage: "<path>",
				Description: "It writes the private key to <path> and the public key to <path>" + pubKeyExt + " .\n\n" +
					"A deterministic key is derived from its passphrase, so you can create it again on any device.\n" +
					"But anyone can try to guess the passphrase, so use random characters or at least 5 random words.",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "comment", Usage: "`TEXT` to add to the key, such as your email"},
					&cli.BoolFlag{Name: "deterministic", Usage: "Derive the key from the passphrase"},
					&cli.BoolFlag{Name: "no-passphrase", Usage: "Don't protect the private key with a passphrase"},
				},
				Action: a.keyGenerate,
			},
			{
				Name:   "list",
				Usage:  "List the keys in ~/.ssh and in the agent",
				Flags:  []cli.Flag{jsonFlag()},
				Action: a.keyList,
			},
			{
				Name:      "show",
				Usage:     "Show the public keys of a KEY, such as @jack",
				ArgsUsage: "<key>",
				Flags:     []cli.Flag{jsonFlag()},
				Action:    a.keyShow,
			},
			{
				Name:        "refresh",
				Usage:       "Fetch the remote keys in the cache again",
				ArgsUsage:   "[key...]",
				Description: "The keys of GitHub users and URLs are cached for 24 hours. Without an argument it refreshes all of them.",
				Action:      a.keyRefresh,
			},
		},
	}
}

func (a *App) keyGenerate(_ context.Context, cmd *cli.Command) error {
	list, err := args(cmd, 1, 1)
	if err != nil {
		return err
	}

	path := expandHome(list[0])
	opts := whisper.GenerateOptions{Comment: cmd.String("comment"), Deterministic: cmd.Bool("deterministic")}

	if opts.Deterministic && cmd.Bool("no-passphrase") {
		return &usageError{"a deterministic key needs a passphrase", ""}
	}

	for _, p := range []string{path, path + pubKeyExt} {
		if _, err := os.Lstat(p); err == nil {
			return &hintError{fmt.Errorf("the file already exists: %s", p), "Remove it first, or use another path."}
		}
	}

	if !cmd.Bool("no-passphrase") {
		opts.Passphrase, err = a.newPassphrase(opts.Deterministic)
		if err != nil {
			return err
		}
	}

	private, public, err := whisper.GenerateKey(opts)
	if err != nil {
		return err
	}

	err = errors.Join(createFile(path, 0o600, private), createFile(path+pubKeyExt, 0o644, public))
	if err != nil {
		return err
	}

	a.info("Private key: %s\nPublic key: %s", path, path+pubKeyExt)

	return nil
}

func (a *App) newPassphrase(deterministic bool) (string, error) {
	prompt := "Enter a passphrase: "

	if deterministic {
		a.info("The passphrase is the only protection of a deterministic key.\n" +
			"Use random characters or at least 5 random words, not a phrase that people know.")
	}

	passphrase, err := a.Terminal.ReadPassword(prompt)
	if errors.Is(err, errNoTerminal) {
		return "", &hintError{err, "Use --no-passphrase to create a key without a passphrase."}
	}
	if err != nil {
		return "", err
	}

	if deterministic {
		err = whisper.CheckDeterministicPassphrase(passphrase)
		if err != nil {
			return "", err
		}
	} else if passphrase == "" {
		return "", &usageError{"the passphrase is empty", "Use --no-passphrase to create a key without a passphrase."}
	}

	again, err := a.Terminal.ReadPassword("Enter it again: ")
	if err != nil {
		return "", err
	}

	if again != passphrase {
		return "", errors.New("the passphrases are different")
	}

	return passphrase, nil
}

// createFile never overwrites a file.
func createFile(path string, perm os.FileMode, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return fmt.Errorf("failed to create the file: %w", err)
	}

	_, err = f.Write(data)

	return errors.Join(err, f.Close())
}

type keyResult struct {
	Path        string `json:"path,omitempty"`
	Label       string `json:"label,omitempty"`
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"publicKey"`
	InAgent     *bool  `json:"inAgent,omitempty"`
}

func (a *App) keyList(_ context.Context, cmd *cli.Command) error {
	if _, err := args(cmd, 0, 0); err != nil {
		return err
	}

	agentKeys, err := a.newIdentityFinder("").loadAgentKeys()
	if err != nil {
		return err
	}

	pairs := slices.DeleteFunc(sshKeys(), func(p keyPair) bool { return !p.hasPrivate })

	for _, key := range agentKeys {
		if !slices.ContainsFunc(pairs, func(p keyPair) bool { return p.key.Equal(key.PublicKey) }) {
			pairs = append(pairs, keyPair{key.Path, key.PublicKey, true})
		}
	}

	results := []keyResult{}
	rows := [][]string{}

	for _, p := range pairs {
		loaded := false
		for _, key := range agentKeys {
			loaded = loaded || key.PublicKey.Equal(p.key)
		}

		results = append(results, keyResult{
			Path: p.path, Type: p.key.Type().String(), Fingerprint: p.key.Fingerprint(), PublicKey: p.key.String(), InAgent: &loaded,
		})

		note := ""
		if loaded {
			note = "in agent"
		}

		rows = append(rows, []string{p.path, p.key.Type().String(), p.key.Fingerprint(), note})
	}

	if cmd.Bool("json") {
		return a.printJSON(results)
	}

	if len(rows) == 0 {
		a.info("No key found. Use whisper key generate to create one.")
	}

	return a.printTable(rows)
}

func (a *App) keyShow(ctx context.Context, cmd *cli.Command) error {
	list, err := args(cmd, 1, 1)
	if err != nil {
		return err
	}

	keys, err := a.findKey(ctx, list[0])
	if err != nil {
		return err
	}

	results := []keyResult{}
	for _, key := range keys {
		results = append(results, keyResult{
			Label: key.Label, Type: key.Type().String(), Fingerprint: key.Fingerprint(), PublicKey: key.String(),
		})
	}

	if cmd.Bool("json") {
		return a.printJSON(results)
	}

	for _, r := range results {
		_, err := fmt.Fprintf(a.Stdout, "%s %s\n  %s\n", r.Type, r.Fingerprint, r.PublicKey)
		if err != nil {
			return err
		}
	}

	return nil
}

func (a *App) keyRefresh(ctx context.Context, cmd *cli.Command) error {
	list, err := args(cmd, 0, -1)
	if err != nil {
		return err
	}

	if len(list) == 0 {
		list, err = cachedIDs()
		if err != nil {
			return err
		}
	}

	var errs []error

	for _, s := range list {
		ref, err := whisper.ParseKeyRef(s)
		if err != nil || !ref.Remote {
			return &usageError{fmt.Sprintf("%q isn't a remote key", s), "Use such as @jack or @https://host/x.keys ."}
		}

		keys, err := a.fetchKeys(ctx, ref, true)
		if err != nil {
			errs = append(errs, err)
			continue
		}

		a.info("%s: %d keys", ref.ID(), len(keys))
	}

	return errors.Join(errs...)
}
