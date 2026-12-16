package cli

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/urfave/cli/v3"
	whisper "github.com/ysmood/whisper/lib"
	"github.com/ysmood/whisper/lib/vault"
)

const defaultConfig = "whisper.json"

func (a *App) vaultCommand() *cli.Command {
	config := func() cli.Flag {
		return &cli.StringFlag{Name: "config", Value: defaultConfig, TakesFile: true, Usage: "`PATH` of the config file"}
	}

	return &cli.Command{
		Name:     "vault",
		Category: "Team secrets",
		Usage:    "Manage the encrypted files of a team",
		Commands: []*cli.Command{
			{
				Name:  "encrypt",
				Usage: "Encrypt the files in the config that are new or changed",
				Description: "It needs no private key. Set the env var " + envSalt + " to a secret,\n" +
					"or short secrets can be guessed from their hashes in the digest files.",
				Flags: []cli.Flag{
					config(),
					&cli.BoolFlag{Name: "prune", Usage: "Delete the encrypted files that the config doesn't cover"},
				},
				Action: a.vaultEncrypt,
			},
			{
				Name:   "decrypt",
				Usage:  "Decrypt all the files that you can read to their original paths",
				Flags:  []cli.Flag{config(), keyFlag(), forceFlag("Overwrite the local files that are different")},
				Action: a.vaultDecrypt,
			},
			{
				Name:   "status",
				Usage:  "Show what is new, changed, or no longer in the config",
				Flags:  []cli.Flag{config(), jsonFlag()},
				Action: a.vaultStatus,
				Description: "It needs no private key. The exit code is 5 if anything is out of date.\n\n" +
					"  new        isn't encrypted yet\n" +
					"  changed    the content or the recipients changed\n" +
					"  outdated   the recipients changed, but you don't have the original file to encrypt it again\n" +
					"  unlisted   is encrypted, but the config doesn't cover it",
			},
			{
				Name:   "verify",
				Usage:  "Check that the digests match the encrypted files",
				Flags:  []cli.Flag{config(), keyFlag(), jsonFlag()},
				Action: a.vaultVerify,
				Description: "Use it before you trust the diff of the digest files, such as in a pull request.\n" +
					"It decrypts the files that you can read in memory, and doesn't use your local files.\n" +
					"The exit code is 4 if a digest doesn't match.\n\n" +
					"Without " + envSalt + " anyone can create a digest that matches. With it only the people who know it can.\n" +
					"Even then it can't detect that a file and its digest were both replaced by the ones of an older version,\n" +
					"or of another file with the same recipients.\n\n" +
					"  mismatch   the file or its digest was changed without the other\n" +
					"  outdated   the recipients changed, encrypt it again first\n" +
					"  unlisted   the config doesn't cover it\n" +
					"  skipped    it's for others, so you can't verify it",
			},
			{
				Name:   "update-keys",
				Usage:  "Fetch the keys of the members again, and update the lock file",
				Flags:  []cli.Flag{config()},
				Action: a.vaultUpdateKeys,
			},
		},
	}
}

type vaultCounter map[vault.EventType]int

func (a *App) loadVault(ctx context.Context, cmd *cli.Command) (*vault.Vault, vaultCounter, error) {
	if _, err := args(cmd, 0, 0); err != nil {
		return nil, nil, err
	}

	path := expandHome(cmd.String("config"))

	v, counter, err := a.openVault(ctx, path, a.newIdentityFinder(cmd.String("key")))
	if isNotExist(err) {
		return nil, nil, &hintError{fmt.Errorf("there is no config file: %s", path), "Use --config to set its path."}
	}

	return v, counter, err
}

func (a *App) openVault(ctx context.Context, path string, finder *identityFinder) (*vault.Vault, vaultCounter, error) {
	counter := vaultCounter{}

	v, err := vault.Load(path, a.vaultOptions(ctx, finder, counter))

	return v, counter, err
}

func (a *App) vaultOptions(ctx context.Context, finder *identityFinder, counter vaultCounter) vault.Options {
	return vault.Options{
		Salt: []byte(os.Getenv(envSalt)),
		Fetch: func(ref whisper.KeyRef, refresh bool) ([]whisper.PublicKey, error) {
			return a.fetchKeys(ctx, ref, refresh)
		},
		Identity: func(h *whisper.Header) (whisper.Identity, error) { return finder.find(h.IsRecipient) },
		OnEvent: func(e vault.Event) {
			counter[e.Type]++

			switch e.Type {
			case vault.EventEncrypted:
				a.info("[encrypted] %s", e.Path)
			case vault.EventDecrypted:
				a.info("[decrypted] %s", e.Path)
			case vault.EventPruned:
				a.info("[pruned] %s", e.Path)
			case vault.EventNotRecipient:
				a.info("[skipped] %s: not a recipient", e.Path)
			case vault.EventWarning:
				if e.Path == "" {
					a.info("Warning: %s.", e.Message)
				} else {
					a.info("Warning: %s: %s.", e.Path, e.Message)
				}
			case vault.EventUnchanged:
			}
		},
	}
}

func (a *App) vaultEncrypt(ctx context.Context, cmd *cli.Command) error {
	v, counter, err := a.loadVault(ctx, cmd)
	if err != nil {
		return err
	}

	err = v.Encrypt(cmd.Bool("prune"))
	if err != nil {
		return err
	}

	a.info("%d encrypted, %d unchanged.", counter[vault.EventEncrypted], counter[vault.EventUnchanged])

	return nil
}

func (a *App) vaultDecrypt(ctx context.Context, cmd *cli.Command) error {
	v, counter, err := a.loadVault(ctx, cmd)
	if err != nil {
		return err
	}

	err = v.Decrypt(func(changed []string) bool {
		if cmd.Bool("force") {
			return true
		}

		a.info("These local files are different from the ones in the vault:")

		for _, file := range changed {
			a.info("  %s", file)
		}

		answer, err := a.Terminal.ReadLine("Overwrite them? [y/N] ")

		return err == nil && (strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes"))
	})

	a.info("%d decrypted, %d unchanged, %d for others.",
		counter[vault.EventDecrypted], counter[vault.EventUnchanged], counter[vault.EventNotRecipient])

	return err
}

func (a *App) vaultStatus(ctx context.Context, cmd *cli.Command) error {
	v, _, err := a.loadVault(ctx, cmd)
	if err != nil {
		return err
	}

	list, err := v.Status()
	if err != nil {
		return err
	}

	rows := [][]string{}

	for _, s := range list {
		if s.State != vault.StateUnchanged {
			rows = append(rows, []string{string(s.State), s.Path, s.Reason})
		}
	}

	if cmd.Bool("json") {
		err = a.printJSON(list)
	} else {
		err = a.printTable(rows)
	}
	if err != nil {
		return err
	}

	a.info("%d out of date, %d unchanged.", len(rows), len(list)-len(rows))

	if len(rows) > 0 {
		return errOutOfDate
	}

	return nil
}

func (a *App) vaultVerify(ctx context.Context, cmd *cli.Command) error {
	v, _, err := a.loadVault(ctx, cmd)
	if err != nil {
		return err
	}

	list, err := v.Verify()
	if err != nil {
		return err
	}

	count := map[vault.State]int{}
	rows := [][]string{}

	for _, s := range list {
		count[s.State]++

		if s.State != vault.StateVerified {
			rows = append(rows, []string{string(s.State), s.Path, s.Reason})
		}
	}

	if cmd.Bool("json") {
		err = a.printJSON(list)
	} else {
		err = a.printTable(rows)
	}
	if err != nil {
		return err
	}

	if os.Getenv(envSalt) == "" {
		a.info("Warning: no salt is set, so anyone who can change the vault can also create a digest that matches.")
	}

	outdated := count[vault.StateOutdated] + count[vault.StateUnlisted]

	a.info("%d verified, %d mismatched, %d out of date, %d for others.",
		count[vault.StateVerified], count[vault.StateMismatch], outdated, count[vault.StateSkipped])

	switch {
	case count[vault.StateMismatch] > 0:
		return errMismatch
	case outdated > 0:
		return errOutOfDate
	case count[vault.StateVerified] == 0:
		return whisper.ErrNotRecipient
	default:
		return nil
	}
}

func (a *App) vaultUpdateKeys(ctx context.Context, cmd *cli.Command) error {
	v, _, err := a.loadVault(ctx, cmd)
	if err != nil {
		return err
	}

	changes, err := v.UpdateKeys()
	if err != nil {
		return err
	}

	for _, change := range changes {
		for _, key := range change.Added {
			a.info("+ %s %s %s", change.ID, key.Type(), key.Fingerprint())
		}

		for _, key := range change.Removed {
			a.info("- %s %s %s", change.ID, key.Type(), key.Fingerprint())
		}
	}

	if len(changes) == 0 {
		a.info("No key changed.")
		return nil
	}

	a.info("Review the changes, then run: whisper vault encrypt")

	return nil
}
