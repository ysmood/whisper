package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/urfave/cli/v3"
	"github.com/ysmood/whisper/internal/fileutil"
	"github.com/ysmood/whisper/internal/legacy"
	whisper "github.com/ysmood/whisper/lib"
	"github.com/ysmood/whisper/lib/vault"
)

func (a *App) migrateCommand() *cli.Command {
	return &cli.Command{
		Name:      "migrate",
		Category:  "Upgrade",
		Usage:     "Convert a config and its files, or a single file, from whisper v0.13",
		ArgsUsage: "[path]",
		Description: "The path is an old config, the default is " + defaultConfig + ", or an old file, which also needs --to.\n" +
			"The files are replaced, so commit or back up them first. It's safe to run it again.\n\n" +
			"Whisper v0.13 and older can't detect if a file was changed by someone else, and neither can this command.\n" +
			"So only migrate files from a source that you trust, such as your own git repository.",
		Flags: []cli.Flag{
			&cli.BoolFlag{Name: "dry-run", Usage: "Only show what would change"},
			keyFlag(),
			&cli.StringSliceFlag{Name: "to", Aliases: []string{"t"}, Usage: "`KEY` that can decrypt the single file"},
			&cli.StringFlag{Name: "sign", Aliases: []string{"s"}, Usage: "Sign the single file with the private key of this `KEY`"},
		},
		Action: a.migrate,
	}
}

func (a *App) migrate(ctx context.Context, cmd *cli.Command) error {
	path, err := optionalArg(cmd)
	if err != nil {
		return err
	}

	if path == "" {
		path = defaultConfig
	}

	path = expandHome(path)

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read the file to migrate: %w", err)
	}

	finder := a.newIdentityFinder(cmd.String("key"))
	// The agent can't decrypt the old files.
	finder.noAgent = true
	finder.allowWeakKey = true

	if legacy.IsOld(data) {
		return a.migrateFile(ctx, cmd, finder, path, data)
	}

	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		_, err := whisper.ReadHeader(bytes.NewReader(data))
		if err == nil {
			a.info("[skipped] %s: it's already in the new format", path)
			return nil
		}

		return fmt.Errorf("%s is neither a whisper config nor a whisper file", path)
	}

	if cmd.IsSet("to") || cmd.IsSet("sign") {
		return &usageError{"--to and --sign are only for a single file", "The config says who can decrypt the files."}
	}

	return a.migrateVault(ctx, cmd.Bool("dry-run"), finder, path, data)
}

func (a *App) migrateFile(ctx context.Context, cmd *cli.Command, finder *identityFinder, path string, data []byte) error {
	if !cmd.IsSet("to") {
		return &usageError{
			"--to is required to migrate a single file",
			"An old file only has short hashes of the keys of its recipients, so list them again with --to.",
		}
	}

	plain, signed, err := decryptLegacy(finder, data)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}

	if signed && !cmd.IsSet("sign") {
		a.info("Warning: the signature of the old file can't be kept. Use --sign to sign the new file by yourself.")
	}

	opts := whisper.EncryptOptions{}

	opts.To, err = a.findKeys(ctx, cmd.StringSlice("to"))
	if err != nil {
		return err
	}

	opts.Signer, opts.SignerLabel, err = a.findSigner(ctx, cmd.String("sign"), a.newIdentityFinder(cmd.String("key")))
	if err != nil {
		return err
	}

	if cmd.Bool("dry-run") {
		a.info("[would migrate] %s", path)
		return nil
	}

	encrypted, err := whisper.EncryptBytes(plain, opts)
	if err != nil {
		return err
	}

	err = fileutil.WriteBytes(path, 0o644, encrypted)
	if err != nil {
		return err
	}

	a.info("[migrated] %s", path)

	return nil
}

func decryptLegacy(finder *identityFinder, data []byte) (plain []byte, signed bool, err error) {
	f, err := legacy.Parse(data)
	if err != nil {
		return nil, false, err
	}

	id, err := finder.find(f.IsRecipient)
	if err != nil {
		return nil, false, err
	}

	key, ok := id.(*whisper.PrivateKey)
	if !ok {
		return nil, false, errors.New("the private key isn't available")
	}

	plain, err = f.Decrypt(key)

	return plain, f.Signed, err
}

func (a *App) migrateVault(
	ctx context.Context, dryRun bool, finder *identityFinder, path string, oldConfig []byte,
) error {
	conf, err := vault.ParseConfig(oldConfig)
	newConfig := []byte(nil)

	if errors.Is(err, vault.ErrOldConfig) {
		newConfig, err = legacy.ConvertConfig(oldConfig)
		if err != nil {
			return err
		}

		conf, err = vault.ParseConfig(newConfig)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}

	v := vault.New(conf, filepath.Dir(path), a.vaultOptions(ctx, finder, vaultCounter{}))

	files, err := v.EncryptedFiles()
	if err != nil {
		return err
	}

	migrated, locked := 0, 0

	var errs []error

	for _, file := range files {
		err := a.migrateVaultFile(v, dryRun, finder, file)

		switch {
		case err == nil:
			migrated++
		case errors.Is(err, errSkipped):
		case errors.Is(err, whisper.ErrNotRecipient):
			locked++

			a.info("[skipped] %s: not a recipient", file)
		default:
			errs = append(errs, fmt.Errorf("failed to migrate %s: %w", file, err))
		}
	}

	// Without access to any file, leave all of it to someone else.
	if newConfig != nil && (migrated > 0 || locked+len(errs) == 0) {
		if dryRun {
			a.info("[would migrate] %s:\n%s", path, newConfig)
		} else {
			err = fileutil.WriteBytes(path, 0o644, newConfig)
			if err != nil {
				return errors.Join(append(errs, err)...)
			}

			a.info("[migrated] %s", path)
		}
	}

	if migrated > 0 && os.Getenv(envSalt) == "" {
		a.info("Warning: no salt is set, short secrets can be guessed from their hashes in the digest files.")
	}

	if locked > 0 {
		errs = append(errs, &hintError{
			fmt.Errorf("the number of files that are still in the old format: %d, %w", locked, whisper.ErrNotRecipient),
			"Someone who can decrypt them must run whisper migrate again.",
		})
	}

	return errors.Join(errs...)
}

var errSkipped = errors.New("skipped")

func (a *App) migrateVaultFile(v *vault.Vault, dryRun bool, finder *identityFinder, file string) error {
	data, err := os.ReadFile(v.EncryptedPath(file))
	if err != nil {
		return fmt.Errorf("failed to read the encrypted file: %w", err)
	}

	if !legacy.IsOld(data) {
		return errSkipped
	}

	if !v.Covers(file) {
		a.info("[skipped] %s: the config doesn't cover it", file)
		return errSkipped
	}

	plain, _, err := decryptLegacy(finder, data)
	if err != nil {
		return err
	}

	if dryRun {
		a.info("[would migrate] %s", file)
		return nil
	}

	err = v.Put(file, plain)
	if err != nil {
		return err
	}

	a.info("[migrated] %s", file)

	return nil
}
