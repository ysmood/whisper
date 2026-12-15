# Migrate from v1 to v2

v2 has a new file format and new commands. v1 can't read v2 files, so everyone in a team has to upgrade together.

v1 doesn't detect if someone changed an encrypted file, and `whisper -s` accepts files that aren't signed at all. Don't rely on it to prove who sent a file.

## Convert the files

Commit or back up your files first, because they are replaced.

```bash
go install github.com/ysmood/whisper/v2@latest

whisper migrate --dry-run             # show what would change
whisper migrate                       # convert ./whisper.json and its files
whisper migrate old.wsp --to @jack    # convert a single file
```

- The files are decrypted in memory, so no plaintext is written to the disk.
- Files that you can't decrypt are left alone, and the exit code is 3. Someone who can decrypt them runs the same command again.
- A single file needs `--to`, because a v1 file doesn't have the full keys of its recipients.
- The signature of a v1 file can't be kept. Use `--sign` to sign the new file by yourself.
- Whisper can't know if a v1 file was tampered with. Only migrate files from a source that you trust, such as your own git repository.
- It reads the files of v0.12.0 and later. For an older file, the error says which release can decrypt it.

## What changes in whisper.json

`whisper migrate` does this for you:

| v1 | v2 |
| --- | --- |
| | `"version": 2` is required |
| `excludeFiles`, a list of path prefixes | `exclude`, a list of glob patterns. `secrets/a` becomes `secrets/a*` |
| Without `outDir` the encrypted files are next to the original ones | The default is `./vault`. To keep the old behavior it sets `"outDir": "."` |
| Unknown fields are ignored | Unknown fields are errors |
| `batch_schema.json` | `vault_schema.json` |

## What changes in the behavior

- `@jack` means all the SSH keys of jack, not only the first one.
- Files are compressed by default.
- Existing files aren't overwritten without `--force`. `vault decrypt` asks first.
- `vault decrypt` continues after a file that you can't read.
- A deterministic key needs a passphrase with at least 16 characters and no obvious patterns. The same passphrase still gives the same key. If yours is rejected, `whisper migrate` can still use it, then switch to a new key.

## Commands

| v1 | v2 |
| --- | --- |
| `whisper -e KEY file > file.wsp` | `whisper encrypt file --to KEY` |
| `whisper file.wsp` | `whisper decrypt file.wsp` |
| `whisper -s KEY -e KEY2 file` | `whisper encrypt file --sign KEY --to KEY2` |
| `whisper -s KEY file.wsp` | `whisper decrypt file.wsp --from KEY` |
| `whisper -m file.wsp` | `whisper inspect file.wsp` |
| `whisper -be whisper.json` | `whisper vault encrypt` |
| `whisper -bd whisper.json` | `whisper vault decrypt` |
| `whisper -gen-key path` | `whisper key generate path` |
| `whisper -add path` | `whisper agent add path` |
| `whisper -agent` | `whisper agent start` |
| `whisper -clear-cache` | `whisper key refresh` and `whisper agent remove` |
| `-p`, `-o`, `-b` | `--key`, `--output`, `--base64` |
| `-c LEVEL` | Not needed. Use `--no-compress` to turn it off |
| `-i file` | The file argument, it can also be an https URL |

## Library

The import path is `github.com/ysmood/whisper/v2/lib`. `Config` is replaced by `EncryptOptions` and `DecryptOptions`, and the agent moved to `lib/agent`.
