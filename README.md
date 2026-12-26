# Whisper

Encrypt files for people by their SSH or GitHub keys.

- Uses the SSH keys that people already have. With GitHub you only need to know their user name.
- Supports [Ed25519](https://en.wikipedia.org/wiki/EdDSA#Ed25519), [ECDSA](https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm), and [RSA](<https://en.wikipedia.org/wiki/RSA_(cryptosystem)>) keys.
- Detects every change to an encrypted file, and optionally verifies who signed it.
- Manages the secrets of a team in a git repository.
- Has an agent that keeps your private keys unlocked, so you enter a passphrase once.
- Streams large files, and compresses them.

Upgrading from v0.13 or older? See the [migration guide](docs/migration.md).

## Installation

Download the binary from the [release page](https://github.com/ysmood/whisper/releases), or use Go:

```bash
go install github.com/ysmood/whisper@latest
```

Run `whisper completion --help` to enable the shell completion.

If you use an AI coding agent, `whisper skill` prints the [whisper-cli](skills/whisper-cli/SKILL.md) skill, which follows the [Agent Skills](https://agentskills.io) format. Tell the agent to run it, or install it. For example, for [Claude Code](https://claude.com/claude-code):

```bash
mkdir -p ~/.claude/skills/whisper-cli
whisper skill > ~/.claude/skills/whisper-cli/SKILL.md
```

## Encrypt and decrypt

```bash
# Encrypt for the GitHub user jack. It writes secret.txt.wsp .
whisper encrypt secret.txt --to @jack

# Jack decrypts it. The right private key is found automatically.
whisper decrypt secret.txt.wsp                  # prints to stdout
whisper decrypt secret.txt.wsp -o secret.txt    # writes a file

# Encrypt for several people. Each one of them can decrypt it.
whisper encrypt secret.txt --to @jack --to @tim --to ~/.ssh/id_ed25519.pub

# Pipes work too.
tar c folder | whisper encrypt --to @jack > folder.tar.wsp
whisper decrypt folder.tar.wsp | tar x

# Base64, such as to paste it into a chat. It's detected when you decrypt it.
echo 'hello' | whisper encrypt --to @jack --base64

# Show who can decrypt a file.
whisper inspect secret.txt.wsp
```

Include yourself with `--to` if you want to read the encrypted file later.

### Keys

Every option that takes a `KEY` accepts:

| Key | Meaning |
| --- | --- |
| `path/to/key.pub` | A public key file, or an `authorized_keys` file |
| `@jack` | All the SSH keys of the GitHub user jack |
| `@jack:ed25519` | Only the ones whose line contains `ed25519` |
| `@https://host/x.keys` | The keys at a URL, such as `@https://gitlab.com/jack.keys` |
| `@https://host/x.keys#ed25519` | Only the ones whose line contains `ed25519` |

```bash
whisper key show @jack      # the keys of jack
whisper key list            # your keys
whisper key refresh @jack   # remote keys are cached for 24 hours, fetch them now
```

To create a key, use `ssh-keygen` or `whisper key generate ~/.ssh/id_ed25519`.

With `--deterministic` the key is derived from its passphrase, so you can create the same key again on any device without a backup. The public key is public, so anyone can try to guess the passphrase. Use random characters or at least 5 random words. Whisper rejects the ones with obvious patterns, but it can't detect everything that is easy to guess.

## Sign and verify

Anyone can encrypt a file for you. To know who it's from, it must be signed:

```bash
whisper encrypt report.pdf --to @jack --sign @your-id
whisper decrypt report.pdf.wsp --from @your-id -o report.pdf
```

`--from` fails if the file isn't signed by that key. Without `--from` the signer isn't verified, and what `whisper inspect` shows is only a claim.

## Agent

```bash
whisper agent add ~/.ssh/id_ed25519   # enter the passphrase once
whisper agent status
whisper agent remove                  # forget all the keys
whisper agent stop
```

A private key never leaves the agent. The other commands send it work, such as to unlock the key of a file, and get the result back. The keys stay in memory until you remove them, or the agent stops.

Any program that runs as your user can ask the agent to decrypt or sign while a key is loaded, but it can't copy the key.

## Vault: the secrets of a team

A vault is a folder of encrypted files that you can commit to git. Create a `whisper.json` that says who can read what:

```json
{
  "$schema": "https://raw.githubusercontent.com/ysmood/whisper/main/vault_schema.json",
  "version": 2,
  "files": {
    "secrets/backend": ["@jack"],
    "secrets/db.txt": ["@tom"]
  }
}
```

```bash
whisper vault encrypt    # encrypt what is new or changed into ./vault
whisper vault decrypt    # decrypt what you can read to the original paths
whisper vault status     # show what is out of date, for CI the exit code is 5
whisper vault verify     # check that the digests match the encrypted files
```

Add the original files to `.gitignore`, and commit the `vault` folder. `encrypt` and `status` need no private key, `decrypt` and `verify` do.

All the options:

```jsonc
{
  "version": 2,
  "groups": {
    "$frontend": ["@mike", "@tim"],
    "$backend": ["$frontend", "@jack"] // a group can include other groups
  },
  "admins": ["@ci-robot"], // they can decrypt all the files
  "files": {
    "secrets/backend": ["$backend"], // the path can be a folder
    "secrets/frontend": ["$frontend", "@tom"],
    "secrets/frontend/mongo": ["@joy"] // joy is added to the members of the folder
  },
  "exclude": ["secrets/backend/tmp", "**/*.bak"], // ignore these files in the folders
  "outDir": "vault", // the default
  "lockFile": "vault/whisper.lock" // optional, see below
}
```

**Removing someone** only affects new versions of the files. They can still read the old ones in the git history, so change the secrets too. `whisper vault encrypt --prune` deletes the encrypted files that the config doesn't cover anymore.

### Digests and the salt

Each encrypted file has a `.digest` file next to it. It's how whisper knows what changed without decrypting anything. For a `.env`, JSON, TOML, or YAML file it also has a short hash of each value, so a diff shows which values changed:

```txt
DB_PASS=0cab3f4dfc77717f
PORT=10257252913febcf
# digest: hmac-sha256:76d12f389c9c8018972ed2d71e213216dbb733267b012c07abebeefb961074fd
```

In JSON, TOML, and YAML files, each value has a line with its path, such as `db.password=0cab3f4dfc77717f` or `users[0].token=10257252913febcf`.

**The names of the keys are visible**, only the values are hashed. Don't use a secret as a key, such as `{"my-secret-token": "jack"}`.

Short secrets can be guessed from their hashes. To prevent it, set the env var `WHISPER_SALT` to a secret value that everyone who encrypts uses:

```bash
WHISPER_SALT=my-secret-salt whisper vault encrypt
```

A digest is a separate file, so someone could change a secret without changing its digest, or the other way around. Before you trust the diff of the digests, such as in a pull request, run:

```bash
whisper vault verify
```

It decrypts the files that you can read in memory, and the exit code is 4 if a digest doesn't match.

- With a salt, a digest that matches was created by someone who knows the salt. Without one, anyone can create it.
- It can't detect that a file and its digest were both replaced by the ones of an older version, or of another file with the same recipients. The diff shows that they changed.

### Lock file

By default, when someone changes their GitHub keys, the next `vault encrypt` uses the new ones. If someone takes over a GitHub account, that includes their keys.

To review key changes first, set `lockFile` in the config. The keys are then recorded in that file, and only change when you run `whisper vault update-keys`.

## Environment variables

| Name | Meaning |
| --- | --- |
| `WHISPER_KEY_PATH` | The default of `--key`, the path of your private key |
| `WHISPER_KEY` | The content of a private key, such as for CI |
| `WHISPER_PASSPHRASE` | The passphrase of the private key |
| `WHISPER_DTM_KEY` | The passphrase of a deterministic key |
| `WHISPER_SALT` | The salt of the digests in a vault |
| `WHISPER_AGENT_ADDR` | The socket path of the agent, or the pipe name on Windows |

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Any other error |
| 2 | Wrong usage |
| 3 | You aren't a recipient |
| 4 | The file is corrupted, was tampered with, or isn't signed by the `--from` key, or `vault verify` found a digest that doesn't match |
| 5 | `vault status` or `vault verify` found something out of date |

When you decrypt a large file to stdout, the first part can be printed before whisper finds out that the file was cut short. Check the exit code, or use `-o`, which never leaves a partial file.

## Library

```go
import whisper "github.com/ysmood/whisper/lib"
```

See the [package doc](https://pkg.go.dev/github.com/ysmood/whisper/lib). The vault is in [lib/vault](https://pkg.go.dev/github.com/ysmood/whisper/lib/vault), and the agent is in [lib/agent](https://pkg.go.dev/github.com/ysmood/whisper/lib/agent). The file format is described in [docs/format.md](docs/format.md).
