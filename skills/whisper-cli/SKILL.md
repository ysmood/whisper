---
name: whisper-cli
description: Encrypt, decrypt, sign, and verify files and secrets with the `whisper` CLI (github.com/ysmood/whisper), using existing SSH keys or GitHub users' public keys, including managing a team's encrypted secrets folder with whisper.json. Use when a task mentions whisper encryption, `.wsp` files, `whisper.json`, or sharing secrets encrypted to SSH or GitHub keys. Not for OpenAI Whisper speech-to-text.
---

# whisper CLI

`whisper` encrypts files for people by their SSH keys: local ones, or the ones GitHub publishes at `https://github.com/<id>.keys`. It supports Ed25519, ECDSA, and RSA. Encrypted files use the `.wsp` extension.

This skill is for **v0.14 and later**. Check it first:

```bash
whisper version    # must be v0.14.0 or later
```

If it's missing, or is older (it has no `version` command), run `go install github.com/ysmood/whisper@latest`, or download it from https://github.com/ysmood/whisper/releases. Older versions can't read the new files, so ask the user before you upgrade a shared setup.

## Common tasks

```bash
# Encrypt. It writes secret.txt.wsp next to the input.
whisper encrypt secret.txt --to @jack --to @tim --to ~/.ssh/id_ed25519.pub

# Decrypt. It prints to stdout unless -o is set.
whisper decrypt secret.txt.wsp -o secret.txt

# Pipes
tar c folder | whisper encrypt --to @jack > folder.tar.wsp
whisper decrypt folder.tar.wsp | tar x

# Text output, such as for YAML or chat. Decrypt detects it.
whisper encrypt secret.txt --to @jack --base64 -o secret.b64

# Who can decrypt it
whisper inspect secret.txt.wsp --json
```

- The sender can't read the file afterwards unless they are one of the `--to`.
- Existing output files are never overwritten without `--force`.
- `whisper <command> --help` lists all the flags.

## Keys

| Value | Meaning |
| --- | --- |
| `path/to/key.pub` | A public key or `authorized_keys` file, all the keys in it are used |
| `@jack` | All the SSH keys of the GitHub user `jack` |
| `@jack:ed25519` | Only the ones whose line contains `ed25519` |
| `@https://host/x.keys` | The keys at an https URL |
| `@https://host/x.keys#ed25519` | Only the ones whose line contains `ed25519` |

A name without `@` is a path. Use `whisper key show @jack` to check the keys before you encrypt something important. Remote keys are cached for 24 hours, `whisper key refresh @jack` fetches them now.

The private key is found automatically, in this order: `--key` or `WHISPER_KEY_PATH` (then no other key is tried), `WHISPER_DTM_KEY`, `WHISPER_KEY`, the agent, `~/.ssh`.

## Signing

```bash
whisper encrypt report.pdf --to @jack --sign @sender-id
whisper decrypt report.pdf.wsp --from @sender-id -o report.pdf
```

**Only `--from` proves who sent a file.** Without it, anyone could have created the file. What `inspect` shows as the signer is only a claim. If `--from` fails with exit code 4, don't use the file, and tell the user.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Any other error |
| 2 | Wrong usage |
| 3 | Not a recipient |
| 4 | Corrupted, tampered with, not signed by the `--from` key, or `vault verify` found a mismatch |
| 5 | `vault status` or `vault verify` found something out of date |

stdout only has data, all the messages go to stderr. When you decrypt to stdout, check the exit code before you use the output, because a file that was cut short prints its first part before the error. With `-o` there is never a partial file.

## Non-interactive use (agents, scripts, CI)

A passphrase prompt needs a terminal. Without one, the command fails with `the private key needs a passphrase`. Choose one:

- **The agent**, if a person is available. Ask the user to run `whisper agent add ~/.ssh/<key>` in their own terminal. Later commands need no passphrase until the key is removed or the agent stops.
- **`WHISPER_PASSPHRASE`**, if it's already set in the environment, such as by a CI secret.
- **`WHISPER_KEY`** with the content of a private key from a CI secret, usually a dedicated key without a passphrase.

Never ask the user to paste a passphrase or a private key into the conversation, and never put one on a command line. Don't print decrypted secrets unless the user asked to see them. Prefer `-o`.

`whisper key generate` also asks for a passphrase. Without a terminal use `--no-passphrase`, or ask the user to run it.

## Team secrets (`whisper.json`)

```bash
whisper vault status              # what is out of date
whisper vault encrypt             # encrypt what is new or changed
whisper vault decrypt             # decrypt what you can read to the original paths
whisper vault verify              # check that the digests match the encrypted files
```

Before you write or edit a `whisper.json`, read the vault reference. It's in [references/vault.md](references/vault.md), or at the end of this document if `whisper skill` printed it.

## Files from v0.13 or older

If a command says `created by whisper v0.13 or older` or `it's from whisper v0.13 or older`, the files must be converted by `whisper migrate`. It replaces them, so ask the user first, and show them the output of `whisper migrate --dry-run`. See https://github.com/ysmood/whisper/blob/main/docs/migration.md .

## Troubleshooting

| Message contains | Cause and fix |
| --- | --- |
| `not a recipient` | None of the user's keys can decrypt it. Compare `whisper inspect <file>` with `whisper key list`. The sender must encrypt it again for the right key. |
| `the file already exists` | Use another `-o`, or `--force` if the user wants to replace it. |
| `no such file or directory` for a user name | The `@` is missing, use `@jack`. |
| `returned 404 Not Found` for an `@id` | The GitHub user doesn't exist. |
| `has no usable SSH key` | The GitHub user has no SSH key, or only unsupported ones such as `sk-` hardware keys. |
| `can't sign as` | The private key of `--sign` isn't on this machine. |
| `started by another version of whisper` | Run `whisper agent stop`, and ask the user to add the keys again. |
| `the agent stopped right after it started` | Run `whisper agent serve` to see why. |
| `the agent address is too long` | Set `WHISPER_AGENT_ADDR` to a shorter path. |
