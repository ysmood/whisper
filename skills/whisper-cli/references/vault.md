# Vault reference (`whisper.json`)

A vault is a folder of encrypted files, and a `whisper.json` that says who can read what.

```jsonc
{
  "$schema": "https://raw.githubusercontent.com/ysmood/whisper/main/vault_schema.json",
  "version": 2,
  "groups": {
    "$frontend": ["@mike", "@tim"],
    "$backend": ["$frontend", "@jack"]
  },
  "admins": ["@ci-robot"],
  "files": {
    "secrets/backend": ["$backend"],
    "secrets/frontend": ["$frontend", "@tom"],
    "secrets/frontend/mongo": ["@joy"]
  },
  "exclude": ["secrets/backend/tmp", "**/*.bak"]
}
```

The real file must be plain JSON without comments.

## Fields

| Field | Meaning |
| --- | --- |
| `version` | Required, must be `2`. |
| `files` | Required. The key is the path of a file or a folder, and the value is who can decrypt it. |
| `groups` | Named lists of members. A name starts with `$`, and a group can include other groups. |
| `admins` | Members who can decrypt all the files. |
| `exclude` | Glob patterns of the files to ignore in folders. A pattern that matches a folder ignores everything in it, and `**` matches any number of folders. A pattern without `/` only matches at the top, so use `**/*.bak` for any depth. |
| `outDir` | The folder of the encrypted files, the default is `vault`. |
| `lockFile` | Optional. The path of a file that records the keys of GitHub users and URLs. |

- All the paths are relative to `whisper.json`, use `/`, and can't leave its folder.
- A member is a group, or a key such as `@jack`, `@jack:ed25519`, `@https://host/x.keys`, or the path of a public key file.
- If several entries cover a file, all of their members can decrypt it. In the example mike, tim, tom, and joy can read `secrets/frontend/mongo`.
- An unknown field is an error.
- A file that is listed by its own path is never excluded.

## Commands

All of them take `--config PATH`. The default is `./whisper.json`.

### `whisper vault encrypt`

- Encrypts the files that are new, or whose content or recipients changed. It needs no private key.
- Files that don't exist locally are skipped, because people usually only have the ones they can read.
- `--prune` deletes the encrypted files that the config doesn't cover. Without it they are only reported. Ask the user before you use it.

### `whisper vault decrypt`

- Writes each file to its original path. The ones for other people are skipped.
- If local files are different, it lists them and asks. Without a terminal it fails and writes nothing. `--force` overwrites them, so check with the user that they have no changes that aren't encrypted yet.

### `whisper vault status`

The exit code is 5 if anything is out of date. Use `--json` to parse it. It needs no private key.

| State | Meaning |
| --- | --- |
| `new` | Not encrypted yet |
| `changed` | The content or the recipients changed, run `whisper vault encrypt` |
| `outdated` | The recipients changed, but the original file isn't here. Someone who has it must run `whisper vault encrypt`, or run `whisper vault decrypt` first |
| `unlisted` | Encrypted, but the config doesn't cover it anymore |

### `whisper vault verify`

Checks that each `.digest` matches its `.wsp`. Run it before you rely on the diff of the digests, such as to review a pull request. It needs a private key, decrypts in memory, and doesn't use or change the local files. Use `--json` to parse the result. It was added in v0.15.0.

| State | Meaning |
| --- | --- |
| `verified` | The digest matches |
| `mismatch` | The file or its digest was changed without the other, or the file is corrupted. The exit code is 4. Don't trust the diff, and tell the user. Don't fix it by encrypting again before they know who changed it |
| `outdated`, `unlisted` | It can't be verified, because the config doesn't have the same recipients. The exit code is 5 |
| `skipped` | It's for others, so it wasn't verified. The exit code is still 0 if the other files are verified, or 3 if all of them are skipped |

To review a change of the vault:

```bash
whisper vault verify                          # stop if it fails
git diff main -- 'vault/*.digest'             # which values changed
```

Don't claim more than it proves:

- Without `WHISPER_SALT` anyone can create a digest that matches.
- It can't detect that a file and its digest were both replaced by an older version, or by another file with the same recipients.
- Tell the user which files were `skipped`.

### `whisper vault update-keys`

Fetches the remote keys again and rewrites the lock file. It fails if the config has no `lockFile`. Show the user the printed changes, because a new key means that someone else can read the secrets. Then run `whisper vault encrypt`.

## The lock file

Without `lockFile`, changes of the GitHub keys of a member are used by the next `vault encrypt`, at most 24 hours later. With it, the keys only change by `vault update-keys`, so the change is visible in a diff. Commit the lock file.

## Digest files

Each `.wsp` has a `.digest` next to it. Commit both. For a `.env` file it mirrors the lines, and each value is replaced by a short hash. For `.json`, `.toml`, `.yaml`, and `.yml` files it has a line for each value, such as `users[0].token=<hash>`. So `git diff` shows which values changed. Files that are invalid or larger than 1 MiB, and other types, only have the hash of the whole file.

The names of the keys are visible in the digest, only the values are hashed. If a file uses secrets as keys, such as `{"my-secret-token": "jack"}`, tell the user before you encrypt it.

Short secrets can be guessed from their hashes. Set the env var `WHISPER_SALT` to a secret to prevent it. Everyone who encrypts needs the same value. If the digests have a salt and `WHISPER_SALT` isn't set, the commands stop with an error. Don't work around it by deleting the digests, ask the user for the salt to be set.

## Add or remove someone

1. Edit `whisper.json`.
2. Run `whisper vault decrypt`, so that all the original files are here.
3. Run `whisper vault encrypt`, then `whisper vault status` to check that nothing is `outdated`.
4. Commit `whisper.json` and the vault folder.

Someone who was removed can still read the old versions in the git history. Tell the user to change the secrets too.

## Git

Commit `whisper.json`, the vault folder, and the lock file. Add the original files to `.gitignore`.
