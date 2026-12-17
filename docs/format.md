# Whisper file format 11

Status: stable, and reviewed by the maintainer.

The formats up to 10 are from whisper v0.13 and older, and have a different structure. Format 11 is used since v0.14.

A whisper file (`.wsp`) holds data encrypted for one or more SSH public keys. It is compressed by default and can be signed.

## Overview

```
file    = magic | header length | header | header MAC | payload
payload = chunk 0 | chunk 1 | ... | last chunk
```

1. A random **file key** is created for each file.
2. The file key is encrypted ("wrapped") once for every recipient and stored in the header.
3. The header MAC and the payload are protected by keys derived from the file key.
4. The data is encrypted in 64 KiB chunks, so large files can be streamed. Each chunk is checked before its data is released.

## Guarantees

| Situation | Guarantee |
| --- | --- |
| Someone without a recipient's private key has the file | They can't read the data. They can see the recipients, the claimed signer, and the data size (after compression) |
| Someone without a recipient's private key changes the file | Decryption fails. They can still replace the whole file with a new one, which only a signature detects |
| The file is signed, and the reader checks the signer | The data, its order, its length, and the recipient list are what the signer created |
| The file is **not** signed | Nothing is known about who created it. Any recipient can also change it for the others |

Not covered:

- **The file name.** Renaming or swapping two valid files isn't detected.
- **Freshness.** An old file can be sent again.
- **Past files.** Someone who gets a recipient's private key can read every file encrypted for it.

## Conventions

- Integers are unsigned and big-endian. `u8`, `u16`, `u24`, and `u64` are 1, 2, 3, and 8 bytes.
- `|` is concatenation, and `""` is empty.
- `"text"` in a formula is ASCII without a terminator. `0x00` is one zero byte.
- `ssh(key)` is a public key in the SSH wire format, the part that is base64-encoded in a `.pub` file.
- **Must reject** means: return an error and release no more data.

## Header

| Field | Size | Value |
| --- | --- | --- |
| magic | 4 | `77 73 70 0b` (`wsp` and the version of the format, 11) |
| header length | u24 | Size of the header below, at most 1,048,576 |
| flags | u8 | Bit 0: compressed. Bit 1: signed. The others must be 0 |
| signer | | Only if signed, see below |
| recipient count | u16 | At least 1 |
| recipients | | One entry per recipient |

The header MAC (32 bytes) follows the header.

### Signer

| Field | Size | Value |
| --- | --- | --- |
| key type | u8 | See [Key types](#key-types) |
| key ID | 8 | See [Key ID](#key-id) |
| label | u16 + n | See [Labels](#labels) |
| signature size | u16 | 1 to 2048 |

The signature size is stored so that a reader who doesn't have the signer's key can still split the chunks.

### Recipient

| Field | Size | Value |
| --- | --- | --- |
| key type | u8 | See [Key types](#key-types) |
| key ID | 8 | See [Key ID](#key-id) |
| label | u16 + n | See [Labels](#labels) |
| wrapped file key | u16 + n | See [Wrapping the file key](#wrapping-the-file-key) |

A writer must not list the same key twice.

### Key types

| Type | Key | Wrapped size | Signature size |
| --- | --- | --- | --- |
| 1 | Ed25519 | 80 | 64 |
| 2 | ECDSA P-256 | 113 | 64 |
| 3 | ECDSA P-384 | 145 | 96 |
| 4 | ECDSA P-521 | 181 | 132 |
| 5 | RSA, 2048 bits or more | Same as the modulus | Same as the modulus |

A reader skips recipients with an unknown type, so new types can be added without breaking older readers.

### Key ID

The first 8 bytes of `SHA-256(ssh(key))`. This is the start of the fingerprint shown by `ssh-keygen -lf`.

It is only a hint for finding the right entry. Two keys can share an ID, so a reader tries every entry that matches.

### Labels

A label says where a key came from, such as `@jack` or `@https://host/x.keys`. It is empty for a local file, so local paths are never leaked.

- It must be valid UTF-8, at most 1024 bytes, without control characters (Unicode Cc), format characters (Cf), and line separators (U+2028, U+2029). A reader must reject other labels, since they could inject terminal escape codes into `whisper inspect` or make a label look like another one.
- A label is only a claim by whoever created the file. Never use it to decide who signed a file.

## Keys

The file key is 32 bytes from a secure random source, never reused.

```
header key  = HKDF-SHA256(secret = file key, salt = "", info = "whisper/v11/header",  length = 32)
payload key = HKDF-SHA256(secret = file key, salt = "", info = "whisper/v11/payload", length = 32)
```

### Wrapping the file key

Every key type uses this context, which ties the wrapped key to one exact public key:

```
wrap info = "whisper/v11/wrap" | 0x00 | ssh(recipient key)
```

**Types 1 to 4** use HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)) in base mode, with one message and no additional data:

| Type | KEM |
| --- | --- |
| 1 | DHKEM(X25519, HKDF-SHA256) |
| 2 | DHKEM(P-256, HKDF-SHA256) |
| 3 | DHKEM(P-384, HKDF-SHA384) |
| 4 | DHKEM(P-521, HKDF-SHA512) |

The KDF is HKDF-SHA256 and the AEAD is AES-256-GCM for all of them. The HPKE `info` is the wrap info. The wrapped key is `enc | ciphertext`.

Ed25519 keys are converted to X25519:

- **Public:** the Montgomery u-coordinate of the Ed25519 point.
- **Private:** the first 32 bytes of `SHA-512(seed)`.

**Type 5** uses RSA-OAEP with SHA-256, MGF1 with SHA-256, and the wrap info as the label.

### Header MAC

```
header MAC = HMAC-SHA256(header key, magic | header length | header)
```

## Payload

If the compressed flag is set, the data is first compressed with zstd, as one stream with a window of at most 8 MiB. Below, "data" means the result of that step.

A writer should compress by default, at the default zstd level. The level isn't stored, because a reader doesn't need it. A reader must reject a window larger than 8 MiB, to limit memory use.

Compression makes the file size depend on the content, not just its length. If an attacker can choose part of the data and see the size of many resulting files, they may be able to guess the rest. A writer should offer a way to turn compression off for that case.

The data is split into chunks of 65,536 bytes. The last chunk holds the rest:

- It can be shorter, or exactly full.
- It is empty only if all the data is empty. In that case it is the only chunk.

```
chunk = AES-256-GCM(
  key   = payload key,
  nonce = 0x00 0x00 0x00 | chunk index as u64 | last,
  plaintext = signature | chunk data,
  additional data = "")
```

- `last` is `0x01` for the last chunk and `0x00` for the others.
- The chunk index starts at 0.
- `signature` is only there if the signed flag is set.

Every chunk except the last is exactly `signature size + 65,536 + 16` bytes, so chunks need no length field.

### Signature

```
message = "whisper/v11/sign" | 0x00
        | SHA-256(magic | header length | header | header MAC)
        | chunk index as u64 | last
        | SHA-256(chunk data)
```

The message is always 90 bytes.

| Key | Signature |
| --- | --- |
| Ed25519 | Ed25519 of the message |
| ECDSA | ECDSA of `SHA-256(message)`, stored as `r \| s`, each padded to the curve size |
| RSA | RSA-PSS of `SHA-256(message)`, MGF1 with SHA-256, 32-byte salt |

An agent that signs for a client must take the message, check its prefix and length, and compute the hash itself. If it signed any hash it was given, a client could use it to sign in to an SSH server.

## Decrypting

A reader must do this in order:

1. Check the magic. If the first byte is `0x04` to `0x0a`, say that it's from whisper v0.13 or older and suggest `whisper migrate`.
2. Read the header length and check the limit **before** allocating memory.
3. Parse the header. Reject unknown flags, a recipient count of 0, invalid labels, an invalid signature size, and leftover bytes.
4. Find the entries with the key type and ID of the private key. If there are none, return "not a recipient".
5. Unwrap the file key and check the header MAC in constant time. If that fails, try the next matching entry. If all fail, return "corrupted".
6. If the caller expects a signer, check that the file is signed, and that the key type, key ID, and signature size match that key. Otherwise return "signature mismatch".
7. For each chunk: decrypt it, verify its signature if a signer is expected, and only then release the data. Reject an empty last chunk unless it is the only one.
8. The file must end right after the last chunk.

If no signer is expected, a signed file can still be decrypted, but the caller must be told that the signer wasn't verified.

**A streaming reader can release valid chunks before it finds a problem in a later one**, for example when the file was cut short. What it released is authentic but incomplete. Callers must check for an error at the end, and the CLI only renames its temp file into place on success.

## Base64

A file can also be encoded as standard base64 with padding. Line breaks are ignored. It always starts with `d3NwC`, which is how a reader detects it.

## Size

The total overhead for an unsigned file with one chunk, one recipient, and no label, not counting the effect of compression:

| Recipient key | Overhead | Each extra recipient |
| --- | --- | --- |
| Ed25519 | 151 | 93 |
| ECDSA P-256 | 184 | 126 |
| ECDSA P-384 | 216 | 158 |
| ECDSA P-521 | 252 | 194 |
| RSA 2048 | 327 | 269 |
| RSA 4096 | 583 | 525 |

Every chunk after the first adds 16 bytes. Signing adds 13 bytes, the label, and one signature per chunk.

## Why it's designed this way

- **Signing inside the encryption, covering the header:** a signature on the outside can be removed or replaced by anyone. One that doesn't cover the recipients lets a recipient forward the file to someone else as if the signer had sent it to them.
- **A signature per chunk:** one signature at the end is smaller, but a streaming reader would release data before checking it. The cost is one signature operation per 64 KiB, which is slow for large files signed with RSA.
- **A separate header MAC:** it detects a changed header before any data is processed. It also stops a sender from crafting one file that decrypts to different data for different recipients.
- **AES-GCM with counter nonces:** this is safe because every file has a new key, so a nonce is never used twice with the same key.
- **Using SSH keys for both signing and encryption:** this is the point of whisper, but it isn't what SSH keys were designed for. Every use has its own `whisper/v11/...` prefix, so a value made for one purpose can't be used for another. The review found this safe for Ed25519, ECDSA, and RSA keys, next to their normal use in SSH.
- **The full Ed25519 key in the HPKE `info`:** it's public, and it ties the wrapped key to one exact SSH key. The review found the conversion to X25519 safe with it.
- **What the signed message covers:** the header with its recipients, the position of the chunk, whether it's the last one, and its data. No essential field is missing for the [guarantees](#guarantees) above. The file name and the freshness are left out on purpose.
