// Package whisper encrypts data for SSH public keys.
//
// The data is compressed, encrypted in chunks, and can be signed.
// Every change to an encrypted file is detected when it's decrypted.
// The file format is described in docs/format.md.
package whisper
