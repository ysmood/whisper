package whisper_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/ysmood/got"
	whisper "github.com/ysmood/whisper/v2/lib"
)

var keyNames = []string{"ed25519", "p256", "p384", "p521", "rsa"}

func private(g got.G, name string) *whisper.PrivateKey {
	g.Helper()
	key, err := whisper.ParsePrivateKey(g.Read(filepath.Join("testdata", name)).Bytes(), "")
	g.E(err)
	return key
}

func public(g got.G, name string) whisper.PublicKey {
	g.Helper()
	keys, err := whisper.ParsePublicKeys(g.Read(filepath.Join("testdata", name+".pub")).Bytes())
	g.E(err)
	g.Len(keys, 1)
	return keys[0]
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func TestRoundTrip(t *testing.T) {
	const chunk = 64 * 1024

	data := randomBytes(3 * chunk)

	for _, name := range keyNames {
		t.Run(name, func(t *testing.T) {
			g := got.T(t)

			key, other := private(g, name), private(g, "ed25519")
			to := []whisper.PublicKey{public(g, name), public(g, "ed25519")}

			for _, size := range []int{0, 1, chunk - 1, chunk, chunk + 1, 2 * chunk, 3 * chunk} {
				for _, signer := range []whisper.Identity{nil, key} {
					for _, noCompress := range []bool{true, false} {
						encrypted, err := whisper.EncryptBytes(data[:size], whisper.EncryptOptions{
							To: to, Signer: signer, NoCompress: noCompress,
						})
						g.E(err)

						from := []whisper.PublicKey{}
						if signer != nil {
							from = append(from, public(g, "p256"), key.PublicKey())
						}

						for _, id := range []whisper.Identity{key, other} {
							decrypted, err := whisper.DecryptBytes(encrypted, whisper.DecryptOptions{Identity: id, From: from})
							g.E(err)
							g.Desc("size %d", size).True(bytes.Equal(decrypted, data[:size]))
						}
					}
				}
			}
		})
	}
}

func TestStreaming(t *testing.T) {
	g := got.T(t)

	data := []byte(strings.Repeat("hello world ", 50000))
	buf := &bytes.Buffer{}

	w, err := whisper.Encrypt(buf, whisper.EncryptOptions{To: []whisper.PublicKey{public(g, "p256")}})
	g.E(err)
	g.E(io.Copy(w, iotest.HalfReader(bytes.NewReader(data))))
	g.E(w.Close())
	g.Lt(buf.Len(), len(data)/10)

	r, err := whisper.Decrypt(iotest.OneByteReader(buf), whisper.DecryptOptions{Identity: private(g, "p256")})
	g.E(err)
	defer func() { _ = r.Close() }()
	g.True(r.Header().Compressed)
	g.E(iotest.TestReader(r, data))
}

func TestReadError(t *testing.T) {
	g := got.T(t)

	broken := errors.New("broken")
	encrypted, err := whisper.EncryptBytes(randomBytes(200000), whisper.EncryptOptions{
		To: []whisper.PublicKey{public(g, "ed25519")},
	})
	g.E(err)

	// An IO error isn't reported as a corrupted file.
	for _, size := range []int{2, 5, 50, 1000, 100000} {
		src := io.MultiReader(bytes.NewReader(encrypted[:size]), iotest.ErrReader(broken))
		r, err := whisper.Decrypt(src, whisper.DecryptOptions{Identity: private(g, "ed25519")})
		if err == nil {
			_, err = io.ReadAll(r)
		}
		g.Desc("size %d", size).Is(err, broken)
	}
}

func TestTampering(t *testing.T) {
	g := got.T(t)

	data := []byte("pay 100 to bob\n")
	alice, bob := private(g, "p256"), private(g, "ed25519")

	for _, signer := range []whisper.Identity{nil, alice} {
		for _, noCompress := range []bool{true, false} {
			encrypted, err := whisper.EncryptBytes(data, whisper.EncryptOptions{
				To:     []whisper.PublicKey{public(g, "ed25519"), public(g, "p384")},
				Signer: signer, SignerLabel: "@alice", NoCompress: noCompress,
			})
			g.E(err)

			opts := whisper.DecryptOptions{Identity: bob}
			if signer != nil {
				opts.From = []whisper.PublicKey{alice.PublicKey()}
			}

			check := func(b []byte, msg string, i int) {
				g.Helper()
				out, err := whisper.DecryptBytes(b, opts)
				g.Desc("%s %d", msg, i).Err(err)
				g.Desc("%s %d", msg, i).Len(out, 0)
			}

			for i := range encrypted {
				for _, mask := range []byte{1, 0x80, 0xff} {
					b := bytes.Clone(encrypted)
					b[i] ^= mask
					check(b, "flip", i)
				}
				check(encrypted[:i], "cut", i)
			}

			check(append(bytes.Clone(encrypted), 0), "append", 0)
			check(append(bytes.Clone(encrypted), encrypted...), "concat", 0)
		}
	}
}

func TestChunkOrder(t *testing.T) {
	g := got.T(t)

	const size = 64*1024 + 16

	data := randomBytes(3 * 64 * 1024)
	encrypted, err := whisper.EncryptBytes(data, whisper.EncryptOptions{
		To: []whisper.PublicKey{public(g, "ed25519")}, NoCompress: true,
	})
	g.E(err)

	start := len(encrypted) - 3*size
	head := encrypted[:start]
	chunk := func(i int) []byte { return encrypted[start+i*size : start+(i+1)*size] }

	for name, parts := range map[string][][]byte{
		"swap":        {head, chunk(1), chunk(0), chunk(2)},
		"drop last":   {head, chunk(0), chunk(1)},
		"drop middle": {head, chunk(0), chunk(2)},
		"drop all":    {head},
		"repeat":      {head, chunk(0), chunk(0), chunk(1), chunk(2)},
		"repeat last": {head, chunk(0), chunk(1), chunk(2), chunk(2)},
	} {
		out, err := whisper.DecryptBytes(bytes.Join(parts, nil), whisper.DecryptOptions{Identity: private(g, "ed25519")})
		g.Desc("%s", name).Is(err, whisper.ErrCorrupted)

		// What is returned before the error is still authentic.
		g.Desc("%s", name).True(bytes.HasPrefix(data, out))
		g.Desc("%s", name).Lt(len(out), len(data))
	}
}

func TestSignature(t *testing.T) {
	g := got.T(t)

	alice, bob := private(g, "ed25519"), private(g, "p256")
	fromAlice := whisper.DecryptOptions{Identity: bob, From: []whisper.PublicKey{alice.PublicKey()}}
	to := []whisper.PublicKey{bob.PublicKey()}

	// The file isn't signed.
	b, err := whisper.EncryptBytes([]byte("hi"), whisper.EncryptOptions{To: to})
	g.E(err)
	out, err := whisper.DecryptBytes(b, fromAlice)
	g.Is(err, whisper.ErrSignature)
	g.Len(out, 0)

	// Someone else claims to be alice.
	b, err = whisper.EncryptBytes([]byte("hi"), whisper.EncryptOptions{To: to, Signer: bob, SignerLabel: "@alice"})
	g.E(err)
	_, err = whisper.DecryptBytes(b, fromAlice)
	g.Is(err, whisper.ErrSignature)

	// The signature is optional to check.
	out, err = whisper.DecryptBytes(b, whisper.DecryptOptions{Identity: bob})
	g.E(err)
	g.Eq(string(out), "hi")

	// Someone claims the ID of alice in the header, but signs with another key.
	b, err = whisper.EncryptBytes([]byte("hi"), whisper.EncryptOptions{To: to, Signer: impostor{bob, private(g, "ed25519_2")}})
	g.E(err)
	_, err = whisper.DecryptBytes(b, whisper.DecryptOptions{Identity: bob, From: []whisper.PublicKey{bob.PublicKey()}})
	g.Is(err, whisper.ErrSignature)

	// A key never signs anything else.
	for _, msg := range []string{"", "whisper/v2/sign\x00", strings.Repeat("a", 89), "whisper/v2/sign\x00" + strings.Repeat("a", 74)} {
		_, err = alice.Sign([]byte(msg))
		g.Err(err)
	}
}

// It claims to be the Identity but signs with another key of the same signature size.
type impostor struct {
	whisper.Identity
	signer whisper.Identity
}

func (i impostor) Sign(message []byte) ([]byte, error) { return i.signer.Sign(message) }

func TestRecipients(t *testing.T) {
	g := got.T(t)

	_, err := whisper.EncryptBytes(nil, whisper.EncryptOptions{})
	g.Is(err, whisper.ErrNoRecipients)

	key := public(g, "ed25519")
	key.Label = "@jack"
	b, err := whisper.EncryptBytes([]byte("hi"), whisper.EncryptOptions{
		To: []whisper.PublicKey{key, public(g, "ed25519"), public(g, "rsa")},
	})
	g.E(err)

	h, err := whisper.ReadHeader(bytes.NewReader(b))
	g.E(err)
	g.Len(h.Recipients, 2)
	g.Eq(h.Recipients[0].Label, "@jack")
	g.Eq(h.Recipients[1].Label, "")
	g.Nil(h.Signer)
	g.True(h.IsRecipient(public(g, "rsa")))
	g.False(h.IsRecipient(public(g, "p256")))

	_, err = whisper.DecryptBytes(b, whisper.DecryptOptions{Identity: private(g, "p256")})
	g.Is(err, whisper.ErrNotRecipient)

	_, err = whisper.DecryptBytes(b, whisper.DecryptOptions{})
	g.Err(err)

	// The labels can't inject escape codes.
	for _, label := range []string{"\x1b[2J", "a\nb", "a\u202eb", "\xff", strings.Repeat("a", 1025)} {
		key.Label = label
		_, err = whisper.EncryptBytes(nil, whisper.EncryptOptions{To: []whisper.PublicKey{key}})
		g.Desc("%q", label).Err(err)
	}
}

func TestNotWhisperFile(t *testing.T) {
	g := got.T(t)

	for _, s := range []string{"", "w", "wsp", "wsp\x03", "hello world"} {
		_, err := whisper.ReadHeader(strings.NewReader(s))
		g.Desc("%q", s).Is(err, whisper.ErrNotWhisperFile)
	}

	_, err := whisper.ReadHeader(strings.NewReader("\x0a\x00"))
	var old *whisper.OldFormatError
	g.True(errors.As(err, &old))
	g.Eq(old.Format, byte(10))

	// The header length is checked before the memory is allocated.
	_, err = whisper.ReadHeader(strings.NewReader("wsp\x02\xff\xff\xff"))
	g.Is(err, whisper.ErrCorrupted)
}

var update = flag.Bool("update-vectors", false, "create the files in testdata/vectors again")

// The vectors make sure that the files created today can always be decrypted.
func TestVectors(t *testing.T) {
	g := got.T(t)

	to := []whisper.PublicKey{}
	for _, name := range keyNames {
		key := public(g, name)
		key.Label = "@" + name
		to = append(to, key)
	}

	text := []byte("hello from v2\n")
	long := bytes.Repeat([]byte("0123456789abcdef"), 5000)

	for name, v := range map[string]struct {
		data       []byte
		signer     string
		noCompress bool
	}{
		"plain":       {text, "", true},
		"compressed":  {text, "", false},
		"chunks":      {long, "", true},
		"empty":       {nil, "", true},
		"sign_ed":     {text, "ed25519", false},
		"sign_p256":   {text, "p256", false},
		"sign_p384":   {text, "p384", false},
		"sign_p521":   {text, "p521", false},
		"sign_rsa":    {text, "rsa", false},
		"sign_chunks": {long, "ed25519", true},
	} {
		path := filepath.Join("testdata", "vectors", name+".wsp")
		opts := whisper.EncryptOptions{To: to, NoCompress: v.noCompress}
		from := []whisper.PublicKey{}

		if v.signer != "" {
			opts.Signer, opts.SignerLabel = private(g, v.signer), "@"+v.signer
			from = append(from, public(g, v.signer))
		}

		if *update {
			b, err := whisper.EncryptBytes(v.data, opts)
			g.E(err)
			g.E(os.MkdirAll(filepath.Dir(path), 0o755))
			g.E(os.WriteFile(path, b, 0o644))
		}

		for _, key := range keyNames {
			out, err := whisper.DecryptBytes(g.Read(path).Bytes(), whisper.DecryptOptions{Identity: private(g, key), From: from})
			g.Desc("%s %s", name, key).E(err)
			g.Desc("%s %s", name, key).True(bytes.Equal(out, v.data))
		}
	}
}

func FuzzReadHeader(f *testing.F) {
	g := got.T(f)

	for _, name := range []string{"plain", "sign_rsa", "empty"} {
		f.Add(g.Read(filepath.Join("testdata", "vectors", name+".wsp")).Bytes())
	}

	f.Fuzz(func(t *testing.T, b []byte) {
		h, err := whisper.ReadHeader(bytes.NewReader(b))
		if err != nil {
			return
		}

		// A header that is accepted is encoded the same way.
		if !bytes.HasPrefix(b, h.Bytes()) {
			t.Fatal("the header changed")
		}
	})
}

func FuzzDecrypt(f *testing.F) {
	g := got.T(f)
	id := private(g, "ed25519")

	for _, name := range []string{"plain", "compressed", "sign_ed"} {
		f.Add(g.Read(filepath.Join("testdata", "vectors", name+".wsp")).Bytes())
	}

	f.Fuzz(func(_ *testing.T, b []byte) {
		_, _ = whisper.DecryptBytes(b, whisper.DecryptOptions{Identity: id})
	})
}
