package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ysmood/got"
	whisper "github.com/ysmood/whisper/v2/internal/v1"
)

func TestBatchGroups(t *testing.T) {
	g := got.T(t)

	batch := Batch{
		Groups: map[string]Group{
			"$a": {"a", "b"},
			"$b": {"c", "$a"},
			"$c": {"$b"},
		},
	}
	list, err := batch.GetMembers("$c")
	g.E(err)

	slices.Sort(list)

	g.Eq(list, []string{"a", "b", "c"})

	{
		batch := Batch{
			Groups: map[string]Group{
				"$a": {"$b"},
				"$b": {"$a"},
			},
		}

		_, err := batch.GetMembers("$a")
		g.Is(err, ErrCircularGroupReference)
	}
}

func TestBatchFiles(t *testing.T) {
	g := got.T(t)

	p := "tmp/hello.txt"

	g.WriteFile(filepath.FromSlash(p), "hello world!")

	batch := Batch{
		Files: map[string]Group{
			p: {"$c", "d"},
		},
		Groups: map[string]Group{
			"$a": {"a", "b"},
			"$b": {"c", "$a"},
			"$c": {"$b"},
		},
	}

	list, err := batch.ExpandFiles()
	g.E(err)

	g.Eq(list[filepath.FromSlash(p)], []string{"a", "b", "c", "d"})
}

func TestBatchDigestSalt(t *testing.T) {
	g := got.T(t)

	in := filepath.FromSlash("tmp/salt/pin.txt")
	out := filepath.FromSlash("tmp/salt/pin.txt.wsp")
	g.WriteFile(in, "1234")
	_ = os.Remove(out + WHISPER_DIGEST_EXT)

	conf := whisper.Config{}

	same := func(salt string) bool {
		same, err := (&Batch{salt: []byte(salt)}).same(conf, in, out)
		g.E(err)
		return same
	}

	g.False(same("a"))
	g.True(same("a"))
	g.False(same("b"))

	// Without a salt the digest stays a plain SHA-256, so existing digests remain valid.
	g.False(same(""))

	h := sha256.New()
	_, _ = h.Write([]byte{whisper.WireFormatVersion})
	g.E(json.NewEncoder(h).Encode(conf))
	_, _ = h.Write([]byte("1234"))
	g.Eq(g.Read(out+WHISPER_DIGEST_EXT).Bytes(), h.Sum(nil))
}

func TestEnvValuesDigest(t *testing.T) {
	g := got.T(t)

	salt := []byte("salt")
	h := func(s string) string { return saltedHash(salt, s) }

	digest := func(content string) string {
		out, ok := envValuesDigest(salt, []byte(content))
		g.True(ok)
		return string(out)
	}

	g.Eq(
		digest("# note\r\n\r\nA=1\r\nexport B = \"x\ny\\\"\" # c\nC='it\ns'\nD=\nE=1\n"),
		"# "+h("# note")+"\n\n"+
			"A="+h("A=1")+"\n"+
			"B="+h("B=\"x\ny\\\"\" # c")+"\n\n"+
			"C="+h("C='it\ns'")+"\n\n"+
			"D="+h("D=")+"\n"+
			"E="+h("E=1")+"\n",
	)

	// Only the changed line differs.
	a := strings.Split(digest("A=1\nB=2\nC=3"), "\n")
	b := strings.Split(digest("A=1\nB=x\nC=3"), "\n")
	g.Eq(a[0], b[0])
	g.Neq(a[1], b[1])
	g.Eq(a[2], b[2])

	// The hash is short.
	g.Len(h("A=1"), 16)
	g.Eq(digest("A=1"), "A=c048164d042e6e3b")

	// The value is not leaked, the salt and the key are part of the hash.
	g.False(strings.Contains(digest("A=secret"), "secret"))
	other, _ := envValuesDigest([]byte("other"), []byte("A=1"))
	g.Neq(string(other), digest("A=1"))
	g.Neq(strings.TrimPrefix(digest("A=1"), "A="), strings.TrimPrefix(digest("B=1"), "B="))

	for _, invalid := range []string{"no equal sign", "1A=1", "A B=1", "=1", "A=\"open", "A='open\nB=1", "A=\x00", "A=\xff"} {
		_, ok := envValuesDigest(salt, []byte(invalid))
		g.Desc("%s", invalid).False(ok)
	}

	g.True(isEnvFile("test.env"))
	g.True(isEnvFile(filepath.FromSlash("a/.env")))
	g.True(isEnvFile(".env.local"))
	g.False(isEnvFile("env"))
	g.False(isEnvFile("test.env.txt"))
}

func TestBatchEnvDigest(t *testing.T) {
	g := got.T(t)

	dir := filepath.FromSlash("tmp/env-digest")
	g.E(os.RemoveAll(dir))

	in := filepath.Join(dir, "test.env")
	out := filepath.Join(dir, "test.env.wsp")
	digest := out + ".digest"

	conf := whisper.Config{}

	same := func(b *Batch, conf whisper.Config) bool {
		same, err := b.same(conf, in, out)
		g.E(err)
		return same
	}

	sum := func(salt, content string) []byte {
		h := sha256.New()
		if salt != "" {
			h = hmac.New(sha256.New, []byte(salt))
		}
		_, _ = h.Write([]byte{whisper.WireFormatVersion})
		g.E(json.NewEncoder(h).Encode(conf))
		_, _ = h.Write([]byte(content))
		return h.Sum(nil)
	}

	fileDigest := func(salt, content string) string {
		return fmt.Sprintf("# digest: %x\n", sum(salt, content))
	}

	plain := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:8])
	}

	// Without a salt the hashes are plain SHA-256.
	g.WriteFile(in, "A=1\n")
	b := &Batch{}
	g.False(same(b, conf))
	g.Eq(g.Read(digest).String(), "A="+plain("A=1")+"\n"+fileDigest("", "A=1\n"))
	g.True(same(b, conf))

	b = &Batch{salt: []byte("salt")}
	g.False(same(b, conf))
	g.Eq(g.Read(digest).String(), "A="+saltedHash(b.salt, "A=1")+"\n"+fileDigest("salt", "A=1\n"))
	g.True(same(b, conf))

	// A change that doesn't affect the value hashes is still detected, such as the whitespace and the recipients.
	g.WriteFile(in, "A = 1\n")
	g.False(same(b, conf))
	g.Eq(g.Read(digest).String(), "A="+saltedHash(b.salt, "A=1")+"\n"+fileDigest("salt", "A = 1\n"))
	g.True(same(b, conf))
	g.False(same(b, whisper.Config{CompressionLevel: 1}))
	g.False(same(b, conf))

	// The file has no trailing newline.
	g.WriteFile(in, "A=1")
	g.False(same(b, conf))
	g.Eq(g.Read(digest).String(), "A="+saltedHash(b.salt, "A=1")+"\n"+fileDigest("salt", "A=1"))

	// The value hashes from v0.13.1 are migrated without re-encryption.
	g.WriteFile(digest, fmt.Sprintf("A=%x\n", sha256.Sum256([]byte("A=1")))+fileDigest("salt", "A=1"))
	g.True(same(b, conf))
	g.Eq(g.Read(digest).String(), "A="+saltedHash(b.salt, "A=1")+"\n"+fileDigest("salt", "A=1"))

	// The files from v0.13.0 are migrated without re-encryption.
	g.WriteFile(digest, sum("salt", "A=1"))
	g.WriteFile(digest+".values", "A="+saltedHash(b.salt, "A=1"))
	g.True(same(b, conf))
	g.Eq(g.Read(digest).String(), "A="+saltedHash(b.salt, "A=1")+"\n"+fileDigest("salt", "A=1"))
	g.False(g.PathExists(digest + ".values"))
	g.True(same(b, conf))

	// The digest is binary when the file is not a valid dotenv file.
	g.WriteFile(in, "not valid")
	g.False(same(b, conf))
	g.Eq(g.Read(digest).Bytes(), sum("salt", "not valid"))
	g.True(same(b, conf))

	// And when the file name is not a dotenv file name.
	in = filepath.Join(dir, "a.txt")
	out = in + ".wsp"
	g.WriteFile(in, "A=1\n")
	g.False(same(b, conf))
	g.Eq(g.Read(out+".digest").Bytes(), sum("salt", "A=1\n"))
}
