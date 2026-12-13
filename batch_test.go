package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ysmood/got"
	whisper "github.com/ysmood/whisper/lib"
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

func TestBatchEnvValues(t *testing.T) {
	g := got.T(t)

	dir := filepath.FromSlash("tmp/env-values")
	g.E(os.RemoveAll(dir))

	in := filepath.Join(dir, "test.env")
	out := filepath.Join(dir, "test.env.wsp")
	values := out + ".digest.values"
	g.WriteFile(in, "A=1\n")

	// Without a salt the hash is a plain SHA-256.
	g.E((&Batch{}).writeEnvValues(in, out))
	g.Eq(g.Read(values).String(), fmt.Sprintf("A=%x\n", sha256.Sum256([]byte("A=1"))))

	b := &Batch{salt: []byte("salt")}

	g.E(b.writeEnvValues(in, out))
	g.Eq(g.Read(values).String(), "A="+saltedHash(b.salt, "A=1")+"\n")

	// The stale side file is removed when the file is no longer a valid dotenv file.
	g.WriteFile(in, "not valid")
	g.E(b.writeEnvValues(in, out))
	g.False(g.PathExists(values))

	// Not a dotenv file name.
	txt := filepath.Join(dir, "a.txt")
	g.WriteFile(txt, "A=1\n")
	g.E(b.writeEnvValues(txt, txt+".wsp"))
	g.False(g.PathExists(txt + ".wsp.digest.values"))
}
