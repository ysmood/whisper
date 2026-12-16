package vault

import (
	"strings"
	"testing"

	whisper "github.com/ysmood/whisper/lib"
)

func (g *T) verify() string {
	g.Helper()
	list, err := g.load().Verify()
	g.E(err)
	out := []string{}
	for _, s := range list {
		out = append(out, s.Path+" "+string(s.State))
	}
	return strings.Join(out, ", ")
}

func TestVerify(t *testing.T) {
	g := setup(t)
	g.config(`"files": {"a.yaml": ["@jack"], "b.txt": ["@jack"], "c.txt": ["@tim"]}`)
	g.write("a.yaml", "pin: 1234\nuser: root\n")
	g.write("b.txt", "b")
	g.write("c.txt", "c")
	g.encrypt(false)

	g.Eq(g.verify(), "a.yaml verified, b.txt verified, c.txt skipped")

	// The local files aren't used.
	g.write("a.yaml", "pin: 1\n")
	g.remove("b.txt")
	g.Eq(g.verify(), "a.yaml verified, b.txt verified, c.txt skipped")
	g.False(g.has("b.txt"))

	file, digest := g.read("vault/a.yaml.wsp"), g.read("vault/a.yaml.wsp.digest")

	// The file was changed, but the digest wasn't.
	g.encrypt(false)
	g.write("vault/a.yaml.wsp.digest", digest)
	g.Has(g.verify(), "a.yaml mismatch")

	// The digest was changed, but the file wasn't.
	newDigest := g.read("vault/a.yaml.wsp.digest")
	g.write("vault/a.yaml.wsp", file)
	g.Has(g.verify(), "a.yaml verified")
	g.write("vault/a.yaml.wsp.digest", strings.Replace(newDigest, "# digest: hmac-sha256:", "# digest: hmac-sha256:0", 1))
	g.Has(g.verify(), "a.yaml mismatch")

	// The last line is right, but the lines that people review aren't.
	lines := strings.SplitAfter(digest, "\n")
	for _, forged := range []string{
		strings.Replace(digest, lines[0], "pin=0000000000000000\n", 1),
		strings.Replace(digest, lines[0], "", 1),
		"extra=0000000000000000\n" + digest,
	} {
		g.write("vault/a.yaml.wsp.digest", forged)
		g.Desc("%s", forged).Has(g.verify(), "a.yaml mismatch")
	}

	// The digests from v0.14.0 only have the last line.
	g.write("vault/a.yaml.wsp.digest", lines[2])
	g.Has(g.verify(), "a.yaml verified")

	g.remove("vault/a.yaml.wsp.digest")
	g.Has(g.verify(), "a.yaml mismatch")
	g.write("vault/a.yaml.wsp.digest", digest)

	// The file is broken.
	g.write("vault/a.yaml.wsp", file[:len(file)-1])
	g.Has(g.verify(), "a.yaml mismatch")
	g.write("vault/a.yaml.wsp", "not a whisper file")
	g.Has(g.verify(), "a.yaml mismatch")
	g.write("vault/a.yaml.wsp", "\x0a\x00")
	g.Has(g.verify(), "a.yaml outdated")

	g.remove("vault")
	_, err := g.load().Verify()
	g.Is(err, ErrEmpty)
}

func TestVerifyRecipients(t *testing.T) {
	g := setup(t)
	g.config(`"files": {"a.txt": ["@jack"], "b.txt": ["@jack"]}`)
	g.write("a.txt", "a")
	g.write("b.txt", "b")
	g.encrypt(false)

	g.config(`"files": {"a.txt": ["@jack", "@tim"]}`)
	g.Eq(g.verify(), "a.txt outdated, b.txt unlisted")

	// Someone gets access to the file without changing the digest.
	g.config(`"files": {"a.txt": ["@jack"]}`)
	digest := g.read("vault/a.txt.wsp.digest")
	g.config(`"files": {"a.txt": ["@jack", "@tim"]}`)
	g.encrypt(false)
	g.config(`"files": {"a.txt": ["@jack"]}`)
	g.write("vault/a.txt.wsp.digest", digest)
	g.Has(g.verify(), "a.txt outdated")
}

func TestVerifySalt(t *testing.T) {
	g := setup(t)
	g.config(`"files": {"a.txt": ["@jack"]}`)
	g.write("a.txt", "a")
	g.encrypt(false)
	g.remove("a.txt")

	// Someone who doesn't know the salt replaces both of the files.
	forge := func(salt string) {
		v := g.load()
		v.opts.Salt = []byte(salt)
		g.E(v.Put("a.txt", []byte("forged")))
	}

	for _, salt := range []string{"", "wrong"} {
		forge(salt)
		g.Desc("%q", salt).Eq(g.verify(), "a.txt mismatch")
	}

	forge("salt")
	g.Eq(g.verify(), "a.txt verified")

	g.opts.Salt = nil
	_, err := g.load().Verify()
	g.Is(err, ErrSaltRequired)

	forge("")
	g.Eq(g.verify(), "a.txt verified")

	// Other errors aren't a mismatch.
	g.opts.Identity = func(*whisper.Header) (whisper.Identity, error) { return nil, whisper.ErrWrongPassphrase }
	_, err = g.load().Verify()
	g.Is(err, whisper.ErrWrongPassphrase)
}
