package vault

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/ysmood/got"
	whisper "github.com/ysmood/whisper/lib"
)

type T struct {
	got.G

	root   string
	opts   Options
	events []string

	// The keys of the GitHub users.
	remote    map[string][]string
	refreshed int
	identity  *whisper.PrivateKey
}

func setup(t *testing.T) *T {
	g := &T{G: got.T(t), root: t.TempDir(), remote: map[string][]string{"@jack": {"ed25519"}, "@tim": {"p256", "rsa"}}}

	for _, name := range []string{"ed25519", "p256", "p384"} {
		g.write("keys/"+name+".pub", g.Read(filepath.Join("..", "testdata", name+".pub")).String())
	}

	g.as("ed25519")

	names := map[EventType]string{
		EventEncrypted: "encrypted", EventDecrypted: "decrypted", EventUnchanged: "unchanged",
		EventPruned: "pruned", EventNotRecipient: "not-recipient", EventWarning: "warning",
	}

	g.opts = Options{
		Salt: []byte("salt"),
		Fetch: func(ref whisper.KeyRef, refresh bool) ([]whisper.PublicKey, error) {
			list, has := g.remote[ref.ID()]
			if !has {
				return nil, fmt.Errorf("no such user: %s", ref)
			}
			if refresh {
				g.refreshed++
			}
			keys := []whisper.PublicKey{}
			for _, name := range list {
				k, err := whisper.ParsePublicKeys(g.Read(filepath.Join("..", "testdata", name+".pub")).Bytes())
				g.E(err)
				keys = append(keys, k...)
			}
			return keys, nil
		},
		Identity: func(h *whisper.Header) (whisper.Identity, error) {
			if !h.IsRecipient(g.identity.PublicKey()) {
				return nil, whisper.ErrNotRecipient
			}
			return g.identity, nil
		},
		OnEvent: func(e Event) {
			g.events = append(g.events, strings.TrimSpace(names[e.Type]+" "+e.Path))
		},
	}

	return g
}

func (g *T) as(name string) {
	key, err := whisper.ParsePrivateKey(g.Read(filepath.Join("..", "testdata", name)).Bytes(), "")
	g.E(err)
	g.identity = key
}

func (g *T) path(file string) string { return filepath.Join(g.root, filepath.FromSlash(file)) }

func (g *T) write(file, content string) {
	g.E(os.MkdirAll(filepath.Dir(g.path(file)), 0o755))
	g.E(os.WriteFile(g.path(file), []byte(content), 0o644))
}

func (g *T) read(file string) string { return g.Read(g.path(file)).String() }

func (g *T) has(file string) bool { return exists(g.path(file)) }

func (g *T) remove(file string) { g.E(os.RemoveAll(g.path(file))) }

func (g *T) load() *Vault {
	g.Helper()
	g.events = nil
	v, err := Load(g.path("whisper.json"), g.opts)
	g.E(err)
	return v
}

func (g *T) config(content string) { g.write("whisper.json", `{"version":2,`+content+`}`) }

func (g *T) encrypt(prune bool) []string {
	g.Helper()
	g.E(g.load().Encrypt(prune))
	slices.Sort(g.events)
	return g.events
}

func (g *T) status() string {
	g.Helper()
	list, err := g.load().Status()
	g.E(err)
	out := []string{}
	for _, s := range list {
		out = append(out, s.Path+" "+string(s.State))
	}
	return strings.Join(out, ", ")
}

func (g *T) tree(dir string) []string {
	list := []string{}
	g.E(filepath.WalkDir(g.path(dir), func(p string, d fs.DirEntry, err error) error {
		g.E(err)
		if !d.IsDir() {
			rel, err := filepath.Rel(g.root, p)
			g.E(err)
			list = append(list, filepath.ToSlash(rel))
		}
		return nil
	}))
	return list
}

func TestVault(t *testing.T) {
	g := setup(t)
	g.config(`"files": {"s": ["@jack"], "s/b.txt": ["keys/p256.pub"]}, "admins": ["keys/p384.pub"]`)
	g.write("s/a.txt", "a")
	g.write("s/b.txt", "b")

	g.Eq(g.status(), "s/a.txt new, s/b.txt new")
	g.Eq(g.encrypt(false), []string{"encrypted s/a.txt", "encrypted s/b.txt"})
	g.Eq(g.tree("vault"), []string{
		"vault/s/a.txt.wsp", "vault/s/a.txt.wsp.digest", "vault/s/b.txt.wsp", "vault/s/b.txt.wsp.digest",
	})
	g.Eq(g.status(), "s/a.txt unchanged, s/b.txt unchanged")
	g.Eq(g.encrypt(false), []string{"unchanged s/a.txt", "unchanged s/b.txt"})

	// Everyone can read what they should.
	for _, c := range [][2]string{{"ed25519", "a b"}, {"p384", "a b"}, {"p256", "b"}} {
		key, files := c[0], c[1]
		g.as(key)
		g.remove("s")
		g.E(g.load().Decrypt(nil))
		got := []string{}
		for _, f := range []string{"a", "b"} {
			if g.has("s/" + f + ".txt") {
				g.Eq(g.read("s/"+f+".txt"), f)
				got = append(got, f)
			}
		}
		g.Desc("%s", key).Eq(strings.Join(got, " "), files)
	}

	// The one that isn't a recipient doesn't stop the others.
	g.Eq(g.events, []string{"not-recipient s/a.txt", "decrypted s/b.txt"})

	g.as("p521")
	g.Is(g.load().Decrypt(nil), whisper.ErrNotRecipient)
}

func TestVaultChanges(t *testing.T) {
	g := setup(t)
	g.config(`"files": {"s": ["@jack"]}`)
	g.write("s/a.txt", "a")
	g.write("s/b.txt", "b")
	g.encrypt(false)

	// The content changed.
	g.write("s/a.txt", "a2")
	g.Eq(g.status(), "s/a.txt changed, s/b.txt unchanged")
	g.Eq(g.encrypt(false), []string{"encrypted s/a.txt", "unchanged s/b.txt"})

	// The encrypted file or the digest is missing.
	g.remove("vault/s/a.txt.wsp")
	g.remove("vault/s/b.txt.wsp.digest")
	g.Eq(g.status(), "s/a.txt new, s/b.txt changed")
	g.Eq(g.encrypt(false), []string{"encrypted s/a.txt", "encrypted s/b.txt"})

	// The encrypted file is from v0.13, or is broken.
	g.write("vault/s/a.txt.wsp", "\x0a\x00")
	g.write("vault/s/b.txt.wsp", "wsp\x0b")
	g.Eq(g.status(), "s/a.txt changed, s/b.txt changed")
	g.encrypt(false)

	// Someone gets access, but one of the original files isn't here.
	g.config(`"files": {"s": ["@jack", "@tim"]}`)
	g.remove("s/b.txt")
	g.Eq(g.status(), "s/a.txt changed, s/b.txt outdated")
	g.Eq(g.encrypt(true), []string{"encrypted s/a.txt", "warning s/b.txt"})
	g.Eq(g.status(), "s/a.txt unchanged, s/b.txt outdated")

	// Prune only deletes what the config doesn't cover, and what belongs to the vault.
	g.config(`"files": {"s/b.txt": ["@jack"]}`)
	g.write("vault/other.wsp", "not from the vault")
	g.Eq(g.status(), "s/a.txt unlisted, s/b.txt unchanged")
	g.Eq(g.encrypt(false), []string{"unchanged s/b.txt", "warning s/a.txt"})
	g.Eq(g.encrypt(true), []string{"pruned s/a.txt", "unchanged s/b.txt"})
	g.Eq(g.tree("vault"), []string{"vault/other.wsp", "vault/s/b.txt.wsp", "vault/s/b.txt.wsp.digest"})
	g.Eq(g.read("s/a.txt"), "a2")
}

func TestVaultFailedEncryption(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("needs file permissions")
	}

	g := setup(t)
	g.config(`"files": {"s": ["@jack"]}`)
	g.write("s/a.txt", "a")
	g.encrypt(false)

	// No digest is saved for a file that can't be encrypted.
	g.write("s/a.txt", "a2")
	g.E(os.Chmod(g.path("vault/s"), 0o555))
	defer func() { _ = os.Chmod(g.path("vault/s"), 0o755) }()
	g.Err(g.load().Encrypt(false))
	g.Eq(g.status(), "s/a.txt changed")
}

func TestVaultDecryptOverwrite(t *testing.T) {
	g := setup(t)
	g.config(`"files": {"s": ["@jack"]}`)
	for _, f := range []string{"a", "b", "c"} {
		g.write("s/"+f+".txt", f)
	}
	g.encrypt(false)

	g.write("s/a.txt", "local change")
	g.remove("s/c.txt")

	// Nothing is written without the confirmation.
	asked := []string{}
	g.Is(g.load().Decrypt(func(changed []string) bool {
		asked = changed
		return false
	}), ErrWouldOverwrite)
	g.Eq(asked, []string{"s/a.txt"})
	g.Eq(g.read("s/a.txt"), "local change")
	g.False(g.has("s/c.txt"))
	g.Is(g.load().Decrypt(nil), ErrWouldOverwrite)

	g.E(g.load().Decrypt(func([]string) bool { return true }))
	g.Eq(g.events, []string{"unchanged s/b.txt", "decrypted s/a.txt", "decrypted s/c.txt"})
	g.Eq(g.read("s/a.txt"), "a")
	g.Eq(g.read("s/c.txt"), "c")

	// A broken file doesn't stop the others.
	b := []byte(g.read("vault/s/a.txt.wsp"))
	b[len(b)-1] ^= 1
	g.write("vault/s/a.txt.wsp", string(b))
	g.remove("s")
	g.Is(g.load().Decrypt(nil), whisper.ErrCorrupted)
	g.Eq(g.tree("s"), []string{"s/b.txt", "s/c.txt"})

	g.remove("vault")
	g.Is(g.load().Decrypt(nil), ErrEmpty)
}

func TestVaultSalt(t *testing.T) {
	g := setup(t)
	g.config(`"files": {"pin.txt": ["@jack"], ".env": ["@jack"]}`)
	g.write("pin.txt", "1234")
	g.write(".env", "PIN=1234\n")
	g.encrypt(false)

	g.True(strings.HasPrefix(g.read("vault/pin.txt.wsp.digest"), "# digest: hmac-sha256:"))
	g.Eq(strings.Split(g.read("vault/.env.wsp.digest"), "\n")[0], "PIN="+saltedHash([]byte("salt"), "PIN=1234"))

	// Forgetting the salt doesn't replace the hashes with ones that can be guessed.
	salted := g.read("vault/.env.wsp.digest")
	g.opts.Salt = nil
	g.Is(g.load().Encrypt(false), ErrSaltRequired)
	_, err := g.load().Status()
	g.Is(err, ErrSaltRequired)
	g.Eq(g.read("vault/.env.wsp.digest"), salted)

	// A different salt encrypts everything again.
	g.opts.Salt = []byte("other")
	g.Eq(g.status(), ".env changed, pin.txt changed")

	// Without a salt there is one warning.
	g.remove("vault")
	g.opts.Salt = nil
	g.Eq(g.encrypt(false), []string{"encrypted .env", "encrypted pin.txt", "warning"})
	g.True(strings.HasPrefix(g.read("vault/pin.txt.wsp.digest"), "# digest: sha256:"))
	g.Eq(g.encrypt(false), []string{"unchanged .env", "unchanged pin.txt"})
}

func TestVaultEnvDigest(t *testing.T) {
	g := setup(t)
	g.config(`"files": {"a.env": ["@jack"]}`)
	digest := func() []string { return strings.Split(g.read("vault/a.env.wsp.digest"), "\n") }

	g.write("a.env", "A=1\nB=2")
	g.encrypt(false)
	a := digest()
	g.Len(a, 4)

	g.write("a.env", "A=1\nB=3\n")
	g.encrypt(false)
	b := digest()
	g.Eq(a[0], b[0])
	g.Neq(a[1], b[1])
	g.Neq(a[2], b[2])

	// The whitespace only changes the last line.
	g.write("a.env", "A = 1\nB=3\n")
	g.Eq(g.status(), "a.env changed")
	g.encrypt(false)
	c := digest()
	g.Eq(b[:2], c[:2])
	g.Neq(b[2], c[2])

	// It isn't a valid dotenv file.
	g.write("a.env", "not valid")
	g.encrypt(false)
	g.Len(digest(), 2)
	g.Eq(g.status(), "a.env unchanged")
}

func TestVaultDataDigest(t *testing.T) {
	g := setup(t)
	g.config(`"files": {"s": ["@jack"]}`)
	digest := func(file string) []string { return strings.Split(g.read("vault/s/"+file+".wsp.digest"), "\n") }

	files := map[string]string{
		"a.json": `{"pin": 1234, "user": "root"}`,
		"a.toml": "pin = 1234\nuser = 'root'\n",
		"a.yaml": "pin: 1234\nuser: root\n",
	}

	for file, content := range files {
		g.write("s/"+file, content)
	}

	g.encrypt(false)

	for file, content := range files {
		old := digest(file)
		g.Len(old, 4)
		g.Eq(old[0], "pin="+saltedHash(g.opts.Salt, "pin=1234"))

		// Only the value that changed is different.
		g.write("s/"+file, strings.Replace(content, "root", "admin", 1))
		g.encrypt(false)
		g.Eq(digest(file)[0], old[0])
		g.Neq(digest(file)[1], old[1])

		// The format isn't a change of a value, but the file is encrypted again.
		g.write("s/"+file, content+"\n")
		g.Desc("%s", file).Has(g.status(), "s/"+file+" changed")
		g.encrypt(false)
		g.Eq(digest(file)[:2], old[:2])

		g.write("s/"+file, "{")
		g.encrypt(false)
		g.Len(digest(file), 2)
	}

	// A large file only has the last line.
	g.write("s/a.json", `["`+strings.Repeat("a", maxValuesSize)+`"]`)
	g.encrypt(false)
	g.Len(digest("a.json"), 2)
	g.Has(g.status(), "s/a.json unchanged")
}

// The digests from v0.14.0 only have the last line for JSON, TOML, and YAML.
func TestVaultUpdateDigest(t *testing.T) {
	g := setup(t)
	g.config(`"files": {"a.json": ["@jack"]}`)
	g.write("a.json", `{"pin": 1234}`)
	g.encrypt(false)

	want := g.read("vault/a.json.wsp.digest")
	encrypted := g.read("vault/a.json.wsp")
	g.write("vault/a.json.wsp.digest", string(lastLine([]byte(want))))

	// The status doesn't write anything.
	g.Eq(g.status(), "a.json unchanged")
	g.Neq(g.read("vault/a.json.wsp.digest"), want)

	g.Eq(g.encrypt(false), []string{"unchanged a.json"})
	g.Eq(g.read("vault/a.json.wsp.digest"), want)
	g.Eq(g.read("vault/a.json.wsp"), encrypted)

	// Without a salt the new hashes can be guessed.
	g.remove("vault")
	g.opts.Salt = nil
	g.encrypt(false)
	g.write("vault/a.json.wsp.digest", string(lastLine([]byte(g.read("vault/a.json.wsp.digest")))))
	g.Eq(g.encrypt(false), []string{"unchanged a.json", "warning"})
	g.Eq(g.encrypt(false), []string{"unchanged a.json"})
}

func TestVaultOwnFiles(t *testing.T) {
	g := setup(t)
	g.config(`"files": {".": ["@jack"]}, "exclude": ["keys", "whisper.json"], "lockFile": "my.lock"`)
	g.write("a.txt", "a")

	for range 3 {
		g.encrypt(false)
		g.Eq(g.tree("vault"), []string{"vault/a.txt.wsp", "vault/a.txt.wsp.digest"})
	}

	// The encrypted files are next to the original ones.
	g.remove("vault")
	g.config(`"files": {".": ["@jack"]}, "exclude": ["keys", "whisper.json"], "lockFile": "my.lock", "outDir": "."`)
	for range 3 {
		g.encrypt(false)
		g.Eq(g.status(), "a.txt unchanged")
	}
	g.Eq(g.tree("."), []string{
		"a.txt", "a.txt.wsp", "a.txt.wsp.digest", "keys/ed25519.pub", "keys/p256.pub", "keys/p384.pub", "my.lock", "whisper.json",
	})
}

func TestVaultLockFile(t *testing.T) {
	g := setup(t)

	// It's off by default.
	g.config(`"files": {"a.txt": ["@jack", "keys/p384.pub"]}`)
	g.write("a.txt", "a")
	g.encrypt(false)
	_, err := g.load().UpdateKeys()
	g.Is(err, ErrNoLockFile)
	g.Eq(g.refreshed, 0)

	// Without it a new key is used at once.
	g.remote["@jack"] = []string{"ed25519", "ed25519_2"}
	g.Eq(g.status(), "a.txt changed")
	g.remote["@jack"] = []string{"ed25519"}

	g.config(`"files": {"a.txt": ["@jack", "keys/p384.pub"]}, "lockFile": "vault/whisper.lock"`)
	g.status()
	g.Eq(g.events, []string{"warning"})
	g.False(g.has("vault/whisper.lock"))
	g.encrypt(false)
	lock := g.read("vault/whisper.lock")
	g.Has(lock, "@jack")
	g.False(strings.Contains(lock, "p384"))

	// With it nothing changes until the keys are updated.
	g.remote["@jack"] = []string{"ed25519_2"}
	g.Eq(g.encrypt(true), []string{"unchanged a.txt"})
	g.Eq(g.read("vault/whisper.lock"), lock)

	changes, err := g.load().UpdateKeys()
	g.E(err)
	g.Len(changes, 1)
	g.Eq(changes[0].ID, "@jack")
	g.Len(changes[0].Added, 1)
	g.Len(changes[0].Removed, 1)
	g.Eq(g.encrypt(false), []string{"encrypted a.txt"})

	// New members are added, the selector isn't a part of the ID.
	g.config(`"files": {"a.txt": ["@jack", "@tim:ecdsa"]}, "lockFile": "vault/whisper.lock"`)
	g.encrypt(false)
	g.Eq(strings.Count(g.read("vault/whisper.lock"), "ssh-rsa"), 1)

	// Members that are gone are removed.
	g.config(`"files": {"a.txt": ["@tim"]}, "lockFile": "vault/whisper.lock"`)
	changes, err = g.load().UpdateKeys()
	g.E(err)
	g.Len(changes, 1)
	g.Eq(changes[0].ID, "@jack")
	g.False(strings.Contains(g.read("vault/whisper.lock"), "@jack"))

	g.write("vault/whisper.lock", `{"version": 1, "keys": {"@tim": ["bad"]}}`)
	g.Err(g.load().Encrypt(false))
	g.write("vault/whisper.lock", `{"version": 2}`)
	g.Err(g.load().Encrypt(false))
}

func TestVaultPut(t *testing.T) {
	g := setup(t)
	g.config(`"files": {"s": ["@jack"]}`)

	g.Err(g.load().Put("other", nil))
	g.False(g.load().Covers("other"))
	g.E(g.load().Put("s/a.txt", []byte("a")))
	g.False(g.has("s/a.txt"))
	g.E(g.load().Decrypt(nil))
	g.Eq(g.read("s/a.txt"), "a")
	g.Eq(g.status(), "s/a.txt unchanged")
}

func TestConfig(t *testing.T) {
	g := got.T(t)

	parse := func(s string) error {
		_, err := ParseConfig([]byte(s))
		return err
	}

	g.Is(parse(`{"files": {"a": ["@jack"]}}`), ErrOldConfig)
	g.Is(parse(`{"version": 1}`), ErrOldConfig)

	for _, fields := range []string{
		`"admin": ["@jack"]`,
		`"excludeFiles": []`,
		`"groups": {"a": []}`,
		`"groups": {"$a": ["$b"], "$b": ["$a"]}`,
		`"groups": {"$a": ["$missing"]}`,
		`"files": {"a": ["$missing"]}`,
		`"files": {"a": []}`,
		`"files": {"a": ["@"]}`,
		`"files": {"../a": ["@jack"]}`,
		`"files": {"/a": ["@jack"]}`,
		`"files": {"a": ["@jack"], "./a": ["@tim"]}`,
		`"exclude": ["["]`,
		`"exclude": [""]`,
	} {
		g.Desc("%s", fields).Is(parse(`{"version": 2, `+fields+`}`), ErrInvalidConfig)
	}

	g.Is(parse(`{"version": 3}`), ErrInvalidConfig)
	g.Is(parse(`{`), ErrInvalidConfig)

	conf, err := ParseConfig([]byte(`{
		"$schema": "x",
		"version": 2,
		"groups": {"$c": ["$b"], "$b": ["c", "$a"], "$a": ["a", "b", "c"]},
		"admins": ["z"],
		"files": {"s/": ["$c"], "s/x/y.txt": ["d"], "t": ["e"]},
		"exclude": ["s/x", "**/*.tmp"]
	}`))
	g.E(err)
	g.Eq(conf.OutDir, "vault")
	g.Eq(conf.members("s/1"), []string{"a", "b", "c", "z"})
	g.Eq(conf.members("t"), []string{"e", "z"})
	g.Eq(conf.members("t/1"), []string{"e", "z"})

	// The one that is listed by its own path isn't excluded, but only its own members can read it.
	g.Eq(conf.members("s/x/y.txt"), []string{"d", "z"})
	for _, p := range []string{"s/x/1", "s/a/b.tmp", "st", "other"} {
		g.Desc("%s", p).Len(conf.members(p), 0)
	}
}

func TestPattern(t *testing.T) {
	g := got.T(t)

	for _, c := range []struct {
		pattern string
		yes, no string
	}{
		{"a", "a a/b a/b/c", "b ab b/a"},
		{"a/b", "a/b a/b/c", "a a/bc"},
		{"a/b*", "a/b a/bc a/bc/d", "a a/c"},
		{"*.tmp", "a.tmp a.tmp/b", "a/b.tmp"},
		{"**/*.tmp", "a.tmp a/b.tmp a/b/c.tmp", "a a/b"},
		{"a/**/b", "a/b a/x/b a/x/y/b/c", "a b a/x"},
		{"a/**", "a/b a/b/c", "a b"},
		{"**", "a a/b", ""},
		{`a\*`, "a*", "ab"},
	} {
		for _, p := range strings.Fields(c.yes) {
			g.Desc("%s %s", c.pattern, p).True(matchPattern(c.pattern, p))
		}
		for _, p := range strings.Fields(c.no) {
			g.Desc("%s %s", c.pattern, p).False(matchPattern(c.pattern, p))
		}
	}
}

func TestSameContent(t *testing.T) {
	g := got.T(t)

	a := bytes.Repeat([]byte("a"), 100000)
	for _, b := range [][]byte{nil, a[:99999], append(slices.Clone(a[:99999]), 'b'), append(slices.Clone(a), 'a')} {
		same, err := sameContent(bytes.NewReader(a), bytes.NewReader(b))
		g.E(err)
		g.False(same)
	}

	same, err := sameContent(bytes.NewReader(a), bytes.NewReader(a))
	g.E(err)
	g.True(same)

	_, err = sameContent(bytes.NewReader(a), errReader{})
	g.Err(err)
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("broken") }
