package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ysmood/whisper/internal/deterministic"
	whisper "github.com/ysmood/whisper/lib"
)

// The files were created by whisper v0.13.2 .
func (g *T) copyLegacy(name string) {
	p, err := filepath.Abs(filepath.Join(filepath.Dir(testdata), "..", "internal", "legacy", "testdata", name))
	g.E(err)

	stat, err := os.Stat(p)
	g.E(err)

	if stat.IsDir() {
		g.E(os.CopyFS(name, os.DirFS(p)))
	} else {
		g.write(name, g.Read(p).String())
	}
}

func TestMigrateVault(t *testing.T) {
	g := setup(t)
	g.copyLegacy("vault")
	t.Chdir("vault")
	old := g.read("whisper.json")

	g.fail(1, "whisper migrate", "vault", "status")

	// Nothing changes.
	code, _, errOut := g.run("migrate", "--dry-run")
	g.Eq(code, 3)
	g.Has(errOut, "[would migrate] secrets/backend/a.env")
	g.Has(errOut, `"version": 2`)
	g.Eq(g.read("whisper.json"), old)

	// Someone without any access leaves the config alone.
	g.write("p521", g.key("p521"))
	g.fail(3, "still in the old format: 3", "migrate", "--key", "p521")
	g.Eq(g.read("whisper.json"), old)

	// The key in ~/.ssh can only read two of the files.
	g.fail(3, "[skipped] db.txt: not a recipient", "migrate")
	conf := g.read("whisper.json")
	g.Has(conf, `"exclude": ["secrets/tmp*"]`)
	g.Has(conf, `"outDir": "vault"`)
	g.Has(conf, "vault_schema.json")

	// No plaintext is written.
	g.False(g.PathExists("secrets"))
	g.True(strings.HasPrefix(g.read("vault/secrets/backend/a.env.wsp"), whisper.Magic))

	// Someone else does the rest.
	g.ssh("p256")
	g.ok("migrate")
	g.Eq(g.read("whisper.json"), conf)
	_, _, errOut = g.run("migrate")
	g.False(strings.Contains(errOut, "[migrated]"))

	g.ok("vault", "status")
	g.ok("vault", "decrypt")
	g.Eq(g.read("secrets/backend/a.env"), "# db\nDB_PASS=hunter2\nPORT=5432\n")
	g.Eq(g.read("db.txt"), "tom\n")

	// The digests are valid, so nothing has to be encrypted again.
	_, _, errOut = g.run("vault", "encrypt")
	g.Has(errOut, "0 encrypted, 3 unchanged")

	// What was excluded is still excluded.
	g.write("secrets/tmpfile.txt", "ignored")
	g.ok("vault", "status")
}

func TestMigrateFile(t *testing.T) {
	g := setup(t)
	g.copyLegacy("signed.wsp")
	old := g.read("signed.wsp")

	g.fail(2, "--to is required", "migrate", "signed.wsp")
	_, _, errOut := g.run("migrate", "signed.wsp", "--to", "@jack", "--dry-run")
	g.Has(errOut, "signature")
	g.Eq(g.read("signed.wsp"), old)

	g.ok("migrate", "signed.wsp", "--to", "@jack", "--sign", "@jack")
	g.Eq(g.ok("decrypt", "signed.wsp", "--from", "@jack"), "hello from v1\n")

	_, _, errOut = g.run("migrate", "signed.wsp")
	g.Has(errOut, "already in the new format")

	g.write("a.txt", "hello")
	g.fail(1, "neither", "migrate", "a.txt")
	g.fail(1, "whisper.json", "migrate")

	// Only the migration can read old files.
	g.copyLegacy("plain.wsp")
	g.fail(1, "whisper migrate plain.wsp", "decrypt", "plain.wsp")
	g.fail(1, "whisper migrate plain.wsp", "inspect", "plain.wsp")
}

// A deterministic key with a weak passphrase can still be used to migrate.
func TestMigrateWeakKey(t *testing.T) {
	g := setup(t)

	raw, err := deterministic.Key("weak")
	g.E(err)
	key, err := whisper.NewPrivateKey(raw)
	g.E(err)

	t.Setenv(envDTMKey, "weak")
	match := func(k whisper.PublicKey) bool { return k.Equal(key.PublicKey()) }

	finder := (&App{Terminal: g}).newIdentityFinder("")
	_, err = finder.find(match)
	g.Is(err, whisper.ErrWeakPassphrase)

	finder.allowWeakKey = true
	id, err := finder.find(match)
	g.E(err)
	g.True(id.PublicKey().Equal(key.PublicKey()))
}
