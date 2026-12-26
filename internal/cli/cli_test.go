package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ysmood/got"
	whisper "github.com/ysmood/whisper/lib"
)

// The agent is started as another process of the test binary.
func TestMain(m *testing.M) {
	if os.Getenv("WHISPER_TEST_MAIN") != "" {
		os.Exit(Main())
	}

	os.Exit(m.Run())
}

type T struct {
	got.G

	dir   string
	stdin string
	tty   bool

	// What people type in the terminal.
	answers []string
	prompts []string

	// The public keys of the GitHub users and URLs.
	remote   map[string]string
	requests int
}

var testdata, _ = filepath.Abs(filepath.Join("..", "..", "lib", "testdata"))

func setup(t *testing.T) *T {
	g := &T{G: got.T(t), dir: t.TempDir(), remote: map[string]string{}}

	for _, env := range []string{envKeyPath, envKey, envDTMKey, envPassphrase, envSalt} {
		t.Setenv(env, "")
	}

	home := filepath.Join(g.dir, "home")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
	t.Setenv("LocalAppData", filepath.Join(home, "cache"))
	t.Setenv("WHISPER_TEST_MAIN", "1")

	addr := `\\.\pipe\whisper-test-` + g.RandStr(16)
	if runtime.GOOS != "windows" {
		dir, err := os.MkdirTemp("", "wsp")
		g.E(err)
		g.Cleanup(func() { _ = os.RemoveAll(dir) })
		addr = filepath.Join(dir, "a.sock")
	}
	t.Setenv(envAgentAddr, addr)

	t.Chdir(g.dir)

	g.ssh("ed25519")
	g.remote["https://github.com/jack.keys"] = g.key("ed25519.pub")
	g.remote["https://github.com/tim.keys"] = g.key("p256.pub") + g.key("rsa.pub")

	return g
}

func (g *T) key(name string) string { return g.Read(filepath.Join(testdata, name)).String() }

// ssh adds a key to ~/.ssh .
func (g *T) ssh(name string) {
	g.write(filepath.Join(g.dir, "home", ".ssh", name), g.key(name))
	g.write(filepath.Join(g.dir, "home", ".ssh", name+".pub"), g.key(name+".pub"))
}

func (g *T) write(path, content string) {
	g.E(os.MkdirAll(filepath.Dir(path), 0o755))
	g.E(os.WriteFile(path, []byte(content), 0o600))
}

func (g *T) read(path string) string { return g.Read(path).String() }

func (g *T) RoundTrip(req *http.Request) (*http.Response, error) {
	g.requests++
	res := &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Request: req}
	body, has := g.remote[req.URL.String()]
	if !has {
		res.StatusCode, res.Status, body = http.StatusNotFound, "404 Not Found", "Not Found"
	}
	res.Body = io.NopCloser(strings.NewReader(body))
	return res, nil
}

func (g *T) answer(prompt string) (string, error) {
	g.prompts = append(g.prompts, prompt)
	if len(g.answers) == 0 {
		return "", errNoTerminal
	}
	a := g.answers[0]
	g.answers = g.answers[1:]
	return a, nil
}

func (g *T) ReadPassword(prompt string) (string, error) { return g.answer(prompt) }
func (g *T) ReadLine(prompt string) (string, error)     { return g.answer(prompt) }

func (g *T) run(args ...string) (code int, stdout, stderr string) {
	out, errOut := &bytes.Buffer{}, &bytes.Buffer{}
	app := &App{
		Stdin: strings.NewReader(g.stdin), Stdout: out, Stderr: errOut, StdoutIsTerminal: g.tty,
		Terminal: g, HTTPClient: &http.Client{Transport: g},
	}
	code = app.Run(g.Context(), args)
	return code, out.String(), errOut.String()
}

func (g *T) ok(args ...string) string {
	g.Helper()
	code, out, errOut := g.run(args...)
	g.Desc("%v: %s", args, errOut).Eq(code, 0)
	return out
}

func (g *T) fail(want int, msg string, args ...string) {
	g.Helper()
	code, _, errOut := g.run(args...)
	g.Desc("%v: %s", args, errOut).Eq(code, want)
	g.Desc("%v", args).Has(errOut, msg)
}

func TestEncryptDecrypt(t *testing.T) {
	g := setup(t)
	g.write("a.txt", "hello")

	g.Eq(g.ok("encrypt", "a.txt", "--to", "@jack"), "")
	g.Eq(g.ok("decrypt", "a.txt.wsp"), "hello")

	// The flags work in any position.
	g.ok("decrypt", "a.txt.wsp", "-o", "b.txt")
	g.Eq(g.read("b.txt"), "hello")

	// Nothing is overwritten by accident.
	g.write("b.txt", "mine")
	g.fail(1, "already exists", "decrypt", "a.txt.wsp", "-o", "b.txt")
	g.fail(1, "--force", "encrypt", "a.txt", "-t", "@jack")
	g.Eq(g.read("b.txt"), "mine")
	g.ok("decrypt", "a.txt.wsp", "-fo", "b.txt")
	g.Eq(g.read("b.txt"), "hello")

	// Pipes.
	g.stdin = "from stdin"
	g.stdin = g.ok("encrypt", "-t", "@jack")
	g.True(strings.HasPrefix(g.stdin, whisper.Magic))
	g.Eq(g.ok("decrypt"), "from stdin")
	g.Eq(g.ok("decrypt", "-"), "from stdin")

	// Base64 is detected, including line breaks.
	g.stdin = "from stdin"
	b64 := g.ok("encrypt", "-t", "@jack", "-b")
	g.True(strings.HasPrefix(b64, whisper.MagicBase64))
	g.stdin = b64[:60] + "\r\n" + b64[60:]
	g.Eq(g.ok("decrypt"), "from stdin")

	// The binary output isn't printed to a terminal.
	g.tty = true
	g.fail(2, "terminal", "encrypt", "-t", "@jack")
	g.ok("encrypt", "-t", "@jack", "-b")

	// The input can be a URL.
	g.tty = false
	g.remote["https://a.com/x.wsp"] = g.read("a.txt.wsp")
	g.Eq(g.ok("decrypt", "https://a.com/x.wsp"), "hello")
	g.fail(1, "404", "decrypt", "https://a.com/missing")
	g.fail(2, "https", "decrypt", "http://a.com/x.wsp")
}

func TestEncryptErrors(t *testing.T) {
	g := setup(t)
	g.write("a.txt", "hello")

	g.fail(2, "to", "encrypt", "a.txt")
	g.fail(2, "unexpected argument", "encrypt", "a.txt", "b.txt", "-t", "@jack")
	g.fail(2, "invalid key", "encrypt", "a.txt", "-t", "@../x")
	g.fail(1, "404", "encrypt", "a.txt", "-t", "@nobody")
	g.fail(1, "@jack", "encrypt", "a.txt", "-t", "jack")
	g.fail(1, "key show", "encrypt", "a.txt", "-t", "@jack:missing")
	g.fail(1, "missing.txt", "encrypt", "missing.txt", "-t", "@jack")
	g.False(g.PathExists("a.txt.wsp"))
	g.False(g.PathExists("missing.txt.wsp"))
}

func TestDecryptErrors(t *testing.T) {
	g := setup(t)
	g.write("a.txt", strings.Repeat("hello", 50000))
	g.ok("encrypt", "a.txt", "-t", "@jack", "--no-compress")
	b := g.read("a.txt.wsp")

	// A file that is cut short never creates the output file.
	g.write("cut.wsp", b[:len(b)-10])
	g.fail(4, "corrupted", "decrypt", "cut.wsp", "-o", "out.txt")
	g.False(g.PathExists("out.txt"))
	list, err := filepath.Glob(".out.txt*")
	g.E(err)
	g.Len(list, 0)

	g.fail(4, "corrupted", "decrypt", "cut.wsp")
	g.fail(1, "not a whisper file", "decrypt", "a.txt")

	g.ok("encrypt", "a.txt", "-t", "@tim", "-o", "tim.wsp")
	g.fail(3, "not a recipient", "decrypt", "tim.wsp")

	g.write("old.wsp", "\x0a\x00")
	g.fail(1, "whisper migrate old.wsp", "decrypt", "old.wsp")
}

func TestSign(t *testing.T) {
	g := setup(t)
	g.write("a.txt", "hello")

	g.ok("encrypt", "a.txt", "-t", "@jack", "--sign", "@jack", "-o", "signed.wsp")
	g.ok("encrypt", "a.txt", "-t", "@jack", "-o", "plain.wsp")

	code, out, errOut := g.run("decrypt", "signed.wsp", "--from", "@jack")
	g.Eq(code, 0)
	g.Eq(out, "hello")
	g.Eq(errOut, "")

	code, out, errOut = g.run("decrypt", "signed.wsp")
	g.Eq(code, 0)
	g.Eq(out, "hello")
	g.Has(errOut, "isn't verified")

	// The cases that whisper v0.13 got wrong.
	g.fail(4, "no signature", "decrypt", "plain.wsp", "--from", "@jack")
	b := g.read("signed.wsp")
	g.write("cut.wsp", b[:len(b)-66])
	g.fail(4, "corrupted", "decrypt", "cut.wsp", "--from", "@jack")

	g.fail(4, "isn't signed by the expected key", "decrypt", "signed.wsp", "--from", "@tim")
	g.fail(1, "can't sign as @tim", "encrypt", "a.txt", "-t", "@jack", "-s", "@tim", "-o", "x.wsp")

	// One of the keys of tim is enough.
	g.ssh("rsa")
	g.ok("encrypt", "a.txt", "-t", "@jack", "-s", "@tim", "-o", "tim.wsp")
	g.ok("decrypt", "tim.wsp", "--from", "@tim")

	// A local key can be the private one, and its path isn't leaked.
	g.ok("encrypt", "a.txt", "-t", "@jack", "-s", "~/.ssh/ed25519", "-o", "local.wsp")
	g.ok("decrypt", "local.wsp", "--from", "~/.ssh/ed25519.pub")
	g.False(strings.Contains(g.read("local.wsp"), ".ssh"))
}

func TestInspect(t *testing.T) {
	g := setup(t)
	g.write("a.txt", "hello")
	g.ok("encrypt", "a.txt", "-t", "@tim", "-t", "@jack:ed25519", "-s", "@jack")

	out := g.ok("inspect", "a.txt.wsp")
	for _, s := range []string{"claims to be @jack", "@tim", "@jack:ed25519", "ecdsa-p256", "rsa"} {
		g.Has(out, s)
	}

	res := inspectResult{}
	g.E(json.Unmarshal([]byte(g.ok("inspect", "a.txt.wsp", "--json")), &res))
	g.Eq(res.Format, 11)
	g.True(res.Compressed)
	g.Eq(res.Signer.Label, "@jack")
	g.Len(res.Recipients, 3)
}

func TestFindIdentity(t *testing.T) {
	g := setup(t)
	g.write("a.txt", "hello")
	g.write("locked", g.key("ed25519_passphrase"))
	g.write("locked.pub", g.key("ed25519_passphrase.pub"))
	g.ok("encrypt", "a.txt", "-t", "locked.pub", "-o", "locked.wsp")
	g.ok("encrypt", "a.txt", "-t", "@jack", "-o", "jack.wsp")

	// The wrong key doesn't ask for the passphrase.
	g.fail(3, "not a recipient", "decrypt", "jack.wsp", "-k", "locked")
	g.Len(g.prompts, 0)

	g.fail(1, "agent add", "decrypt", "locked.wsp", "-k", "locked")

	g.answers = []string{"wrong", "test"}
	g.Eq(g.ok("decrypt", "locked.wsp", "-k", "locked"), "hello")

	g.answers = []string{"1", "2", "3", "test"}
	g.fail(1, "wrong passphrase", "decrypt", "locked.wsp", "-k", "locked")
	g.answers = nil

	t.Setenv(envPassphrase, "test")
	g.Eq(g.ok("decrypt", "locked.wsp", "-k", "locked"), "hello")

	t.Setenv(envKeyPath, "locked")
	g.Eq(g.ok("decrypt", "locked.wsp"), "hello")
	t.Setenv(envKeyPath, "")

	t.Setenv(envKey, g.key("ed25519_passphrase"))
	g.Eq(g.ok("decrypt", "locked.wsp"), "hello")
	// The other keys are still used.
	g.Eq(g.ok("decrypt", "jack.wsp"), "hello")
	t.Setenv(envKey, "")

	const pass = "plunging ravioli tweak sandbar yodel"
	key, err := whisper.DeterministicKey(pass)
	g.E(err)
	g.write("dtm.pub", key.PublicKey().String())
	g.ok("encrypt", "a.txt", "-t", "dtm.pub", "-o", "dtm.wsp")
	t.Setenv(envDTMKey, pass)
	g.Eq(g.ok("decrypt", "dtm.wsp"), "hello")
	t.Setenv(envDTMKey, "passwordpassword1234")
	g.fail(1, "too weak", "decrypt", "dtm.wsp")
}

func TestUsage(t *testing.T) {
	g := setup(t)
	g.write("a.txt", "hello")
	g.ok("encrypt", "a.txt", "-t", "@jack")

	g.Has(g.ok(), "Team secrets")
	g.Eq(g.ok(), g.ok("--help"))
	g.Has(g.ok("--help"), "vault")
	g.Has(g.ok("--help"), "https://github.com/ysmood/whisper")
	g.Has(g.ok("vault"), "update-keys")
	g.Has(g.ok("encrypt", "--help"), "--to")

	g.fail(2, "Did you mean: whisper encrypt", "encrpt")
	g.fail(2, "Try: whisper decrypt a.txt.wsp", "a.txt.wsp")
	g.fail(2, "Try: whisper encrypt a.txt", "a.txt")
	g.fail(2, "whisper --help", "-e", "@jack", "a.txt")
	g.fail(2, "unknown command", "vault", "encrpt")
	g.fail(2, "unexpected argument", "vault", "status", "x")
	g.fail(2, "missing <path>", "key", "generate")

	// The errors are short.
	_, _, errOut := g.run("encrypt", "--bad")
	g.Eq(strings.Count(errOut, "\n"), 2)

	version := g.ok("version")
	g.Eq(strings.Count(version, "\n"), 1)
	g.Eq(g.ok("--version"), version)
	g.Eq(g.ok("-v"), version)

	for _, shell := range []string{"bash", "zsh", "fish", "pwsh"} {
		g.Has(g.ok("completion", shell), "generate-shell-completion")
	}
}

func TestSkill(t *testing.T) {
	g := setup(t)

	out := g.ok("skill")
	g.True(strings.HasPrefix(out, "---"))
	g.Has(out, "name: whisper-cli")
	g.Has(out, "# whisper CLI")
	g.Has(out, "# Vault reference")

	g.Has(g.ok("--help"), "skill")
	g.fail(2, "unexpected argument", "skill", "x")
}

func TestKey(t *testing.T) {
	g := setup(t)

	g.ok("key", "generate", "k1", "--no-passphrase", "--comment", "me")
	g.Has(g.read("k1.pub"), " me\n")
	g.fail(1, "already exists", "key", "generate", "k1", "--no-passphrase")

	if runtime.GOOS != "windows" {
		stat, err := os.Stat("k1")
		g.E(err)
		g.Eq(stat.Mode().Perm(), os.FileMode(0o600))
	}

	g.fail(1, "--no-passphrase", "key", "generate", "k2")
	g.fail(2, "needs a passphrase", "key", "generate", "k2", "--deterministic", "--no-passphrase")
	g.answers = []string{"a", "b"}
	g.fail(1, "different", "key", "generate", "k2")
	g.answers = []string{""}
	g.fail(2, "empty", "key", "generate", "k2")
	g.answers = []string{"passwordpassword"}
	g.fail(1, "too weak", "key", "generate", "k2", "--deterministic")
	g.False(g.PathExists("k2"))
	g.False(g.PathExists("k2.pub"))

	const pass = "plunging ravioli tweak sandbar yodel"
	for _, name := range []string{"k2", "k3"} {
		g.answers = []string{pass, pass}
		g.ok("key", "generate", name, "--deterministic")
	}
	g.Eq(g.read("k2.pub"), g.read("k3.pub"))

	// A private key without its public key file next to it isn't listed, and the other way around.
	g.write("home/.ssh/other.pub", g.key("p384.pub"))
	out := g.ok("key", "list")
	g.Eq(strings.Count(out, "\n"), 1)
	g.Has(out, "ed25519")

	g.Eq(strings.Count(g.ok("key", "show", "@tim"), "SHA256"), 2)
	g.Eq(strings.Count(g.ok("key", "show", "@tim:ssh-rsa"), "SHA256"), 1)
	g.Has(g.ok("key", "show", "@tim", "--json"), `"label": "@tim"`)
}

func TestKeyCache(t *testing.T) {
	g := setup(t)

	g.ok("key", "show", "@jack")
	g.ok("key", "show", "@jack:ed25519")
	g.Eq(g.requests, 1)

	// A failure isn't cached.
	g.fail(1, "404", "key", "show", "@new")
	g.remote["https://github.com/new.keys"] = g.key("p384.pub")
	g.ok("key", "show", "@new")
	g.Eq(g.requests, 3)

	g.remote["https://github.com/jack.keys"] = g.key("p521.pub")
	g.Has(g.ok("key", "show", "@jack"), "ed25519")
	g.ok("key", "refresh", "@jack")
	g.Has(g.ok("key", "show", "@jack"), "p521")
	g.Eq(g.requests, 4)

	// All of them.
	g.ok("key", "refresh")
	g.Eq(g.requests, 6)
	g.fail(2, "isn't a remote key", "key", "refresh", "local")

	// It expires after a day.
	path, err := keyCachePath("@jack")
	g.E(err)
	cached, _ := readKeyCache(path)
	cached.Fetched = time.Now().Add(-25 * time.Hour)
	b, err := json.Marshal(cached)
	g.E(err)
	g.write(path, string(b))
	g.ok("key", "show", "@jack")
	g.Eq(g.requests, 7)

	// A broken cache is ignored.
	g.write(path, "{")
	g.ok("key", "show", "@jack")
	g.Eq(g.requests, 8)
}

func TestVault(t *testing.T) {
	g := setup(t)
	g.write("whisper.json", `{"version": 2, "files": {"s": ["@jack"], "t.txt": ["@tim"]}}`)
	g.write("s/a.env", "A=1\n")
	g.write("t.txt", "t")

	g.fail(5, "whisper vault encrypt", "vault", "status")
	_, _, errOut := g.run("vault", "encrypt")
	g.Has(errOut, "[encrypted] s/a.env")
	g.Has(errOut, "no salt")
	g.Has(errOut, "2 encrypted, 0 unchanged.")
	g.Eq(g.ok("vault", "status"), "")
	g.Has(g.ok("vault", "status", "--json"), `"state": "unchanged"`)

	// Only the files for jack are decrypted.
	g.E(os.RemoveAll("s"))
	g.E(os.Remove("t.txt"))
	g.ok("vault", "decrypt")
	g.Eq(g.read("s/a.env"), "A=1\n")
	g.False(g.PathExists("t.txt"))

	g.write("s/a.env", "A=2\n")
	g.fail(1, "--force", "vault", "decrypt")
	g.answers = []string{"n"}
	g.fail(1, "s/a.env", "vault", "decrypt")
	g.Eq(g.read("s/a.env"), "A=2\n")
	g.answers = []string{"y"}
	g.ok("vault", "decrypt")
	g.Eq(g.read("s/a.env"), "A=1\n")
	g.write("s/a.env", "A=2\n")
	g.ok("vault", "decrypt", "--force")
	g.Eq(g.read("s/a.env"), "A=1\n")

	t.Setenv(envSalt, "salt")
	g.ok("vault", "encrypt")
	t.Setenv(envSalt, "")
	g.fail(1, envSalt, "vault", "encrypt")
	t.Setenv(envSalt, "salt")

	// The config can be anywhere.
	t.Chdir("home")
	g.ok("vault", "status", "--config", "../whisper.json")
	g.fail(1, "--config", "vault", "status")
	t.Chdir("..")

	g.write("whisper.json", `{"version": 2, "files": {"s": ["@jack"]}}`)
	code, out, _ := g.run("vault", "status")
	g.Eq(code, 5)
	g.Has(out, "unlisted  t.txt")
	g.ok("vault", "encrypt", "--prune")
	g.False(g.PathExists("vault/t.txt.wsp"))

	g.write("whisper.json", `{"files": {"s": ["@jack"]}}`)
	g.fail(1, "whisper migrate", "vault", "status")
}

func TestVaultVerify(t *testing.T) {
	g := setup(t)
	t.Setenv(envSalt, "salt")
	g.write("whisper.json", `{"version": 2, "files": {"a.env": ["@jack"], "t.txt": ["@tim"]}}`)
	g.write("a.env", "A=1\n")
	g.write("t.txt", "t")
	g.ok("vault", "encrypt")

	code, out, errOut := g.run("vault", "verify")
	g.Eq(code, 0)
	g.Has(out, "skipped  t.txt  not a recipient")
	g.Eq(errOut, "1 verified, 0 mismatched, 0 out of date, 1 for others.\n")
	g.Has(g.ok("vault", "verify", "--json"), `"state": "verified"`)

	digest := g.read("vault/a.env.wsp.digest")
	g.write("vault/a.env.wsp.digest", "A=0000000000000000\n"+strings.SplitAfter(digest, "\n")[1])
	code, out, errOut = g.run("vault", "verify")
	g.Eq(code, 4)
	g.Has(out, "mismatch  a.env")
	g.Has(errOut, "Don't trust the diff")

	g.write("vault/a.env.wsp.digest", digest)
	g.write("whisper.json", `{"version": 2, "files": {"a.env": ["@jack", "@tim"], "t.txt": ["@tim"]}}`)
	g.fail(5, "whisper vault encrypt", "vault", "verify")

	g.write("whisper.json", `{"version": 2, "files": {"a.env": ["@jack"], "t.txt": ["@tim"]}}`)
	g.ssh("p521")
	g.fail(3, "0 verified", "vault", "verify", "--key", "home/.ssh/p521")

	t.Setenv(envSalt, "")
	g.fail(1, envSalt, "vault", "verify")
	g.E(os.RemoveAll("vault"))
	g.ok("vault", "encrypt")
	_, _, errOut = g.run("vault", "verify")
	g.Has(errOut, "anyone who can change the vault")
}

func TestVaultLock(t *testing.T) {
	g := setup(t)
	g.write("a.txt", "a")
	g.write("whisper.json", `{"version": 2, "files": {"a.txt": ["@jack"]}}`)
	g.fail(1, "lockFile", "vault", "update-keys")

	g.write("whisper.json", `{"version": 2, "files": {"a.txt": ["@jack"]}, "lockFile": "vault/whisper.lock"}`)
	g.ok("vault", "encrypt")

	g.remote["https://github.com/jack.keys"] += g.key("p521.pub")
	g.ok("key", "refresh")
	g.ok("vault", "status")

	code, _, errOut := g.run("vault", "update-keys")
	g.Eq(code, 0)
	g.Has(errOut, "+ @jack ecdsa-p521")
	g.fail(5, "", "vault", "status")
	g.ok("vault", "encrypt")
	g.ok("vault", "status")
}

func TestAgent(t *testing.T) {
	g := setup(t)
	g.write("a.txt", "hello")
	g.write("locked", g.key("ed25519_passphrase"))
	g.write("locked.pub", g.key("ed25519_passphrase.pub"))
	g.ok("encrypt", "a.txt", "-t", "locked.pub")
	addr := os.Getenv(envAgentAddr)

	g.Has(g.ok("agent", "status", "--json"), `"running": false`)
	g.ok("agent", "stop")
	g.fail(1, "whisper agent start", "agent", "remove")

	g.ok("agent", "start")
	g.Cleanup(func() {
		t.Setenv(envAgentAddr, addr)
		_, _, _ = g.run("agent", "stop")
	})
	g.ok("agent", "start")
	g.fail(3, "not a recipient", "decrypt", "a.txt.wsp")

	g.answers = []string{"wrong", "test"}
	g.ok("agent", "add", "locked")
	g.Len(g.prompts, 2)
	g.Has(g.ok("agent", "status"), "locked")
	g.Has(g.ok("key", "list"), "in agent")

	// No passphrase is needed anymore.
	g.Eq(g.ok("decrypt", "a.txt.wsp"), "hello")
	g.Eq(g.ok("decrypt", "a.txt.wsp", "-k", "locked"), "hello")
	g.ok("encrypt", "a.txt", "-t", "@jack", "-s", "locked.pub", "-o", "signed.wsp")
	g.ok("decrypt", "signed.wsp", "--from", "locked.pub")
	g.Len(g.prompts, 2)

	g.ok("agent", "remove", "locked")
	g.fail(3, "not a recipient", "decrypt", "a.txt.wsp")
	g.fail(1, "doesn't have the key", "agent", "remove", "locked")

	g.ok("agent", "stop")
	g.Has(g.ok("agent", "status", "--json"), `"running": false`)

	// Adding a key starts it.
	g.answers = []string{"test"}
	g.ok("agent", "add", "locked")
	g.ok("agent", "remove")
	g.Has(g.ok("agent", "status", "--json"), `"keys": []`)

	// Stop it before the address changes.
	g.ok("agent", "stop")

	t.Setenv(envAgentAddr, filepath.Join(g.dir, strings.Repeat("a", 100)))
	g.fail(1, "the agent address", "agent", "start")
}
