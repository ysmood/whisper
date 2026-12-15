package whisper_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ysmood/got"
	whisper "github.com/ysmood/whisper/v2/lib"
	"golang.org/x/crypto/ssh"
)

func TestPublicKey(t *testing.T) {
	g := got.T(t)

	key := public(g, "ed25519_passphrase")
	// The same as the output of "ssh-keygen -lf".
	g.Eq(key.Fingerprint(), "SHA256:jRJjk0kvWjHiDqRNpiJIjTozrZ/DQsB4Kn9N4mueDLw")
	g.Eq(key.ID().String(), "SHA256:jRJjk0kvWj")
	g.Eq(key.Type().String(), "ed25519")

	for _, name := range keyNames {
		key := public(g, name)
		g.True(key.Equal(private(g, name).PublicKey()))
		g.True(strings.HasPrefix(g.Read("testdata/"+name+".pub").String(), key.String()))

		again, err := whisper.UnmarshalPublicKey(key.Marshal())
		g.E(err)
		g.True(again.Equal(key))
	}

	g.Eq(whisper.PublicKey{}.String(), "")
}

func TestParsePublicKeys(t *testing.T) {
	g := got.T(t)

	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	g.E(err)
	_, err = whisper.NewPublicKey(p224.Public())
	g.Is(err, whisper.ErrUnsupportedKey)

	security := "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIJRN/OpJnIRNhhtlQfLLw0" +
		"+GyVLCgFGUMNDBqHvqUGWWAAAABHNzaDo= token"

	keys, err := whisper.ParsePublicKeys([]byte("# comment\n\n" + security + "\nbad line\n" +
		public(g, "rsa").String() + " a b\n" + public(g, "p256").String()))
	g.E(err)
	g.Len(keys, 2)
	g.Eq(keys[0].Type(), whisper.KeyRSA)
	g.Eq(keys[0].Comment, "a b")
	g.Eq(keys[1].Type(), whisper.KeyP256)

	for _, s := range []string{"", "Not Found", security} {
		_, err = whisper.ParsePublicKeys([]byte(s))
		g.Desc("%q", s).Err(err)
	}
}

func TestParsePrivateKey(t *testing.T) {
	g := got.T(t)

	for _, name := range []string{"ed25519_passphrase", "p256_passphrase"} {
		data := g.Read("testdata/" + name).Bytes()

		_, err := whisper.ParsePrivateKey(data, "")
		g.Is(err, whisper.ErrPassphraseRequired)

		_, err = whisper.ParsePrivateKey(data, "wrong")
		g.Is(err, whisper.ErrWrongPassphrase)

		_, err = whisper.ParsePrivateKey(data, "test")
		g.E(err)
	}

	// The public key is readable without the passphrase.
	pub, err := whisper.PublicKeyOf(g.Read("testdata/ed25519_passphrase").Bytes())
	g.E(err)
	g.True(pub.Equal(public(g, "ed25519_passphrase")))

	// The passphrase is ignored if it's not needed.
	_, err = whisper.ParsePrivateKey(g.Read("testdata/rsa").Bytes(), "test")
	g.E(err)

	_, err = whisper.ParsePrivateKey([]byte("invalid"), "")
	g.Err(err)
}

func TestDeterministicPassphrase(t *testing.T) {
	g := got.T(t)

	for _, weak := range []string{
		"", "short", "7gK2pXq9LmT4vRz", "aaaaaaaaaaaaaaaa", "1234567890123456", "abcd1234abcd1234",
		"passwordpassword", "passwordpassword1234", "qwertyuiopasdfgh",
	} {
		g.Desc("%q", weak).Is(whisper.CheckDeterministicPassphrase(weak), whisper.ErrWeakPassphrase)

		_, _, err := whisper.GenerateKey(whisper.GenerateOptions{Deterministic: true, Passphrase: weak})
		g.Desc("%q", weak).Is(err, whisper.ErrWeakPassphrase)
	}

	for _, strong := range []string{"7gK2pXq9LmT4vRz8", "plunging ravioli tweak sandbar yodel", "密码必须足够随机才能保护你的私钥安全"} {
		g.Desc("%q", strong).E(whisper.CheckDeterministicPassphrase(strong))
	}
}

func TestDeterministicKey(t *testing.T) {
	g := got.T(t)

	const pass = "plunging ravioli tweak sandbar yodel"

	// The output of v1. If this changes, people lose their keys.
	const want = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAHE9rQvaSJ5UcnALL7Oc0SoeHxdVf5h3al1/+2UfnkV c"

	prv, pub, err := whisper.GenerateKey(whisper.GenerateOptions{Deterministic: true, Passphrase: pass, Comment: "c"})
	g.E(err)
	g.Eq(string(pub), want+"\n")

	key, err := whisper.ParsePrivateKey(prv, pass)
	g.E(err)

	derived, err := whisper.DeterministicKey(pass)
	g.E(err)
	g.True(key.PublicKey().Equal(derived.PublicKey()))
}

func TestGenerateKey(t *testing.T) {
	g := got.T(t)

	for _, pass := range []string{"", "pass"} {
		prv, pub, err := whisper.GenerateKey(whisper.GenerateOptions{Passphrase: pass, Comment: "me"})
		g.E(err)

		key, err := whisper.ParsePrivateKey(prv, pass)
		g.E(err)

		_, comment, _, _, err := ssh.ParseAuthorizedKey(pub)
		g.E(err)
		g.Eq(comment, "me")

		keys, err := whisper.ParsePublicKeys(pub)
		g.E(err)
		g.True(keys[0].Equal(key.PublicKey()))
	}
}

func TestKeyRef(t *testing.T) {
	g := got.T(t)

	for s, want := range map[string]whisper.KeyRef{
		"a/b.pub":                       {Source: "a/b.pub"},
		"@jack":                         {Remote: true, Source: "jack"},
		"@jack:ed25519":                 {Remote: true, Source: "jack", Selector: "ed25519"},
		"@jack_corp":                    {Remote: true, Source: "jack_corp"},
		"@https://a.com:8443/x.keys":    {Remote: true, Source: "https://a.com:8443/x.keys"},
		"@https://a.com/x.keys#ed25519": {Remote: true, Source: "https://a.com/x.keys", Selector: "ed25519"},
	} {
		ref, err := whisper.ParseKeyRef(s)
		g.E(err)
		g.Eq(ref, want)
		g.Eq(ref.String(), s)
	}

	for _, s := range []string{"", "@", "@../x", "@a/b", "@http://a.com/x.keys", "@https://", "@https://u:p@a.com/x"} {
		_, err := whisper.ParseKeyRef(s)
		g.Desc("%q", s).Is(err, whisper.ErrInvalidKeyRef)
	}

	ref, _ := whisper.ParseKeyRef("@jack:ecdsa")
	g.Eq(ref.URL(), "https://github.com/jack.keys")

	keys, err := ref.Select([]whisper.PublicKey{public(g, "rsa"), public(g, "p256"), public(g, "p384")})
	g.E(err)
	g.Len(keys, 2)
	g.Eq(keys[0].Label, "@jack:ecdsa")

	_, err = ref.Select([]whisper.PublicKey{public(g, "rsa")})
	g.Is(err, whisper.ErrKeyNotFound)
}

func TestFetchPublicKeys(t *testing.T) {
	g := got.T(t)

	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	defer server.Close()

	plain := httptest.NewServer(mux)
	defer plain.Close()

	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(public(g, "rsa").String() + "\n" + public(g, "p256").String() + "\n"))
	})
	mux.HandleFunc("/empty", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/large", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("#\n", 1<<20)))
	})
	mux.HandleFunc("/downgrade", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/ok", http.StatusFound)
	})

	fetch := func(path string) ([]whisper.PublicKey, error) {
		ref, err := whisper.ParseKeyRef("@" + server.URL + path)
		g.E(err)
		return whisper.FetchPublicKeys(t.Context(), server.Client(), ref)
	}

	keys, err := fetch("/ok")
	g.E(err)
	g.Len(keys, 2)

	for _, path := range []string{"/empty", "/large", "/missing", "/downgrade"} {
		_, err := fetch(path)
		g.Desc("%s", path).Err(err)
	}

	_, err = whisper.FetchPublicKeys(t.Context(), server.Client(), whisper.KeyRef{Source: "local"})
	g.Err(err)
}
