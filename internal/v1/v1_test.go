package v1_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/ysmood/got"
	v1 "github.com/ysmood/whisper/v2/internal/v1"
	whisper "github.com/ysmood/whisper/v2/lib"
	"github.com/ysmood/whisper/v2/lib/vault"
)

// The files in testdata were created by whisper v0.13.2 .
var keyNames = []string{"ed25519", "p256", "p384", "p521", "rsa"}

func private(g got.G, path string) *whisper.PrivateKey {
	g.Helper()
	key, err := whisper.ParsePrivateKey(g.Read(path).Bytes(), "")
	g.E(err)
	return key
}

func TestDecrypt(t *testing.T) {
	g := got.T(t)

	for _, name := range []string{"plain", "compressed", "signed"} {
		data := g.Read(filepath.Join("testdata", name+".wsp")).Bytes()
		g.True(v1.IsOld(data))

		f, err := v1.Parse(data)
		g.E(err)
		g.Eq(f.Signed, name == "signed")

		for _, key := range keyNames {
			out, err := f.Decrypt(private(g, filepath.Join("testdata", key)))
			g.Desc("%s %s", name, key).E(err)
			g.Eq(string(out), "hello from v1\n")
		}

		other := private(g, filepath.Join("..", "..", "lib", "testdata", "ed25519_2"))
		g.False(f.IsRecipient(other.PublicKey()))
		_, err = f.Decrypt(other)
		g.Is(err, whisper.ErrNotRecipient)
	}

	// The signature is cut off, v0.13.2 didn't detect it.
	signed := g.Read("testdata/signed.wsp").Bytes()
	f, err := v1.Parse(signed[:len(signed)-66])
	g.E(err)
	_, err = f.Decrypt(private(g, "testdata/ed25519"))
	g.Is(err, v1.ErrMalformed)
}

func TestParse(t *testing.T) {
	g := got.T(t)

	g.False(v1.IsOld([]byte("wsp\x02")))
	g.False(v1.IsOld([]byte("{}")))
	g.False(v1.IsOld(nil))

	_, err := v1.Parse([]byte{9})
	g.Has(err.Error(), "v0.11.1")
	_, err = v1.Parse([]byte{8})
	g.Has(err.Error(), "v0.10.3")
	_, err = v1.Parse([]byte{5})
	g.Err(err)
	_, err = v1.Parse(nil)
	g.Err(err)
}

func FuzzDecrypt(f *testing.F) {
	g := got.T(f)
	key := private(g, "testdata/ed25519")

	for _, name := range []string{"plain", "compressed", "signed"} {
		f.Add(g.Read(filepath.Join("testdata", name+".wsp")).Bytes())
	}

	f.Fuzz(func(_ *testing.T, b []byte) {
		file, err := v1.Parse(b)
		if err == nil {
			_, _ = file.Decrypt(key)
		}
	})
}

func TestConvertConfig(t *testing.T) {
	g := got.T(t)

	converted, err := v1.ConvertConfig([]byte(`{
  "$schema": "https://raw.githubusercontent.com/ysmood/whisper/main/batch_schema.json",
  "files": {
    "z": ["@jack"],
    "a": ["$b"]
  },
  "groups": {"$b": ["@tim"]},
  "excludeFiles": ["secrets/a", "x/", "[1]*"]
}`))
	g.E(err)
	g.Eq(string(converted), `{
  "$schema": "https://raw.githubusercontent.com/ysmood/whisper/main/vault_schema.json",
  "version": 2,
  "files": {
    "z": ["@jack"],
    "a": ["$b"]
  },
  "groups": {"$b": ["@tim"]},
  "exclude": ["secrets/a*","x/*","\\[1]\\**"],
  "outDir": "."
}
`)

	_, err = vault.ParseConfig(converted)
	g.E(err)

	get := func(conf, name string) string {
		converted, err := v1.ConvertConfig([]byte(conf))
		g.E(err)
		all := map[string]json.RawMessage{}
		g.E(json.Unmarshal(converted, &all))
		return string(bytes.TrimSpace(all[name]))
	}

	// The folder doesn't change.
	g.Eq(get(`{"files": {"a": ["@jack"]}, "outDir": "x"}`, "outDir"), `"x"`)
	g.Eq(get(`{"files": {"a": ["@jack"]}, "outDir": ""}`, "outDir"), `"."`)
	// The names of the fields were case-insensitive.
	g.Eq(get(`{"files": {"a": ["@jack"]}, "outdir": "x"}`, "outDir"), `"x"`)

	for conf, msg := range map[string]string{
		`{"files": {"a": ["@jack"]}, "admin": [], "x": 1}`:       `"admin", "x"`,
		`{"files": {"a": ["@jack"]}, "outDir": "", "outdir":""}`: "twice",
		`{"files": {"a": []}}`:                                   "nobody",
		`[]`:                                                     "failed to parse",
		`{"files": {}} x`:                                        "failed to parse",
	} {
		_, err := v1.ConvertConfig([]byte(conf))
		g.Desc("%s", conf).Err(err)
		g.Desc("%s", conf).Has(err.Error(), msg)
	}
}
