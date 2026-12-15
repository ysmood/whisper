package vault

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/ysmood/got"
)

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
