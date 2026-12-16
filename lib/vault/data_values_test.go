package vault

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ysmood/got"
)

var dataSalt = []byte("salt")

// dataDigest returns the digest, and replaces the hashes of the values with the values.
func dataDigest(g got.G, file, content string, values ...string) string {
	g.Helper()

	out, ok := dataValuesDigest(dataSalt, []byte(content), dataParser(file))
	g.Desc("%s", content).True(ok)

	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	for i, line := range lines {
		path, _, _ := strings.Cut(line, "=")
		for _, v := range values {
			if line == path+"="+saltedHash(dataSalt, path+"="+v) {
				lines[i] = path + "=" + v
			}
		}
	}

	return strings.Join(lines, "\n")
}

func TestDataValuesDigest(t *testing.T) {
	g := got.T(t)

	values := []string{`"hunter2`, "5432", `"5432`, "1.5", "true", "null", "[]", "{}", `"a`, `"b`, "12345678901234567890"}

	// The same data has the same digest in all the formats.
	want := strings.Join([]string{
		`db.password="hunter2`,
		`db.port=5432`,
		`db.ratio=1.5`,
		`empty_list=[]`,
		`empty_map={}`,
		`on=true`,
		`servers[0].name="a`,
		`servers[1].name="b`,
		`version="5432`,
	}, "\n")

	g.Eq(dataDigest(g, "a.json", `{
		"version": "5432", "on": true, "empty_map": {}, "empty_list": [],
		"db": {"port": 5432, "password": "hunter2", "ratio": 1.5},
		"servers": [{"name": "a"}, {"name": "b"}]
	}`, values...), want)

	g.Eq(dataDigest(g, "a.toml", `
		version = "5432" # comment
		"on" = true
		empty_map = {}
		empty_list = []
		[db]
		port = 5_432
		password = 'hunter2'
		ratio = 1.5
		[[servers]]
		name = "a"
		[[servers]]
		name = "b"
	`, values...), want)

	g.Eq(dataDigest(g, "a.yml", `
version: "5432" # comment
"on": true
empty_map: {}
empty_list: []
db: &db
  port: 5432
  password: hunter2
  ratio: 1.5
servers:
  - name: a
  - {name: b}
`, values...), want)

	// A large number keeps all of its digits.
	g.Eq(dataDigest(g, "a.json", `[12345678901234567890, null]`, values...), "[0]=12345678901234567890\n[1]=null")

	// The root of JSON can be empty.
	for _, s := range []string{"{}", "[]"} {
		g.Eq(dataDigest(g, "a.json", s), "")
	}
}

func TestDataValuesDigestYAML(t *testing.T) {
	g := got.T(t)

	// Aliases, merges, multi-line values, and keys that aren't strings.
	g.Eq(dataDigest(g, "a.yaml", `
base: &base {user: root}
prod:
  <<: *base
  key: |
    line 1
    line 2
5432: x
`, `"root`, "\"line 1\nline 2\n", `"x`),
		"5432=\"x\nbase.user=\"root\nprod.key=\"line 1\nline 2\n\nprod.user=\"root")

	// Many documents. The ones after an empty document aren't lost.
	for _, s := range []string{
		"a: 1\n---\na: 2\n",
		"---\n---\na: 1\n---\n# comment\n---\n\n--- # comment\na: 2\n",
		"---\na: 1\n...\n---\n...\n---\na: 2\n...\n",
		"--- {a: 1}\r\n---\r\n---\r\na: 2\r\n",
	} {
		g.Eq(dataDigest(g, "a.yaml", s, "1", "2"), "[0].a=1\n[1].a=2")
	}

	g.Eq(dataDigest(g, "a.yaml", "---\n---\na: 1\n", "1"), "a=1")
	g.Eq(dataDigest(g, "a.yaml", "a: |\n  ---\n  ...\nb: ---x\n", "\"---\n...\n", `"---x`), "a=\"---\n...\n\nb=\"---x")
	g.Eq(dataDigest(g, "a.yaml", "# comment\n"), "")

	// The time doesn't depend on the time zone of the machine.
	old := time.Local
	defer func() { time.Local = old }()

	const conf = "a: 2026-01-02T03:04:05+09:00\n"

	time.Local = time.FixedZone("JST", 9*60*60)
	a, _ := dataValuesDigest(nil, []byte(conf), parseYAML)
	time.Local = time.UTC
	b, _ := dataValuesDigest(nil, []byte(conf), parseYAML)
	g.Eq(string(a), string(b))
}

func TestDataValuesDigestKeys(t *testing.T) {
	g := got.T(t)

	// A key can't look like another path, or add a line.
	g.Eq(dataDigest(g, "a.json", `{"a.b": 1, "a": {"b": 1}, "x\n# digest: y": 1, "": 1, "é\u202e": 1}`, "1"),
		"\"\"=1\na.b=1\n\"a.b\"=1\n\"x\\n# digest: y\"=1\n\"\\u00e9\\u202e\"=1")
}

func TestDataValuesDigestInvalid(t *testing.T) {
	g := got.T(t)

	for _, c := range [][2]string{
		{"a.json", `{"a": }`},
		{"a.json", `{"a": 1} x`},
		{"a.json", `{"a": 1} {}`},
		{"a.json", `"secret"`},
		{"a.json", ``},
		{"a.toml", `a = `},
		{"a.toml", "a = 1\na = 2"},
		{"a.yaml", "a: [1"},
		{"a.yaml", "-----BEGIN KEY-----"},
		{"a.yaml", "just a secret"},
		{"a.yaml", "1: a\n\"1\": b"},
		{"a.yaml", "? {a: 1}\n: b"},
		{"a.yaml", "a: 1\n---\n...secret"},
		{"a.yaml", "a: 1\na: 2"},
		{"a.yaml", "a: *missing"},
	} {
		_, ok := dataValuesDigest(dataSalt, []byte(c[1]), dataParser(c[0]))
		g.Desc("%s", c[1]).False(ok)
	}

	for _, file := range []string{"a.txt", "json", "a.json5", ".env"} {
		g.Desc("%s", file).True(dataParser(file) == nil)
	}

	g.True(dataParser("A.JSON") != nil)

	// Aliases that expand to a huge amount of data.
	bomb := "a: &a [x,x,x,x,x,x,x,x,x]\n"
	for c := 'b'; c <= 'i'; c++ {
		prev := string(c - 1)
		bomb += string(c) + ": &" + string(c) + " [" + strings.TrimSuffix(strings.Repeat("*"+prev+",", 9), ",") + "]\n"
	}

	_, ok := dataValuesDigest(dataSalt, []byte(bomb), parseYAML)
	g.False(ok)

	// A small file can't create a huge digest.
	many := strings.Repeat("1,", 200000) + "1"
	for file, content := range map[string]string{
		"a.json": strings.Repeat("[", 1000) + many + strings.Repeat("]", 1000),
		"b.json": "[" + many + "]",
		"a.toml": strings.Repeat("a.", 100000) + "a=1",
		"a.yaml": strings.Repeat("[", 9000) + strings.Repeat("]", 9000),
		// Without the limit of the depth it takes minutes to parse them.
		"b.yaml": strings.Repeat("[", maxValuesSize),
		"c.yaml": strings.Repeat("- ", maxValuesSize/2),
	} {
		_, ok := dataValuesDigest(dataSalt, []byte(content), dataParser(file))
		g.Desc("%s", file).False(ok)
	}
}

func FuzzDataValuesDigest(f *testing.F) {
	for _, s := range []string{
		`{"a": [1, "x", {"b": null}]}`, "a = 1\n[b]\nc = 2026-01-02\n", "a: &x {b: 1}\nc: *x\n---\n- 1\n", "1: a\n? b\n", "---\n---\na: |\n  b\n...\nc: 'd'\n",
	} {
		f.Add([]byte(s))
	}

	// A line only has the path of the value and the hash.
	valid := regexp.MustCompile(`^(?:[A-Za-z0-9_.\-\[\]]|"(?:[^"\\\n]|\\.)*")+=[0-9a-f]{16}$`)

	f.Fuzz(func(t *testing.T, content []byte) {
		for _, file := range []string{"a.json", "a.toml", "a.yaml"} {
			a, ok := dataValuesDigest(nil, content, dataParser(file))
			b, again := dataValuesDigest(nil, content, dataParser(file))

			if ok != again || !bytes.Equal(a, b) {
				t.Fatal("the result isn't stable")
			}

			for line := range strings.Lines(string(a)) {
				if !valid.MatchString(strings.TrimSuffix(line, "\n")) {
					t.Fatalf("invalid line: %q", line)
				}
			}
		}
	})
}
