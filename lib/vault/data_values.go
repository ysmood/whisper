package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/lexer"
	"github.com/goccy/go-yaml/parser"
	"github.com/goccy/go-yaml/token"
	"github.com/pelletier/go-toml/v2"
)

// dataParser returns the function to parse the file based on its extension, or nil if it's not supported.
func dataParser(path string) func(content []byte) (any, error) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		return parseJSON
	case ".toml":
		return parseTOML
	case ".yaml", ".yml":
		return parseYAML
	default:
		return nil
	}
}

func parseJSON(content []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(content))
	// A float64 can't hold all the digits of a large number.
	decoder.UseNumber()

	var v any

	err := decoder.Decode(&v)
	if err != nil {
		return nil, err
	}

	_, err = decoder.Token()
	if !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected data after the JSON value")
	}

	return v, nil
}

func parseTOML(content []byte) (any, error) {
	v := map[string]any{}
	err := toml.Unmarshal(content, &v)

	return v, err
}

// parseYAML returns a list if there is more than one document in the content. Empty documents are ignored.
func parseYAML(content []byte) (any, error) {
	docs := []any{}

	for _, part := range splitYAML(string(content)) {
		v, err := parseYAMLDocument(part)
		if err != nil {
			return nil, err
		}

		if v != nil {
			docs = append(docs, v)
		}
	}

	if len(docs) == 1 {
		return docs[0], nil
	}

	return docs, nil
}

func parseYAMLDocument(content string) (any, error) {
	tokens := lexer.Tokenize(content)
	if isYAMLTooDeep(tokens) {
		return nil, errors.New("the content is nested too deeply")
	}

	file, err := parser.Parse(tokens, 0)
	if err != nil {
		return nil, err
	}

	if len(file.Docs) > 1 {
		return nil, errors.New("unexpected document")
	}

	var v any

	if len(file.Docs) == 1 && file.Docs[0].Body != nil {
		err = yaml.NodeToValue(file.Docs[0].Body, &v)
		if err != nil {
			return nil, err
		}
	}

	if v == nil && !isEmptyYAML(content) {
		return nil, errors.New("unexpected content")
	}

	return v, nil
}

const maxYAMLDepth = 1000

// isYAMLTooDeep protects the parser, its time is quadratic to the depth.
// It ignores the depth by indentation, because that is limited by the size of the content.
func isYAMLTooDeep(tokens token.Tokens) bool {
	flow, entries, line := 0, 0, 0

	for _, t := range tokens {
		switch t.Type {
		case token.SequenceStartType, token.MappingStartType:
			flow++
		case token.SequenceEndType, token.MappingEndType:
			flow--
		case token.SequenceEntryType:
			// Such as "- - - a".
			if t.Position.Line != line {
				entries, line = 0, t.Position.Line
			}

			entries++
		default:
		}

		if flow+entries > maxYAMLDepth {
			return true
		}
	}

	return false
}

// splitYAML into documents. The parser ignores everything after an empty document without an error,
// so the changes of the values there would be hidden. A marker is always at the start of a line,
// and it can't be a part of a value.
func splitYAML(content string) []string {
	docs := []string{}
	start, offset := 0, 0

	for line := range strings.Lines(content) {
		next := offset + len(line)

		switch {
		case isYAMLMarker(line, "..."):
			docs = append(docs, content[start:offset])
			start = next
		case isYAMLMarker(line, "---"):
			docs = append(docs, content[start:offset])
			start = offset
		}

		offset = next
	}

	return append(docs, content[start:])
}

func isYAMLMarker(line, marker string) bool {
	rest, ok := strings.CutPrefix(line, marker)
	return ok && (rest == "" || strings.ContainsAny(rest[:1], " \t\r\n"))
}

// isEmptyYAML reports whether the document only has comments.
func isEmptyYAML(content string) bool {
	for line := range strings.Lines(content) {
		if isYAMLMarker(line, "---") {
			line = line[len("---"):]
		}

		line = strings.TrimSpace(line)
		if line != "" && line[0] != '#' {
			return false
		}
	}

	return true
}

// dataValuesDigest returns a line for each value in the JSON, TOML, or YAML content, such as "db.ports[0]=<hash>",
// so that a diff of the result shows which values changed without exposing them.
// The path of the value is part of the hash, so the same value at different paths has different hashes.
//
// The keys are sorted, so a change of the order, the format, or the comments doesn't change the result.
// It returns false if the content is invalid, it isn't an object or a list, or the result would be too large.
func dataValuesDigest(salt, content []byte, parse func([]byte) (any, error)) ([]byte, bool) {
	v, err := parse(bytes.TrimPrefix(content, []byte("\xef\xbb\xbf")))
	if err != nil {
		// Don't return the error, it can have a part of the content.
		return nil, false
	}

	switch v.(type) {
	case map[string]any, []any:
	default:
		return nil, false
	}

	w := &dataWriter{salt: salt}
	if !w.write("", v) {
		return nil, false
	}

	return w.out.Bytes(), true
}

type dataWriter struct {
	salt []byte
	out  bytes.Buffer
}

// The paths of deeply nested data can be much larger than the data itself.
const maxDataPathSize = 4096

// write returns false if the value can't be represented, or the result is too large.
func (w *dataWriter) write(path string, value any) bool {
	if len(path) > maxDataPathSize || w.out.Len() > maxValuesSize {
		return false
	}

	switch v := value.(type) {
	case map[string]any:
		return w.writeMap(path, v)

	case []any:
		if len(v) == 0 {
			w.writeLine(path, "[]")
		}

		for i, item := range v {
			if !w.write(fmt.Sprintf("%s[%d]", path, i), item) {
				return false
			}
		}

	case string:
		// The quote makes it different from the other types, such as "1" and 1.
		w.writeLine(path, `"`+v)

	case time.Time:
		// Its String method depends on the time zone of the machine.
		w.writeLine(path, v.Format(time.RFC3339Nano))

	case nil:
		w.writeLine(path, "null")

	default:
		w.writeLine(path, fmt.Sprint(v))
	}

	return true
}

func (w *dataWriter) writeMap(path string, object map[string]any) bool {
	if len(object) == 0 {
		w.writeLine(path, "{}")
	}

	for _, key := range slices.Sorted(maps.Keys(object)) {
		name := dataKey(key)
		if path != "" {
			name = path + "." + name
		}

		if !w.write(name, object[key]) {
			return false
		}
	}

	return true
}

func (w *dataWriter) writeLine(path, value string) {
	// Only an empty root has no path.
	if path == "" {
		return
	}

	w.out.WriteString(path + "=" + saltedHash(w.salt, path+"="+value) + "\n")
}

var bareDataKey = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// dataKey quotes the key if it has special characters, so that it can't be mistaken for a path or another line.
func dataKey(key string) string {
	if bareDataKey.MatchString(key) {
		return key
	}

	return strconv.QuoteToASCII(key)
}
