package legacy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ysmood/whisper/lib/vault"
)

const (
	oldSchema = "batch_schema.json"
	newSchema = "vault_schema.json"
)

// The fields of the old config. Their names are case-insensitive, because it was parsed by encoding/json .
var fields = []string{"$schema", "groups", "admins", "files", "excludeFiles", "outDir"}

type field struct {
	name  string
	value json.RawMessage
}

// ConvertConfig converts the config of v0.13 to the current version. It keeps the order of the fields, and the format of the values that don't change.
func ConvertConfig(data []byte) ([]byte, error) {
	list, err := parseFields(data)
	if err != nil {
		return nil, fmt.Errorf("failed to parse the old config: %w", err)
	}

	schema := []field{}
	others := []field{}
	hasOutDir := false

	for _, f := range list {
		switch f.name {
		case "$schema":
			f.value = bytes.Replace(f.value, []byte(oldSchema), []byte(newSchema), 1)
			schema = append(schema, f)

			continue

		case "excludeFiles":
			f.name = "exclude"

			f.value, err = convertExclude(f.value)
			if err != nil {
				return nil, err
			}

		case "outDir":
			// The default was the folder of the config.
			if v := strings.TrimSpace(string(f.value)); v == `""` || v == "null" {
				continue
			}

			hasOutDir = true
		}

		others = append(others, f)
	}

	if !hasOutDir {
		others = append(others, field{"outDir", json.RawMessage(`"."`)})
	}

	version := field{"version", json.RawMessage(fmt.Sprint(vault.ConfigVersion))}
	lines := []string{}

	for _, f := range append(append(schema, version), others...) {
		lines = append(lines, fmt.Sprintf("  %q: %s", f.name, f.value))
	}

	converted := []byte("{\n" + strings.Join(lines, ",\n") + "\n}\n")

	_, err = vault.ParseConfig(converted)
	if err != nil {
		return nil, fmt.Errorf("can't convert the old config: %w", err)
	}

	return converted, nil
}

func parseFields(data []byte) ([]field, error) {
	// It checks that there is nothing after the object.
	all := map[string]json.RawMessage{}

	err := json.Unmarshal(data, &all)
	if err != nil {
		return nil, err
	}

	decoder := json.NewDecoder(bytes.NewReader(data))

	_, err = decoder.Token()
	if err != nil {
		return nil, err
	}

	list := []field{}
	seen := map[string]bool{}
	unknown := []string{}

	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}

		f := field{}

		err = decoder.Decode(&f.value)
		if err != nil {
			return nil, err
		}

		key, _ := token.(string)

		for _, name := range fields {
			if strings.EqualFold(name, key) {
				f.name = name
			}
		}

		switch {
		case f.name == "":
			unknown = append(unknown, fmt.Sprintf("%q", key))
		case seen[f.name]:
			return nil, fmt.Errorf("the field %q is set twice", f.name)
		}

		seen[f.name] = true
		list = append(list, f)
	}

	if len(unknown) > 0 {
		return nil, fmt.Errorf("unknown fields: %s . Fix or remove them first, the old versions ignored them", strings.Join(unknown, ", "))
	}

	return list, nil
}

var patternEscaper = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`)

// The old versions exclude all the paths that start with the value, so "a/b" also excludes "a/bc.txt".
// The new patterns exclude the same files, or files that were excluded could be encrypted and shared.
func convertExclude(value json.RawMessage) (json.RawMessage, error) {
	prefixes := []string{}

	err := json.Unmarshal(value, &prefixes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse excludeFiles: %w", err)
	}

	patterns := []string{}
	for _, prefix := range prefixes {
		patterns = append(patterns, patternEscaper.Replace(prefix)+"*")
	}

	return json.Marshal(patterns)
}
