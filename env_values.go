package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

// isEnvFile reports whether the file name looks like a dotenv file,
// such as ".env", "test.env", or ".env.local".
func isEnvFile(path string) bool {
	name := filepath.Base(path)
	return name == ".env" || strings.HasSuffix(name, ".env") || strings.HasPrefix(name, ".env.")
}

var envKeyPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

// envValuesDigest returns a copy of the dotenv content with every value replaced by its hash,
// so that a diff of the result shows which lines changed without exposing the values.
// The salt is optional, without it short values can be brute-forced from their hashes.
// It returns false if the content is not a valid dotenv file.
//
// The output has the same number of lines as the input, each line maps to the same line of the input:
//   - A "KEY=value" line becomes "KEY=<hash>". The key is part of the hash,
//     so the same value under different keys has different hashes.
//   - A comment line becomes "# <hash>", because comments often hold commented-out secrets.
//   - The continuation lines of a multi-line quoted value become blank lines.
func envValuesDigest(salt, content []byte) ([]byte, bool) {
	content = bytes.TrimPrefix(content, []byte("\xef\xbb\xbf"))

	if !utf8.Valid(content) || bytes.IndexByte(content, 0) >= 0 {
		return nil, false
	}

	lines := strings.Split(string(content), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimSuffix(line, "\r")
	}

	out := make([]string, 0, len(lines))

	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])

		if line == "" {
			out = append(out, "")
			continue
		}

		// A key can't start with "#", so the hash of a comment never collides with the hash of a value.
		if strings.HasPrefix(line, "#") {
			out = append(out, "# "+saltedHash(salt, line))
			continue
		}

		if rest, ok := strings.CutPrefix(line, "export"); ok && strings.TrimLeft(rest, " \t") != rest {
			line = rest
		}

		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, false
		}

		key = strings.TrimSpace(key)
		if !envKeyPattern.MatchString(key) {
			return nil, false
		}

		value = strings.TrimSpace(value)

		// A quoted value can span multiple lines.
		extra := 0
		for !envQuoteClosed(value) {
			i++
			if i == len(lines) {
				return nil, false
			}
			value += "\n" + lines[i]
			extra++
		}

		out = append(out, key+"="+saltedHash(salt, key+"="+strings.TrimSpace(value)))
		for range extra {
			out = append(out, "")
		}
	}

	return []byte(strings.Join(out, "\n")), true
}

// envDigestLine returns the last line of the digest file of a dotenv file, it's the digest of the whole file.
// It covers what the value hashes don't, such as the recipients and the whitespace.
func envDigestLine(digest []byte) []byte {
	return fmt.Appendf(nil, "# digest: %x\n", digest)
}

// appendEnvDigest appends the digest line to the value hashes.
func appendEnvDigest(values, digestLine []byte) []byte {
	if len(values) > 0 && !bytes.HasSuffix(values, []byte("\n")) {
		values = append(values, '\n')
	}

	return append(values, digestLine...)
}

// envQuoteClosed reports whether the value is unquoted or its leading quote is closed.
func envQuoteClosed(value string) bool {
	if value == "" || (value[0] != '"' && value[0] != '\'') {
		return true
	}

	quote := value[0]

	for i := 1; i < len(value); i++ {
		switch value[i] {
		case '\\':
			// Only double-quoted values support escaping.
			if quote == '"' {
				i++
			}
		case quote:
			return true
		}
	}

	return false
}

// saltedHash returns the first 64 bits of the HMAC-SHA256 of the data keyed by the salt,
// or of the plain SHA-256 if there's no salt, encoded as hex.
// It's short to keep the digest file compact, it only shows which line changed,
// the digest of the whole file is what decides whether the file changed.
func saltedHash(salt []byte, data string) string {
	h := sha256.New()
	if len(salt) > 0 {
		h = hmac.New(sha256.New, salt)
	}
	_, _ = h.Write([]byte(data))
	return hex.EncodeToString(h.Sum(nil)[:8])
}
