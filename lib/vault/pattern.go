package vault

import (
	"path"
	"strings"
)

const anyFolders = "**"

func cleanPattern(pattern string) string {
	return strings.TrimSuffix(strings.TrimPrefix(pattern, "./"), "/")
}

func isValidPattern(pattern string) bool {
	if pattern == "" {
		return false
	}

	for part := range strings.SplitSeq(pattern, "/") {
		if _, err := path.Match(part, ""); err != nil || part == "" {
			return false
		}
	}

	return true
}

// matchPattern reports whether the pattern matches the file or one of the folders that it's in.
func matchPattern(pattern, file string) bool {
	return matchParts(strings.Split(pattern, "/"), strings.Split(file, "/"))
}

func matchParts(pattern, file []string) bool {
	if len(pattern) == 0 {
		return true
	}

	if len(file) == 0 {
		return false
	}

	if pattern[0] == anyFolders {
		if len(pattern) == 1 {
			return true
		}

		for i := range file {
			if matchParts(pattern[1:], file[i:]) {
				return true
			}
		}

		return false
	}

	matched, _ := path.Match(pattern[0], file[0])

	return matched && matchParts(pattern[1:], file[1:])
}
