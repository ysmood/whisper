// Package skills has the skill that teaches AI agents how to use whisper.
package skills

import (
	_ "embed"
	"strings"
)

//go:embed whisper-cli/SKILL.md
var whisperCLI string

//go:embed whisper-cli/references/vault.md
var vaultReference string

// WhisperCLI returns the whole skill as one document. It's also a valid SKILL.md .
func WhisperCLI() string {
	return strings.TrimSpace(whisperCLI) + "\n\n" + strings.TrimSpace(vaultReference) + "\n"
}
