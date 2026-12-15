// Whisper encrypts files for SSH and GitHub keys.
package main

import (
	"os"

	"github.com/ysmood/whisper/internal/cli"
)

func main() {
	os.Exit(cli.Main())
}
