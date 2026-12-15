// Package version has the version of the whisper command.
package version

import "runtime/debug"

// Version is the tag of a release, such as "v0.14.0". The release build sets it, see .goreleaser.yaml .
var Version = ""

// Describe returns the version for people. It's the tag of the release,
// or what Go recorded in the build, or "(devel)" if there is none of them.
func Describe() string {
	if Version != "" {
		return Version
	}

	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}

	return "(devel)"
}
