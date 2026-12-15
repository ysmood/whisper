package version_test

import (
	"testing"

	"github.com/ysmood/got"
	"github.com/ysmood/whisper/internal/version"
)

func TestDescribe(t *testing.T) {
	g := got.T(t)

	g.Neq(version.Describe(), "")

	version.Version = "v0.14.0"
	defer func() { version.Version = "" }()
	g.Eq(version.Describe(), "v0.14.0")
}
