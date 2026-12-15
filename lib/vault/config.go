// Package vault manages a folder of encrypted files.
// A config file says which files to encrypt and who can decrypt them.
package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	whisper "github.com/ysmood/whisper/lib"
)

const (
	// ConfigVersion is the version of the config file that this package supports.
	ConfigVersion = 2

	// DefaultOutDir is where the encrypted files are if the config doesn't say it.
	DefaultOutDir = "vault"

	// FileExt is the extension of the encrypted files.
	FileExt = ".wsp"

	// DigestExt is added to the name of an encrypted file to get the name of its digest file.
	DigestExt = ".digest"
)

var (
	// ErrOldConfig means that the config is from whisper v0.13 or older.
	ErrOldConfig = errors.New(`the config has no "version": 2, it's from whisper v0.13 or older`)

	// ErrInvalidConfig means that the content of the config is wrong.
	ErrInvalidConfig = errors.New("invalid config")
)

// Group of members. A member is a group name such as "$backend", or a [whisper.KeyRef].
type Group []string

// Config of the vault, it's usually a file named whisper.json .
// The paths in it are relative to the config file, and use "/" as the separator.
type Config struct {
	Schema  string `json:"$schema,omitempty"`
	Version int    `json:"version"`

	// Groups of members, the names start with "$". A group can include other groups.
	Groups map[string]Group `json:"groups,omitempty"`

	// Admins can decrypt all the files.
	Admins Group `json:"admins,omitempty"`

	// Files to encrypt and who can decrypt them. The key is the path of a file or a folder.
	Files map[string]Group `json:"files"`

	// Exclude has the glob patterns of the files to ignore in the folders of the Files.
	// A pattern that matches a folder excludes everything in it. "**" matches any number of folders.
	Exclude []string `json:"exclude,omitempty"`

	// OutDir is where the encrypted files are, the default is [DefaultOutDir].
	OutDir string `json:"outDir,omitempty"`

	// LockFile records the remote public keys, so that they don't change without a review.
	// There is no lock file if it's empty.
	LockFile string `json:"lockFile,omitempty"`
}

// ParseConfig and validate it.
func ParseConfig(data []byte) (*Config, error) {
	// Check the version first, the other fields depend on it.
	v := struct {
		Version *int `json:"version"`
	}{}

	err := json.Unmarshal(data, &v)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}

	if v.Version == nil || *v.Version == 1 {
		return nil, ErrOldConfig
	}

	if *v.Version != ConfigVersion {
		return nil, fmt.Errorf("%w: version %d isn't supported, you might need a newer whisper", ErrInvalidConfig, *v.Version)
	}

	conf := &Config{}

	// A typo must not change who can read the files without anyone noticing.
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	err = decoder.Decode(conf)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}

	err = conf.validate()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}

	return conf, nil
}

func (c *Config) validate() error {
	if c.OutDir == "" {
		c.OutDir = DefaultOutDir
	}

	for name := range c.Groups {
		if !strings.HasPrefix(name, "$") {
			return fmt.Errorf("the group name %q must start with $", name)
		}

		_, err := c.expand(Group{name}, nil)
		if err != nil {
			return err
		}
	}

	files := map[string]Group{}

	for p, group := range c.Files {
		// A path outside of the folder of the config would also be outside of the outDir.
		if !filepath.IsLocal(filepath.FromSlash(p)) {
			return fmt.Errorf("the path %q isn't in the folder of the config", p)
		}

		members, err := c.expand(append(slices.Clone(group), c.Admins...), nil)
		if err != nil {
			return fmt.Errorf("%q: %w", p, err)
		}

		if len(members) == 0 {
			return fmt.Errorf("nobody can decrypt %q", p)
		}

		clean := path.Clean(p)
		if _, has := files[clean]; has {
			return fmt.Errorf("%q is listed twice", clean)
		}

		files[clean] = members
	}

	c.Files = files

	for i, pattern := range c.Exclude {
		clean := cleanPattern(pattern)
		if !isValidPattern(clean) {
			return fmt.Errorf("the exclude pattern %q is malformed", pattern)
		}

		c.Exclude[i] = clean
	}

	return nil
}

// expand replaces the groups with their members, without duplicates.
func (c *Config) expand(group Group, visited []string) ([]string, error) {
	members := []string{}

	for _, member := range group {
		list := []string{member}

		if strings.HasPrefix(member, "$") {
			if slices.Contains(visited, member) {
				return nil, fmt.Errorf("the group %s includes itself", member)
			}

			nested, has := c.Groups[member]
			if !has {
				return nil, fmt.Errorf("the group %s isn't defined", member)
			}

			var err error

			list, err = c.expand(nested, append(slices.Clone(visited), member))
			if err != nil {
				return nil, err
			}
		} else if _, err := whisper.ParseKeyRef(member); err != nil {
			return nil, err
		}

		for _, m := range list {
			if !slices.Contains(members, m) {
				members = append(members, m)
			}
		}
	}

	return members, nil
}

// members returns who can decrypt the file, it's empty if the config doesn't cover the file.
func (c *Config) members(file string) []string {
	members := []string{}
	excluded := c.isExcluded(file)

	for p, group := range c.Files {
		// The exclude is only for the files in folders, not for the ones that are listed by their own paths.
		inFolder := p == "." || strings.HasPrefix(file, p+"/")
		if p != file && (!inFolder || excluded) {
			continue
		}

		for _, m := range group {
			if !slices.Contains(members, m) {
				members = append(members, m)
			}
		}
	}

	// The order of the map is random.
	slices.Sort(members)

	return members
}

func (c *Config) isExcluded(file string) bool {
	return slices.ContainsFunc(c.Exclude, func(pattern string) bool { return matchPattern(pattern, file) })
}

// remoteIDs returns the GitHub users and the URLs that are used by the files, without the selectors.
func (c *Config) remoteIDs() []string {
	ids := []string{}

	for _, group := range c.Files {
		for _, member := range group {
			ref, err := whisper.ParseKeyRef(member)
			if err == nil && ref.Remote && !slices.Contains(ids, ref.ID()) {
				ids = append(ids, ref.ID())
			}
		}
	}

	slices.Sort(ids)

	return ids
}

func readConfig(configPath string) (*Config, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read the config: %w", err)
	}

	conf, err := ParseConfig(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", configPath, err)
	}

	return conf, nil
}
