package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/ysmood/whisper/v2/internal/fileutil"
	whisper "github.com/ysmood/whisper/v2/lib"
)

// ErrNoLockFile means that the config has no lockFile.
var ErrNoLockFile = errors.New(`the config has no "lockFile"`)

const lockVersion = 1

type lockFile struct {
	Version int `json:"version"`

	// Keys of the remote sources, such as "@jack". The values are in the authorized_keys format.
	Keys map[string][]string `json:"keys"`
}

// keyStore finds the public keys of the members.
type keyStore struct {
	root  string
	fetch func(ref whisper.KeyRef, refresh bool) ([]whisper.PublicKey, error)

	// It's empty if there is no lock file.
	lockPath string

	// The remote keys by [whisper.KeyRef.ID].
	remote map[string][]whisper.PublicKey

	// The IDs that aren't in the lock file yet.
	unlocked []string
}

func (v *Vault) newKeyStore() (*keyStore, error) {
	s := &keyStore{root: v.root, fetch: v.opts.Fetch, remote: map[string][]whisper.PublicKey{}}

	if v.conf.LockFile == "" {
		return s, nil
	}

	s.lockPath = v.lockPath()

	data, err := os.ReadFile(s.lockPath)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read the lock file: %w", err)
	}

	lock := lockFile{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	err = decoder.Decode(&lock)
	if err != nil {
		return nil, fmt.Errorf("failed to parse the lock file %s: %w", s.lockPath, err)
	}

	if lock.Version != lockVersion {
		return nil, fmt.Errorf("the version %d of the lock file %s isn't supported", lock.Version, s.lockPath)
	}

	for id, lines := range lock.Keys {
		for _, line := range lines {
			keys, err := whisper.ParsePublicKeys([]byte(line))
			if err != nil {
				return nil, fmt.Errorf("invalid key of %s in the lock file %s: %w", id, s.lockPath, err)
			}

			s.remote[id] = append(s.remote[id], keys...)
		}
	}

	return s, nil
}

// find the keys of the members, without duplicates.
func (s *keyStore) find(members []string) ([]whisper.PublicKey, error) {
	found := []whisper.PublicKey{}

	for _, member := range members {
		keys, err := s.findMember(member)
		if err != nil {
			return nil, err
		}

		for _, key := range keys {
			if !slices.ContainsFunc(found, key.Equal) {
				found = append(found, key)
			}
		}
	}

	return found, nil
}

func (s *keyStore) findMember(member string) ([]whisper.PublicKey, error) {
	ref, err := whisper.ParseKeyRef(member)
	if err != nil {
		return nil, err
	}

	if !ref.Remote {
		data, err := os.ReadFile(filepath.Join(s.root, filepath.FromSlash(ref.Source)))
		if err != nil {
			return nil, fmt.Errorf("failed to read the public key: %w", err)
		}

		keys, err := whisper.ParsePublicKeys(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", member, err)
		}

		return ref.Select(keys)
	}

	keys, has := s.remote[ref.ID()]
	if !has {
		// A lock file must not be created from an old cache.
		keys, err = s.fetch(ref, s.lockPath != "")
		if err != nil {
			return nil, err
		}

		s.remote[ref.ID()] = keys
		s.unlocked = append(s.unlocked, ref.ID())
	}

	return ref.Select(keys)
}

// save the lock file if there are new keys.
func (s *keyStore) save() error {
	if s.lockPath == "" || len(s.unlocked) == 0 {
		return nil
	}

	lock := lockFile{Version: lockVersion, Keys: map[string][]string{}}

	for id, keys := range s.remote {
		lines := []string{}
		for _, key := range keys {
			lines = append(lines, key.String())
		}

		// Keep the diff small if the server changes the order.
		slices.Sort(lines)
		lock.Keys[id] = lines
	}

	data, err := json.MarshalIndent(lock, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode the lock file: %w", err)
	}

	err = os.MkdirAll(filepath.Dir(s.lockPath), 0o755)
	if err != nil {
		return fmt.Errorf("failed to create the folder of the lock file: %w", err)
	}

	return fileutil.WriteBytes(s.lockPath, 0o644, append(data, '\n'))
}

// KeyChange is how the keys of a remote source changed.
type KeyChange struct {
	// ID of the source, such as "@jack".
	ID      string
	Added   []whisper.PublicKey
	Removed []whisper.PublicKey
}

// UpdateKeys fetches the remote keys again, and rewrites the lock file.
// It returns [ErrNoLockFile] if the config has no lock file.
func (v *Vault) UpdateKeys() ([]KeyChange, error) {
	if v.conf.LockFile == "" {
		return nil, ErrNoLockFile
	}

	old, err := v.newKeyStore()
	if err != nil {
		return nil, err
	}

	updated := &keyStore{lockPath: old.lockPath, remote: map[string][]whisper.PublicKey{}}

	for _, id := range v.conf.remoteIDs() {
		ref, err := whisper.ParseKeyRef(id)
		if err != nil {
			return nil, err
		}

		updated.remote[id], err = v.opts.Fetch(ref, true)
		if err != nil {
			return nil, err
		}

		updated.unlocked = append(updated.unlocked, id)
	}

	ids := slices.Collect(maps.Keys(updated.remote))
	for id := range old.remote {
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
			updated.unlocked = append(updated.unlocked, id)
		}
	}

	slices.Sort(ids)

	changes := []KeyChange{}

	for _, id := range ids {
		change := KeyChange{
			ID:      id,
			Added:   missingKeys(old.remote[id], updated.remote[id]),
			Removed: missingKeys(updated.remote[id], old.remote[id]),
		}

		if len(change.Added)+len(change.Removed) > 0 {
			changes = append(changes, change)
		}
	}

	return changes, updated.save()
}

// missingKeys returns the keys that aren't in the list.
func missingKeys(list, keys []whisper.PublicKey) []whisper.PublicKey {
	missing := []whisper.PublicKey{}

	for _, key := range keys {
		if !slices.ContainsFunc(list, key.Equal) {
			missing = append(missing, key)
		}
	}

	return missing
}
