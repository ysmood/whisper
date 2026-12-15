package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ysmood/whisper/v2/internal/fileutil"
	whisper "github.com/ysmood/whisper/v2/lib"
)

// How long a remote key is used before it's fetched again.
const keyCacheTTL = 24 * time.Hour

const pubKeyExt = ".pub"

// expandHome replaces the "~" at the start, in case the shell didn't do it, such as when the path is quoted.
func expandHome(path string) string {
	rest, ok := strings.CutPrefix(path, "~")
	if !ok || (rest != "" && rest[0] != '/' && rest[0] != filepath.Separator) {
		return path
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}

	return filepath.Join(home, rest)
}

// findKeys returns the public keys of the references.
func (a *App) findKeys(ctx context.Context, refs []string) ([]whisper.PublicKey, error) {
	found := []whisper.PublicKey{}

	for _, s := range refs {
		keys, err := a.findKey(ctx, s)
		if err != nil {
			return nil, err
		}

		found = append(found, keys...)
	}

	return found, nil
}

func (a *App) findKey(ctx context.Context, s string) ([]whisper.PublicKey, error) {
	ref, err := whisper.ParseKeyRef(s)
	if err != nil {
		return nil, &usageError{err.Error(), "A KEY is a path, or such as @jack, @jack:selector, @https://host/x.keys ."}
	}

	if !ref.Remote {
		keys, err := readPublicKeys(expandHome(ref.Source))
		if isNotExist(err) {
			return nil, &hintError{err, fmt.Sprintf("For a GitHub user, use @%s .", filepath.Base(s))}
		}

		return keys, err
	}

	keys, err := a.fetchKeys(ctx, ref, false)
	if err != nil {
		return nil, err
	}

	return ref.Select(keys)
}

// readPublicKeys from a public key file, or from a private key file.
func readPublicKeys(path string) ([]whisper.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read the key: %w", err)
	}

	if !bytes.Contains(data, []byte("PRIVATE KEY")) {
		keys, err := whisper.ParsePublicKeys(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}

		return keys, nil
	}

	key, err := whisper.PublicKeyOf(data)
	if err == nil {
		return []whisper.PublicKey{key}, nil
	}

	if errors.Is(err, whisper.ErrPassphraseRequired) && isFile(path+pubKeyExt) {
		return readPublicKeys(path + pubKeyExt)
	}

	return nil, fmt.Errorf("%s: %w", path, err)
}

type cachedKeys struct {
	ID      string    `json:"id"`
	Fetched time.Time `json:"fetched"`
	Keys    []string  `json:"keys"`
}

func keyCacheDir() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("failed to get the cache directory: %w", err)
	}

	return filepath.Join(dir, "whisper", "keys-v2"), nil
}

func keyCachePath(id string) (string, error) {
	dir, err := keyCacheDir()
	if err != nil {
		return "", err
	}

	return filepath.Join(dir, fmt.Sprintf("%x.json", sha256.Sum256([]byte(id)))), nil
}

// fetchKeys returns all the keys of the reference, the selector is ignored. Only the keys that are valid are cached.
func (a *App) fetchKeys(ctx context.Context, ref whisper.KeyRef, refresh bool) ([]whisper.PublicKey, error) {
	path, err := keyCachePath(ref.ID())
	if err != nil {
		return nil, err
	}

	if !refresh {
		cached, keys := readKeyCache(path)
		if age := time.Since(cached.Fetched); len(keys) > 0 && cached.ID == ref.ID() && age >= 0 && age < keyCacheTTL {
			return keys, nil
		}
	}

	keys, err := whisper.FetchPublicKeys(ctx, a.HTTPClient, ref)
	if err != nil {
		return nil, err
	}

	cached := cachedKeys{ID: ref.ID(), Fetched: time.Now()}
	for _, key := range keys {
		cached.Keys = append(cached.Keys, key.String())
	}

	data, err := json.Marshal(cached)
	if err != nil {
		return nil, fmt.Errorf("failed to encode the key cache: %w", err)
	}

	err = os.MkdirAll(filepath.Dir(path), 0o700)
	if err != nil {
		return nil, fmt.Errorf("failed to create the cache directory: %w", err)
	}

	return keys, fileutil.WriteBytes(path, 0o600, data)
}

// A broken cache is the same as no cache.
func readKeyCache(path string) (cachedKeys, []whisper.PublicKey) {
	cached := cachedKeys{}

	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, &cached) != nil {
		return cachedKeys{}, nil
	}

	keys, err := whisper.ParsePublicKeys([]byte(strings.Join(cached.Keys, "\n")))
	if err != nil {
		return cachedKeys{}, nil
	}

	return cached, keys
}

// cachedIDs returns the remote sources in the cache, sorted.
func cachedIDs() ([]string, error) {
	dir, err := keyCacheDir()
	if err != nil {
		return nil, err
	}

	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, fmt.Errorf("failed to list the key cache: %w", err)
	}

	ids := []string{}

	for _, path := range paths {
		if cached, _ := readKeyCache(path); cached.ID != "" {
			ids = append(ids, cached.ID)
		}
	}

	slices.Sort(ids)

	return ids, nil
}
