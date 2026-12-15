package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ysmood/whisper/v2/internal/deterministic"
	whisper "github.com/ysmood/whisper/v2/lib"
	"github.com/ysmood/whisper/v2/lib/agent"
)

const passphraseAttempts = 3

// identityFinder finds the private key to use. It remembers the unlocked keys, so people are only asked once.
type identityFinder struct {
	app *App

	// path of the private key, from the --key flag or the env var. Other keys aren't used if it's set.
	path string

	// noAgent is for the jobs that the agent can't do.
	noAgent bool

	// allowWeakKey allows a deterministic key that v1 allowed.
	allowWeakKey bool

	unlocked map[string]*whisper.PrivateKey

	agentLoaded bool
	agentKeys   []agent.Key
}

func (a *App) newIdentityFinder(path string) *identityFinder {
	return &identityFinder{app: a, path: expandHome(path), unlocked: map[string]*whisper.PrivateKey{}}
}

// find the identity whose public key matches. It returns [whisper.ErrNotRecipient] if there is none.
//
// The order is: the path, the env vars, the agent, and the keys in ~/.ssh .
func (f *identityFinder) find(match func(key whisper.PublicKey) bool) (whisper.Identity, error) {
	if f.path != "" {
		return f.fromPath(f.path, match)
	}

	id, err := f.fromEnv(match)
	if id != nil || err != nil {
		return id, err
	}

	keys, err := f.loadAgentKeys()
	if err != nil {
		return nil, err
	}

	for _, key := range keys {
		if match(key.PublicKey) {
			return f.app.agentClient().Identity(key.PublicKey), nil
		}
	}

	for _, pair := range sshKeys() {
		if pair.hasPrivate && match(pair.key) {
			return f.fromPath(pair.path, match)
		}
	}

	return nil, whisper.ErrNotRecipient
}

func (f *identityFinder) fromEnv(match func(key whisper.PublicKey) bool) (whisper.Identity, error) {
	if passphrase := os.Getenv(envDTMKey); passphrase != "" {
		key, err := f.cached(envDTMKey, func() (*whisper.PrivateKey, error) {
			if !f.allowWeakKey {
				return whisper.DeterministicKey(passphrase)
			}

			raw, err := deterministic.Key(passphrase)
			if err != nil {
				return nil, err
			}

			return whisper.NewPrivateKey(raw)
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", envDTMKey, err)
		}

		if match(key.PublicKey()) {
			return key, nil
		}
	}

	if data := os.Getenv(envKey); data != "" {
		key, err := f.unlock("the env var "+envKey, []byte(data))
		if err != nil {
			return nil, err
		}

		if match(key.PublicKey()) {
			return key, nil
		}
	}

	return nil, nil
}

func (f *identityFinder) fromPath(path string, match func(key whisper.PublicKey) bool) (whisper.Identity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read the private key: %w", err)
	}

	// Check the public key first, so that people don't enter the passphrase of a wrong key.
	if pubs, err := readPublicKeys(path); err == nil {
		if !slices.ContainsFunc(pubs, match) {
			return nil, whisper.ErrNotRecipient
		}

		keys, err := f.loadAgentKeys()
		if err != nil {
			return nil, err
		}

		for _, key := range keys {
			if key.PublicKey.Equal(pubs[0]) {
				return f.app.agentClient().Identity(key.PublicKey), nil
			}
		}
	}

	key, err := f.unlock(path, data)
	if err != nil {
		return nil, err
	}

	if !match(key.PublicKey()) {
		return nil, whisper.ErrNotRecipient
	}

	return key, nil
}

func (f *identityFinder) loadAgentKeys() ([]agent.Key, error) {
	if f.noAgent || f.agentLoaded {
		return f.agentKeys, nil
	}

	f.agentLoaded = true

	var err error

	f.agentKeys, err = f.app.agentClient().List()
	if errors.Is(err, agent.ErrNotRunning) {
		return nil, nil
	}

	return f.agentKeys, err
}

func (f *identityFinder) cached(name string, load func() (*whisper.PrivateKey, error)) (*whisper.PrivateKey, error) {
	if key, has := f.unlocked[name]; has {
		return key, nil
	}

	key, err := load()
	if err != nil {
		return nil, err
	}

	f.unlocked[name] = key

	return key, nil
}

func (f *identityFinder) unlock(name string, data []byte) (*whisper.PrivateKey, error) {
	return f.cached(name, func() (*whisper.PrivateKey, error) {
		var key *whisper.PrivateKey

		err := f.app.withPassphrase(name, func(passphrase string) error {
			var err error
			key, err = whisper.ParsePrivateKey(data, passphrase)

			return err
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}

		return key, nil
	})
}

// withPassphrase calls the unlock function without a passphrase, then with the env var, then with what people type.
func (a *App) withPassphrase(name string, unlock func(passphrase string) error) error {
	err := unlock("")
	if !errors.Is(err, whisper.ErrPassphraseRequired) {
		return err
	}

	if passphrase := os.Getenv(envPassphrase); passphrase != "" {
		err = unlock(passphrase)
		if !errors.Is(err, whisper.ErrWrongPassphrase) {
			return err
		}
	}

	for range passphraseAttempts {
		passphrase, readErr := a.Terminal.ReadPassword(fmt.Sprintf("Enter the passphrase of %s: ", name))
		if readErr != nil {
			return errors.Join(err, readErr)
		}

		err = unlock(passphrase)
		if err == nil || (!errors.Is(err, whisper.ErrWrongPassphrase) && !errors.Is(err, whisper.ErrPassphraseRequired)) {
			return err
		}

		a.info("Wrong passphrase.")
	}

	return err
}

// keyPair in ~/.ssh .
type keyPair struct {
	// path of the private key.
	path       string
	key        whisper.PublicKey
	hasPrivate bool
}

func sshKeys() []keyPair {
	paths, err := filepath.Glob(expandHome(filepath.Join("~", ".ssh", "*"+pubKeyExt)))
	if err != nil {
		return nil
	}

	pairs := []keyPair{}

	for _, path := range paths {
		keys, err := readPublicKeys(path)
		if err != nil {
			continue
		}

		private := strings.TrimSuffix(path, pubKeyExt)
		pairs = append(pairs, keyPair{private, keys[0], isFile(private)})
	}

	return pairs
}
