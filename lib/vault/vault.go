package vault

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/ysmood/whisper/internal/fileutil"
	whisper "github.com/ysmood/whisper/lib"
	"golang.org/x/sync/errgroup"
)

var (
	// ErrWouldOverwrite means that local files are different from the ones in the vault.
	ErrWouldOverwrite = errors.New("local files would be overwritten")

	// ErrEmpty means that the vault has no encrypted files.
	ErrEmpty = errors.New("the vault has no encrypted files")
)

// Options of the [Vault].
type Options struct {
	// Salt of the digests, it's optional. Without it, short secrets can be guessed from their hashes.
	Salt []byte

	// Fetch all the public keys of a remote reference, the selector of it is ignored.
	// If refresh is true, it must not use a cache.
	Fetch func(ref whisper.KeyRef, refresh bool) ([]whisper.PublicKey, error)

	// Identity returns who can decrypt the file, or [whisper.ErrNotRecipient]. It's only for decryption.
	Identity func(h *whisper.Header) (whisper.Identity, error)

	// OnEvent is optional, it's called for each file. It's never called concurrently.
	OnEvent func(e Event)
}

// EventType of the [Event].
type EventType int

// The event types.
const (
	EventEncrypted EventType = iota
	EventDecrypted
	EventUnchanged
	EventPruned

	// EventNotRecipient means that the file is skipped because it's encrypted for others.
	EventNotRecipient

	EventWarning
)

// Event is what happened to a file.
type Event struct {
	Type EventType

	// Path is relative to the config file. It's empty if the event isn't about a file.
	Path string

	// Message is only for [EventWarning].
	Message string
}

// Vault is a folder of encrypted files.
type Vault struct {
	conf *Config
	opts Options

	// root is the folder of the config file.
	root string

	eventLock sync.Mutex
}

// Load the vault from the path of its config file.
func Load(configPath string, opts Options) (*Vault, error) {
	conf, err := readConfig(configPath)
	if err != nil {
		return nil, err
	}

	return New(conf, filepath.Dir(configPath), opts), nil
}

// New vault from the config, it must come from [ParseConfig]. The root is the folder of the config file.
func New(conf *Config, root string, opts Options) *Vault {
	return &Vault{conf: conf, root: root, opts: opts}
}

func (v *Vault) outDir() string { return filepath.Join(v.root, filepath.FromSlash(v.conf.OutDir)) }

func (v *Vault) lockPath() string { return filepath.Join(v.root, filepath.FromSlash(v.conf.LockFile)) }

func (v *Vault) plainPath(file string) string { return filepath.Join(v.root, filepath.FromSlash(file)) }

// EncryptedPath returns the path of the encrypted file.
func (v *Vault) EncryptedPath(file string) string {
	return filepath.Join(v.outDir(), filepath.FromSlash(file)+FileExt)
}

func (v *Vault) digestPath(file string) string { return v.EncryptedPath(file) + DigestExt }

func (v *Vault) emit(typ EventType, file, message string) {
	if v.opts.OnEvent == nil {
		return
	}

	v.eventLock.Lock()
	defer v.eventLock.Unlock()

	v.opts.OnEvent(Event{typ, file, message})
}

// outDirContainsRoot reports whether the encrypted files are mixed with the other files.
func (v *Vault) outDirContainsRoot() bool {
	rel, err := filepath.Rel(v.outDir(), v.root)
	return err == nil && (rel == "." || filepath.IsLocal(rel))
}

// isOwn reports whether the path belongs to the vault itself, such files are never encrypted.
func (v *Vault) isOwn(path string) bool {
	if v.conf.LockFile != "" && path == v.lockPath() {
		return true
	}

	if v.outDirContainsRoot() {
		return strings.HasSuffix(path, FileExt) || strings.HasSuffix(path, FileExt+DigestExt)
	}

	return path == v.outDir() || strings.HasPrefix(path, v.outDir()+string(filepath.Separator))
}

// plainFiles returns the files to encrypt, sorted.
func (v *Vault) plainFiles() ([]string, error) {
	files := map[string]struct{}{}

	for _, entry := range slices.Sorted(maps.Keys(v.conf.Files)) {
		start := v.plainPath(entry)

		stat, err := os.Stat(start)
		if errors.Is(err, fs.ErrNotExist) {
			// It's normal that people only have a part of the files.
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("failed to check the file: %w", err)
		}

		if !stat.IsDir() {
			if !stat.Mode().IsRegular() || v.isOwn(start) {
				v.emit(EventWarning, entry, "skipped, it can't be encrypted")
				continue
			}

			files[entry] = struct{}{}

			continue
		}

		err = filepath.WalkDir(start, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}

			if v.isOwn(path) {
				if d.IsDir() {
					return fs.SkipDir
				}

				return nil
			}

			if d.IsDir() {
				return nil
			}

			rel, err := filepath.Rel(v.root, path)
			if err != nil {
				return err
			}

			file := filepath.ToSlash(rel)
			if len(v.conf.members(file)) == 0 {
				return nil
			}

			stat, err := os.Stat(path)
			if err != nil || !stat.Mode().IsRegular() {
				v.emit(EventWarning, file, "skipped, it isn't a regular file")
				return nil
			}

			files[file] = struct{}{}

			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("failed to list the files: %w", err)
		}
	}

	return slices.Sorted(maps.Keys(files)), nil
}

// EncryptedFiles returns the original paths of the encrypted files, sorted.
//
// A file that the config doesn't cover is only included if it has a digest,
// because the outDir can have encrypted files that don't belong to the vault.
func (v *Vault) EncryptedFiles() ([]string, error) {
	files := []string{}

	err := filepath.WalkDir(v.outDir(), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == v.outDir() && errors.Is(err, fs.ErrNotExist) {
				return fs.SkipAll
			}

			return err
		}

		if d.IsDir() {
			if d.Name() == ".git" {
				return fs.SkipDir
			}

			return nil
		}

		name, ok := strings.CutSuffix(path, FileExt)
		if !ok {
			return nil
		}

		rel, err := filepath.Rel(v.outDir(), name)
		if err != nil {
			return err
		}

		file := filepath.ToSlash(rel)
		if len(v.conf.members(file)) > 0 || exists(v.digestPath(file)) {
			files = append(files, file)
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("failed to list the encrypted files: %w", err)
	}

	slices.Sort(files)

	return files, nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// Encrypt the files that are new or changed.
// If prune is true, it deletes the encrypted files that the config doesn't cover.
func (v *Vault) Encrypt(prune bool) error {
	list, keys, err := v.status()
	if err != nil {
		return err
	}

	warned := false
	warnSalt := func() {
		if len(v.opts.Salt) == 0 && !warned {
			warned = true
			v.emit(EventWarning, "", "no salt is set, short secrets can be guessed from their hashes in the digest files")
		}
	}

	group := errgroup.Group{}
	group.SetLimit(runtime.NumCPU())

	for _, s := range list {
		switch s.State {
		case StateNew, StateChanged:
			warnSalt()

			group.Go(func() error {
				f, err := os.Open(v.plainPath(s.Path))
				if err != nil {
					return fmt.Errorf("failed to open the file: %w", err)
				}
				defer func() { _ = f.Close() }()

				err = v.encryptFile(s.Path, f, s.recipients)
				if err != nil {
					return fmt.Errorf("failed to encrypt %s: %w", s.Path, err)
				}

				v.emit(EventEncrypted, s.Path, "")

				return nil
			})

		case StateUnchanged:
			// Update it without encrypting the file again, or all the values would look new in the diff of the next change.
			if s.digest != nil {
				warnSalt()

				err := fileutil.WriteBytes(v.digestPath(s.Path), 0o644, s.digest)
				if err != nil {
					return errors.Join(fmt.Errorf("failed to update the digest: %w", err), group.Wait())
				}
			}

			v.emit(EventUnchanged, s.Path, "")

		case StateOutdated:
			v.emit(EventWarning, s.Path, s.Reason+". Someone who has the original file must encrypt it again")

		case StateUnlisted:
			if !prune {
				v.emit(EventWarning, s.Path, "it's in the vault, but the config doesn't cover it")
				continue
			}

			err := errors.Join(os.Remove(v.EncryptedPath(s.Path)), removeIfExists(v.digestPath(s.Path)))
			if err != nil {
				return errors.Join(fmt.Errorf("failed to delete the encrypted file: %w", err), group.Wait())
			}

			v.emit(EventPruned, s.Path, "")
		}
	}

	return errors.Join(group.Wait(), keys.save())
}

func removeIfExists(path string) error {
	err := os.Remove(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}

	return err
}

// encryptFile for the recipients, and save the digest after it's done.
func (v *Vault) encryptFile(file string, src io.Reader, recipients []whisper.PublicKey) error {
	path := v.EncryptedPath(file)

	err := os.MkdirAll(filepath.Dir(path), 0o755)
	if err != nil {
		return fmt.Errorf("failed to create the folder of the encrypted file: %w", err)
	}

	// Calculate it from the same data that is encrypted, because the file can change at any time.
	digest := newDigester(v.opts.Salt, file, recipients)

	err = fileutil.WriteFile(path, 0o644, func(dst io.Writer) error {
		w, err := whisper.Encrypt(dst, whisper.EncryptOptions{To: recipients})
		if err != nil {
			return err
		}

		_, err = io.Copy(w, io.TeeReader(src, digest))
		if err != nil {
			return err
		}

		return w.Close()
	})
	if err != nil {
		return err
	}

	return fileutil.WriteBytes(v.digestPath(file), 0o644, digest.file())
}

// Put encrypts the data as the file for the members in the config, the original file isn't needed.
func (v *Vault) Put(file string, data []byte) error {
	members := v.conf.members(file)
	if len(members) == 0 {
		return fmt.Errorf("the config doesn't cover %s", file)
	}

	keys, err := v.newKeyStore()
	if err != nil {
		return err
	}

	recipients, err := keys.find(members)
	if err != nil {
		return err
	}

	return errors.Join(v.encryptFile(file, bytes.NewReader(data), recipients), keys.save())
}

// Covers reports whether the config says who can decrypt the file.
func (v *Vault) Covers(file string) bool { return len(v.conf.members(file)) > 0 }

// State of a file.
type State string

// The states of a file.
const (
	StateUnchanged State = "unchanged"

	// StateNew means that the file isn't encrypted yet.
	StateNew State = "new"

	// StateChanged means that the content or the recipients changed.
	StateChanged State = "changed"

	// StateOutdated means that the encrypted file must be updated, but the original file isn't here.
	StateOutdated State = "outdated"

	// StateUnlisted means that the config doesn't cover the encrypted file anymore.
	StateUnlisted State = "unlisted"

	// StateVerified means that the digest matches the encrypted file. It's only from [Vault.Verify].
	StateVerified State = "verified"

	// StateMismatch means that the digest doesn't match the encrypted file. It's only from [Vault.Verify].
	StateMismatch State = "mismatch"

	// StateSkipped means that the file can't be verified because it's for others. It's only from [Vault.Verify].
	StateSkipped State = "skipped"
)

// FileStatus is the state of a file.
type FileStatus struct {
	Path  string `json:"path"`
	State State  `json:"state"`

	// Reason of the state, it can be empty.
	Reason string `json:"reason,omitempty"`

	recipients []whisper.PublicKey

	// digest is the new content of the digest file if the file is unchanged, but its digest is from
	// a version of whisper that writes the hashes of the values in another way.
	digest []byte
}

// Status of all the files, sorted by their paths. It needs no private key.
func (v *Vault) Status() ([]FileStatus, error) {
	list, keys, err := v.status()
	if err != nil {
		return nil, err
	}

	if keys.lockPath != "" && len(keys.unlocked) > 0 {
		v.emit(EventWarning, "", "the lock file doesn't have the keys of "+strings.Join(keys.unlocked, ", "))
	}

	return list, nil
}

func (v *Vault) status() ([]FileStatus, *keyStore, error) {
	plain, err := v.plainFiles()
	if err != nil {
		return nil, nil, err
	}

	encrypted, err := v.EncryptedFiles()
	if err != nil {
		return nil, nil, err
	}

	keys, err := v.newKeyStore()
	if err != nil {
		return nil, nil, err
	}

	all := append(slices.Clone(plain), encrypted...)
	slices.Sort(all)

	list := []FileStatus{}

	for _, file := range slices.Compact(all) {
		_, hasPlain := slices.BinarySearch(plain, file)
		_, hasEncrypted := slices.BinarySearch(encrypted, file)

		s, err := v.fileStatus(file, hasPlain, hasEncrypted, keys)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", file, err)
		}

		list = append(list, s)
	}

	return list, keys, nil
}

func (v *Vault) fileStatus(file string, hasPlain, hasEncrypted bool, keys *keyStore) (FileStatus, error) {
	s := FileStatus{Path: file}

	members := v.conf.members(file)
	if len(members) == 0 {
		s.State = StateUnlisted
		return s, nil
	}

	var err error

	s.recipients, err = keys.find(members)
	if err != nil {
		return s, err
	}

	if !hasEncrypted {
		s.State = StateNew
		return s, nil
	}

	s.Reason, err = v.checkHeader(file, s.recipients)
	if err != nil {
		return s, err
	}

	if !hasPlain {
		s.State = StateUnchanged
		if s.Reason != "" {
			s.State = StateOutdated
		}

		return s, nil
	}

	same, digest, err := v.checkDigest(file, s.recipients)
	if err != nil {
		return s, err
	}

	if same && s.Reason == "" {
		s.State = StateUnchanged
		s.digest = digest

		return s, nil
	}

	s.State = StateChanged

	return s, nil
}

// checkHeader returns why the encrypted file must be updated, or an empty string.
func (v *Vault) checkHeader(file string, recipients []whisper.PublicKey) (string, error) {
	f, err := os.Open(v.EncryptedPath(file))
	if err != nil {
		return "", fmt.Errorf("failed to open the encrypted file: %w", err)
	}
	defer func() { _ = f.Close() }()

	h, err := whisper.ReadHeader(f)

	var old *whisper.OldFormatError

	switch {
	case errors.As(err, &old), errors.Is(err, whisper.ErrNotWhisperFile), errors.Is(err, whisper.ErrCorrupted):
		return err.Error(), nil
	case err != nil:
		return "", err
	}

	if len(h.Recipients) != len(recipients) {
		return reasonRecipients, nil
	}

	for _, key := range recipients {
		if !h.IsRecipient(key) {
			return reasonRecipients, nil
		}
	}

	return "", nil
}

// checkDigest reports whether the file and its recipients are the same as when it was encrypted.
// If they are, but the content of the digest file should be different, it also returns the new content.
func (v *Vault) checkDigest(file string, recipients []whisper.PublicKey) (bool, []byte, error) {
	previous, err := os.ReadFile(v.digestPath(file))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, fmt.Errorf("failed to read the digest: %w", err)
	}

	if isSalted(previous) && len(v.opts.Salt) == 0 {
		return false, nil, ErrSaltRequired
	}

	f, err := os.Open(v.plainPath(file))
	if err != nil {
		return false, nil, fmt.Errorf("failed to open the file: %w", err)
	}
	defer func() { _ = f.Close() }()

	digest := newDigester(v.opts.Salt, file, recipients)

	_, err = io.Copy(digest, f)
	if err != nil {
		return false, nil, fmt.Errorf("failed to read the file: %w", err)
	}

	// Only the last line decides, so that a new way to write the other lines doesn't cause encryption.
	if !bytes.Equal(lastLine(previous), digest.line()) {
		return false, nil, nil
	}

	if content := digest.file(); !bytes.Equal(previous, content) {
		return true, content, nil
	}

	return true, nil, nil
}
