package whisper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// The limit of a remote public key file.
const maxRemoteKeySize = 1 << 20

// ErrInvalidKeyRef means that the reference to a public key is malformed.
var ErrInvalidKeyRef = errors.New("invalid key")

// ErrKeyNotFound means that no key matches the selector.
var ErrKeyNotFound = errors.New("public key not found")

// KeyRef is a reference to one or more public keys. It's one of:
//
//	path/to/key.pub
//	@jack
//	@jack:selector
//	@https://host/x.keys
//	@https://host/x.keys#selector
//
// The selector is a substring of the line of the key.
type KeyRef struct {
	// Remote reports whether it's a GitHub user or a URL.
	Remote bool

	// Source is the path, the GitHub user, or the URL. It doesn't include the "@" and the selector.
	Source string

	Selector string
}

// GitHub allows letters, digits, and hyphens. Enterprise managed users also have an underscore.
var githubUser = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

// ParseKeyRef parses the reference.
func ParseKeyRef(ref string) (KeyRef, error) {
	source, remote := strings.CutPrefix(ref, "@")
	if !remote {
		if ref == "" {
			return KeyRef{}, fmt.Errorf("%w: it's empty", ErrInvalidKeyRef)
		}

		return KeyRef{Source: ref}, nil
	}

	if strings.Contains(source, "://") {
		location, selector, _ := strings.Cut(source, "#")

		u, err := url.Parse(location)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return KeyRef{}, fmt.Errorf("%w: %q, the URL must start with https://", ErrInvalidKeyRef, ref)
		}

		// The label is public, so it must not contain a password.
		if u.User != nil {
			return KeyRef{}, fmt.Errorf("%w: the URL must not contain a user or a password", ErrInvalidKeyRef)
		}

		return KeyRef{Remote: true, Source: location, Selector: selector}, nil
	}

	user, selector, _ := strings.Cut(source, ":")
	if !githubUser.MatchString(user) {
		return KeyRef{}, fmt.Errorf("%w: %q isn't a GitHub user", ErrInvalidKeyRef, user)
	}

	return KeyRef{Remote: true, Source: user, Selector: selector}, nil
}

// IsURL reports whether the source is a URL.
func (r KeyRef) IsURL() bool { return r.Remote && strings.Contains(r.Source, "://") }

// ID returns the reference without the selector.
func (r KeyRef) ID() string {
	if r.Remote {
		return "@" + r.Source
	}

	return r.Source
}

func (r KeyRef) String() string {
	switch {
	case r.Selector == "":
		return r.ID()
	case r.IsURL():
		return r.ID() + "#" + r.Selector
	default:
		return r.ID() + ":" + r.Selector
	}
}

// URL of the remote public key file.
func (r KeyRef) URL() string {
	if r.IsURL() {
		return r.Source
	}

	return "https://github.com/" + r.Source + ".keys"
}

// Select returns the keys that match the selector, and labels them if the reference is remote.
func (r KeyRef) Select(keys []PublicKey) ([]PublicKey, error) {
	selected := []PublicKey{}

	for _, key := range keys {
		if !strings.Contains(key.String(), r.Selector) {
			continue
		}

		key.Label = ""
		if r.Remote {
			key.Label = r.String()
		}

		selected = append(selected, key)
	}

	if len(selected) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrKeyNotFound, r)
	}

	return selected, nil
}

// FetchPublicKeys downloads all the supported public keys of the source, the selector is ignored.
func FetchPublicKeys(ctx context.Context, client *http.Client, r KeyRef) ([]PublicKey, error) {
	if !r.Remote {
		return nil, fmt.Errorf("%w: %s isn't remote", ErrInvalidKeyRef, r)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.URL(), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch the public keys of %s: %w", r.ID(), err)
	}

	// Don't let a redirect downgrade the connection, or the keys can be replaced.
	secureClient := *client
	secureClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return errors.New("refuse to follow a redirect that isn't https")
		}

		if len(via) >= 10 {
			return errors.New("too many redirects")
		}

		return nil
	}

	res, err := secureClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch the public keys of %s: %w", r.ID(), err)
	}
	defer func() { _ = res.Body.Close() }()

	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to fetch the public keys of %s: %s returned %s", r.ID(), r.URL(), res.Status)
	}

	data, err := io.ReadAll(io.LimitReader(res.Body, maxRemoteKeySize+1))
	if err != nil {
		return nil, fmt.Errorf("failed to fetch the public keys of %s: %w", r.ID(), err)
	}

	if len(data) > maxRemoteKeySize {
		return nil, fmt.Errorf("failed to fetch the public keys of %s: the response is too large", r.ID())
	}

	keys, err := ParsePublicKeys(data)
	if err != nil {
		return nil, fmt.Errorf("%s has no usable SSH key: %w", r.ID(), err)
	}

	return keys, nil
}
