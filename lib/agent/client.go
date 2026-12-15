package agent

import (
	"fmt"
	"net"
	"time"

	whisper "github.com/ysmood/whisper/v2/lib"
)

// Client of the agent.
type Client struct {
	dial func() (net.Conn, error)
}

// NewClient that connects to the address, see [Listen].
func NewClient(addr string) *Client {
	return &Client{dial: func() (net.Conn, error) { return dial(addr) }}
}

// Key that the agent has.
type Key struct {
	PublicKey whisper.PublicKey

	// Path of the private key file that it was loaded from.
	Path string
}

// Ping returns [ErrNotRunning] if the agent isn't running.
func (c *Client) Ping() error {
	_, err := c.do(request{Operation: opPing})
	return err
}

// Add a private key file. The path must be absolute, the agent reads the file by itself.
// It returns [whisper.ErrPassphraseRequired] or [whisper.ErrWrongPassphrase] if it can't be unlocked.
func (c *Client) Add(path, passphrase string) error {
	_, err := c.do(request{Operation: opAdd, Path: path, Passphrase: passphrase})
	return err
}

// List the keys.
func (c *Client) List() ([]Key, error) {
	res, err := c.do(request{Operation: opList})
	if err != nil {
		return nil, err
	}

	keys := []Key{}

	for _, info := range res.Keys {
		pub, err := whisper.UnmarshalPublicKey(info.Key)
		if err != nil {
			return nil, err
		}

		keys = append(keys, Key{pub, info.Path})
	}

	return keys, nil
}

// Remove a key.
func (c *Client) Remove(key whisper.PublicKey) error {
	_, err := c.do(request{Operation: opRemove, Key: key.Marshal()})
	return err
}

// RemoveAll the keys.
func (c *Client) RemoveAll() error {
	_, err := c.do(request{Operation: opRemove})
	return err
}

// Stop the agent.
func (c *Client) Stop() error {
	_, err := c.do(request{Operation: opStop})
	return err
}

// Identity uses a private key in the agent without getting the key.
func (c *Client) Identity(key whisper.PublicKey) whisper.Identity {
	return &identity{c, key}
}

type identity struct {
	client *Client
	key    whisper.PublicKey
}

func (i *identity) PublicKey() whisper.PublicKey { return i.key }

func (i *identity) Unwrap(h *whisper.Header) ([]byte, error) {
	res, err := i.client.do(request{Operation: opUnwrap, Key: i.key.Marshal(), Header: h.Bytes()})
	return res.FileKey, err
}

func (i *identity) Sign(message []byte) ([]byte, error) {
	res, err := i.client.do(request{Operation: opSign, Key: i.key.Marshal(), Message: message})
	return res.Signature, err
}

func (c *Client) do(req request) (response, error) {
	conn, err := c.dial()
	if err != nil {
		return response{}, fmt.Errorf("%w: %w", ErrNotRunning, err)
	}
	defer func() { _ = conn.Close() }()

	err = conn.SetDeadline(time.Now().Add(connTimeout))
	if err != nil {
		return response{}, fmt.Errorf("failed to set the deadline of the agent connection: %w", err)
	}

	req.Protocol = Protocol

	err = send(conn, req)
	if err != nil {
		return response{}, err
	}

	res := response{}

	err = receive(conn, &res)
	if err != nil {
		return response{}, err
	}

	return res, res.err()
}
