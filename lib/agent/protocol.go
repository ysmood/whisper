// Package agent keeps unlocked private keys in memory, so that people don't have to enter their passphrases again.
//
// A private key never leaves the agent. Clients send it work, such as to unwrap a file key, and get the result back.
package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"

	whisper "github.com/ysmood/whisper/v2/lib"
)

// Protocol is the version of the protocol between the client and the server.
// It only changes when they can't understand each other anymore.
const Protocol = 1

// A request has at most a whole file header, which is at most 1 MiB, and JSON encodes it as base64.
const maxMessageSize = 2 << 20

var (
	// ErrNotRunning means that there is no agent to connect to.
	ErrNotRunning = errors.New("the agent isn't running")

	// ErrAlreadyRunning means that another agent uses the same address.
	ErrAlreadyRunning = errors.New("the agent is already running")

	// ErrProtocol means that the agent was started by another version of whisper.
	ErrProtocol = errors.New("the agent was started by another version of whisper, restart it")

	// ErrKeyNotLoaded means that the agent doesn't have the private key.
	ErrKeyNotLoaded = errors.New("the agent doesn't have the key")
)

type operation string

const (
	opPing   operation = "ping"
	opAdd    operation = "add"
	opList   operation = "list"
	opUnwrap operation = "unwrap"
	opSign   operation = "sign"
	opRemove operation = "remove"
	opStop   operation = "stop"
)

// There is one request and one response for each connection.
type request struct {
	Protocol  int       `json:"protocol"`
	Operation operation `json:"operation"`

	// For opAdd.
	Path       string `json:"path,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`

	// The public key in the SSH wire format. For opRemove, an empty one means all the keys.
	Key []byte `json:"key,omitempty"`

	// For opUnwrap.
	Header []byte `json:"header,omitempty"`

	// For opSign.
	Message []byte `json:"message,omitempty"`
}

// No field can ever have a private key.
type response struct {
	ErrorCode errorCode `json:"errorCode,omitempty"`
	Error     string    `json:"error,omitempty"`

	Keys      []keyInfo `json:"keys,omitempty"`
	FileKey   []byte    `json:"fileKey,omitempty"`
	Signature []byte    `json:"signature,omitempty"`
}

type keyInfo struct {
	Key  []byte `json:"key"`
	Path string `json:"path"`
}

type errorCode string

const codeOther errorCode = "other"

// The errors that a client needs to tell apart.
var errorCodes = map[errorCode]error{
	"protocol":            ErrProtocol,
	"key-not-loaded":      ErrKeyNotLoaded,
	"not-recipient":       whisper.ErrNotRecipient,
	"corrupted":           whisper.ErrCorrupted,
	"passphrase-required": whisper.ErrPassphraseRequired,
	"wrong-passphrase":    whisper.ErrWrongPassphrase,
	"unsupported-key":     whisper.ErrUnsupportedKey,
}

func errorResponse(err error) response {
	for code, target := range errorCodes {
		if errors.Is(err, target) {
			return response{ErrorCode: code, Error: err.Error()}
		}
	}

	return response{ErrorCode: codeOther, Error: err.Error()}
}

// remoteError keeps the message of the server, and can be checked by [errors.Is].
type remoteError struct {
	message string
	target  error
}

func (e *remoteError) Error() string { return e.message }
func (e *remoteError) Unwrap() error { return e.target }

func (r response) err() error {
	if r.ErrorCode == "" {
		return nil
	}

	return &remoteError{r.Error, errorCodes[r.ErrorCode]}
}

func send(conn net.Conn, v any) error {
	err := json.NewEncoder(conn).Encode(v)
	if err != nil {
		return fmt.Errorf("failed to send to the agent connection: %w", err)
	}

	return nil
}

func receive(conn net.Conn, v any) error {
	err := json.NewDecoder(io.LimitReader(conn, maxMessageSize)).Decode(v)
	if err != nil {
		return fmt.Errorf("failed to receive from the agent connection: %w", err)
	}

	return nil
}
