package agent

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	whisper "github.com/ysmood/whisper/lib"
)

// Unlocking a private key is slow on purpose, so it can't be too short.
const connTimeout = 30 * time.Second

// Server keeps the private keys.
type Server struct {
	Logger *slog.Logger

	lock sync.RWMutex
	keys []loadedKey
}

type loadedKey struct {
	key  *whisper.PrivateKey
	path string
}

// NewServer creates a server without any keys.
func NewServer() *Server {
	return &Server{Logger: slog.Default()}
}

// Serve until a client asks it to stop, or the listener is closed.
func (s *Server) Serve(l net.Listener) error {
	wg := sync.WaitGroup{}
	defer wg.Wait()

	for {
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}

			return fmt.Errorf("failed to accept a connection: %w", err)
		}

		wg.Go(func() { s.handleConn(conn, l) })
	}
}

func (s *Server) handleConn(conn net.Conn, l net.Listener) {
	defer func() { _ = conn.Close() }()

	err := conn.SetDeadline(time.Now().Add(connTimeout))
	if err != nil {
		s.Logger.Warn("failed to set the deadline", "err", err)
		return
	}

	req := request{}

	err = receive(conn, &req)
	if err != nil {
		s.Logger.Warn("invalid request", "err", err)
		return
	}

	// Stop before the response, so that a new agent can start right after the client gets it.
	if req.Operation == opStop {
		_ = l.Close()
	}

	res, err := s.handle(req)
	if err != nil {
		res = errorResponse(err)
	}

	err = send(conn, res)
	if err != nil {
		s.Logger.Warn("failed to respond", "err", err)
	}
}

func (s *Server) handle(req request) (response, error) {
	// Clients of any version can stop it.
	if req.Operation == opStop {
		return response{}, nil
	}

	if req.Protocol != Protocol {
		return response{}, ErrProtocol
	}

	switch req.Operation {
	case opPing:
		return response{}, nil
	case opAdd:
		return response{}, s.add(req.Path, req.Passphrase)
	case opList:
		return s.list(), nil
	case opRemove:
		return response{}, s.remove(req.Key)
	case opUnwrap:
		key, err := s.find(req.Key)
		if err != nil {
			return response{}, err
		}

		header, err := whisper.ReadHeader(bytes.NewReader(req.Header))
		if err != nil {
			return response{}, err
		}

		fileKey, err := key.Unwrap(header)

		return response{FileKey: fileKey}, err
	case opSign:
		key, err := s.find(req.Key)
		if err != nil {
			return response{}, err
		}

		// It checks that the message is from whisper, so that nobody can sign in to an SSH server with it.
		signature, err := key.Sign(req.Message)

		return response{Signature: signature}, err
	default:
		return response{}, fmt.Errorf("unknown operation: %q", req.Operation)
	}
}

// The server reads the file by itself, so the unlocked key only exists in the server.
func (s *Server) add(path, passphrase string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("the path of the private key must be absolute: %s", path)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read the private key: %w", err)
	}

	key, err := whisper.ParsePrivateKey(data, passphrase)
	if err != nil {
		return err
	}

	s.lock.Lock()
	defer s.lock.Unlock()

	for i, k := range s.keys {
		if k.key.PublicKey().Equal(key.PublicKey()) {
			s.keys[i].path = path
			return nil
		}
	}

	s.keys = append(s.keys, loadedKey{key, path})

	return nil
}

func (s *Server) list() response {
	s.lock.RLock()
	defer s.lock.RUnlock()

	res := response{}
	for _, k := range s.keys {
		res.Keys = append(res.Keys, keyInfo{k.key.PublicKey().Marshal(), k.path})
	}

	return res
}

func (s *Server) remove(key []byte) error {
	s.lock.Lock()
	defer s.lock.Unlock()

	if len(key) == 0 {
		s.keys = nil
		return nil
	}

	for i, k := range s.keys {
		if bytes.Equal(k.key.PublicKey().Marshal(), key) {
			s.keys = append(s.keys[:i:i], s.keys[i+1:]...)
			return nil
		}
	}

	return ErrKeyNotLoaded
}

func (s *Server) find(key []byte) (*whisper.PrivateKey, error) {
	s.lock.RLock()
	defer s.lock.RUnlock()

	for _, k := range s.keys {
		if bytes.Equal(k.key.PublicKey().Marshal(), key) {
			return k.key, nil
		}
	}

	return nil, ErrKeyNotLoaded
}
