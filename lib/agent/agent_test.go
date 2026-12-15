package agent

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ysmood/got"
	whisper "github.com/ysmood/whisper/lib"
)

var keyNames = []string{"ed25519", "p256", "p384", "p521", "rsa"}

func keyPath(g got.G, name string) string {
	p, err := filepath.Abs(filepath.Join("..", "testdata", name))
	g.E(err)
	return p
}

func public(g got.G, name string) whisper.PublicKey {
	keys, err := whisper.ParsePublicKeys(g.Read(keyPath(g, name) + ".pub").Bytes())
	g.E(err)
	return keys[0]
}

func testAddr(g got.G) string {
	if runtime.GOOS == "windows" {
		return `\\.\pipe\whisper-test-` + g.RandStr(16)
	}

	// The temp directory of the test is too long for a socket.
	dir, err := os.MkdirTemp("", "wsp")
	g.E(err)
	g.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "a.sock")
}

func serve(g got.G) (*Client, string) {
	addr := testAddr(g)
	l, err := Listen(addr)
	g.E(err)

	done := make(chan error, 1)
	go func() { done <- NewServer().Serve(l) }()

	client := NewClient(addr)
	g.Cleanup(func() {
		_ = client.Stop()
		g.E(<-done)
	})

	return client, addr
}

func TestAgent(t *testing.T) {
	g := got.T(t)
	client, addr := serve(g)

	g.E(client.Ping())
	_, err := Listen(addr)
	g.Is(err, ErrAlreadyRunning)

	for _, name := range keyNames {
		g.E(client.Add(keyPath(g, name), ""))
		g.E(client.Add(keyPath(g, name), ""))
	}

	keys, err := client.List()
	g.E(err)
	g.Len(keys, len(keyNames))
	g.Eq(keys[0].Path, keyPath(g, "ed25519"))

	data := bytes.Repeat([]byte("hello"), 50000)

	for _, name := range keyNames {
		id := client.Identity(public(g, name))

		b, err := whisper.EncryptBytes(data, whisper.EncryptOptions{
			To: []whisper.PublicKey{public(g, name)}, Signer: id, NoCompress: true,
		})
		g.E(err)

		out, err := whisper.DecryptBytes(b, whisper.DecryptOptions{Identity: id, From: []whisper.PublicKey{public(g, name)}})
		g.E(err)
		g.True(bytes.Equal(out, data))

		// The errors are the same as the ones of a local key.
		_, err = whisper.DecryptBytes(b, whisper.DecryptOptions{Identity: client.Identity(public(g, "ed25519_2"))})
		g.Is(err, ErrKeyNotLoaded)
	}

	b, err := whisper.EncryptBytes(data, whisper.EncryptOptions{To: []whisper.PublicKey{public(g, "rsa")}})
	g.E(err)
	_, err = whisper.DecryptBytes(b, whisper.DecryptOptions{Identity: client.Identity(public(g, "p256"))})
	g.Is(err, whisper.ErrNotRecipient)

	b[100] ^= 1
	_, err = whisper.DecryptBytes(b, whisper.DecryptOptions{Identity: client.Identity(public(g, "rsa"))})
	g.Is(err, whisper.ErrCorrupted)

	g.E(client.Remove(public(g, "rsa")))
	g.Is(client.Remove(public(g, "rsa")), ErrKeyNotLoaded)
	keys, err = client.List()
	g.E(err)
	g.Len(keys, len(keyNames)-1)

	g.E(client.RemoveAll())
	keys, err = client.List()
	g.E(err)
	g.Len(keys, 0)
}

// A new agent can start right after the old one stops.
func TestAgentRestart(t *testing.T) {
	g := got.T(t)
	addr := testAddr(g)
	client := NewClient(addr)

	for range 50 {
		l, err := Listen(addr)
		g.E(err)

		done := make(chan error, 1)
		go func() { done <- NewServer().Serve(l) }()

		g.E(client.Ping())
		g.E(client.Stop())
		g.Is(client.Ping(), ErrNotRunning)
		g.E(<-done)
	}
}

func TestAgentPassphrase(t *testing.T) {
	g := got.T(t)
	client, _ := serve(g)
	path := keyPath(g, "ed25519_passphrase")

	g.Is(client.Add(path, ""), whisper.ErrPassphraseRequired)
	g.Is(client.Add(path, "wrong"), whisper.ErrWrongPassphrase)
	g.E(client.Add(path, "test"))

	g.Err(client.Add("relative", ""))
	g.Err(client.Add(path+"-missing", ""))
}

func TestAgentNotRunning(t *testing.T) {
	g := got.T(t)
	addr := testAddr(g)

	g.Is(NewClient(addr).Ping(), ErrNotRunning)

	if runtime.GOOS == "windows" {
		return
	}

	// It never removes a file that isn't a socket.
	g.WriteFile(addr, "important")
	_, err := Listen(addr)
	g.Err(err)
	g.Eq(g.Read(addr).String(), "important")

	_, err = Listen(filepath.Join(filepath.Dir(addr), strings.Repeat("a", 100)))
	g.Err(err)

	// The socket of an agent that was killed.
	stale := addr + "2"
	l, err := net.Listen("unix", stale)
	g.E(err)
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	g.E(l.Close())
	l, err = Listen(stale)
	g.E(err)
	stat, err := os.Stat(stale)
	g.E(err)
	g.Eq(stat.Mode().Perm(), os.FileMode(0o600))
	g.E(l.Close())
}

func TestAgentProtocol(t *testing.T) {
	g := got.T(t)
	_, addr := serve(g)

	raw := func(v any) string {
		conn, err := dial(addr)
		g.E(err)
		defer func() { _ = conn.Close() }()
		g.E(json.NewEncoder(conn).Encode(v))
		b, _ := io.ReadAll(conn)
		return string(b)
	}

	g.Has(raw(request{Protocol: Protocol + 1, Operation: opList}), "protocol")
	g.Has(raw(request{Protocol: Protocol, Operation: "unknown"}), "unknown operation")
	g.Eq(raw("invalid"), "")

	// Any version can stop it.
	g.Eq(raw(request{Protocol: Protocol + 1, Operation: opStop}), "{}\n")
}

// Send every request, and check that no response has any form of the private keys.
func TestPrivateKeyNeverLeaves(t *testing.T) {
	g := got.T(t)
	client, addr := serve(g)

	secrets := map[string][]byte{}
	names := append([]string{"ed25519_passphrase"}, keyNames...)

	for _, name := range names {
		pass := ""
		if name == "ed25519_passphrase" {
			pass = "test"
		}
		g.E(client.Add(keyPath(g, name), pass))

		file := g.Read(keyPath(g, name)).Bytes()
		key, err := whisper.ParsePrivateKey(file, pass)
		g.E(err)

		// A part in the middle of the file, the start of it is the same for all the keys.
		secrets[name+" file"] = file[len(file)/2 : len(file)/2+24]

		switch k := key.Signer().(type) {
		case ed25519.PrivateKey:
			secrets[name+" seed"] = k.Seed()
		case *ecdsa.PrivateKey:
			d, err := k.Bytes()
			g.E(err)
			secrets[name+" d"] = d
		case *rsa.PrivateKey:
			secrets[name+" d"] = k.D.Bytes()
			secrets[name+" p"] = k.Primes[0].Bytes()
			secrets[name+" q"] = k.Primes[1].Bytes()
		}
	}

	encrypted, err := whisper.EncryptBytes([]byte("hi"), whisper.EncryptOptions{To: []whisper.PublicKey{public(g, "rsa")}})
	g.E(err)
	header, err := whisper.ReadHeader(bytes.NewReader(encrypted))
	g.E(err)

	message := append([]byte("whisper/v11/sign\x00"), make([]byte, 73)...)
	responses := 0

	for _, op := range []operation{opPing, opAdd, opList, opUnwrap, opSign, "export", "", opRemove, opAdd, opStop} {
		for _, name := range names {
			conn, err := dial(addr)
			if op == opStop && responses > 0 && err != nil {
				break // It already stopped.
			}
			g.E(err)

			g.E(send(conn, request{
				Protocol: Protocol, Operation: op, Path: keyPath(g, name), Passphrase: "test",
				Key: public(g, name).Marshal(), Header: header.Bytes(), Message: message,
			}))
			b, err := io.ReadAll(conn)
			g.E(err)
			g.E(conn.Close())
			responses++

			res := response{}
			g.E(json.Unmarshal(b, &res))
			all := append(b, fmt.Appendf(nil, "%s%s%s%s", res.Error, res.FileKey, res.Signature, res.Keys)...)

			for secret, value := range secrets {
				g.Desc("%s %s %s", op, name, secret).False(bytes.Contains(all, value))
			}
		}
	}

	g.Gt(responses, 50)
}
