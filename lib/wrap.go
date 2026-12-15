package whisper

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

const fileKeySize = 32

const (
	infoWrap    = "whisper/v11/wrap\x00"
	infoHeader  = "whisper/v11/header"
	infoPayload = "whisper/v11/payload"
)

// wrapInfo ties a wrapped key to one exact public key.
func (k PublicKey) wrapInfo() []byte {
	return append([]byte(infoWrap), k.wire...)
}

// wrapKey encrypts the file key for the public key.
func (k PublicKey) wrapKey(fileKey []byte) ([]byte, error) {
	if key, ok := k.key.(*rsa.PublicKey); ok {
		wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, key, fileKey, k.wrapInfo())
		if err != nil {
			return nil, fmt.Errorf("failed to wrap the file key: %w", err)
		}

		return wrapped, nil
	}

	ecdhKey, err := k.ecdh()
	if err != nil {
		return nil, err
	}

	pub, err := hpke.NewDHKEMPublicKey(ecdhKey)
	if err != nil {
		return nil, fmt.Errorf("failed to wrap the file key: %w", err)
	}

	wrapped, err := hpke.Seal(pub, hpke.HKDFSHA256(), hpke.AES256GCM(), k.wrapInfo(), fileKey)
	if err != nil {
		return nil, fmt.Errorf("failed to wrap the file key: %w", err)
	}

	return wrapped, nil
}

// unwrapKey is the reverse of [PublicKey.wrapKey].
func (k *PrivateKey) unwrapKey(wrapped []byte) ([]byte, error) {
	if key, ok := k.key.(*rsa.PrivateKey); ok {
		return rsa.DecryptOAEP(sha256.New(), nil, key, wrapped, k.pub.wrapInfo())
	}

	ecdhKey, err := k.ecdh()
	if err != nil {
		return nil, err
	}

	prv, err := hpke.NewDHKEMPrivateKey(ecdhKey)
	if err != nil {
		return nil, err
	}

	return hpke.Open(prv, hpke.HKDFSHA256(), hpke.AES256GCM(), k.pub.wrapInfo(), wrapped)
}

func deriveKey(fileKey []byte, info string) ([]byte, error) {
	key, err := hkdf.Key(sha256.New, fileKey, nil, info, 32)
	if err != nil {
		return nil, fmt.Errorf("failed to derive a key: %w", err)
	}

	return key, nil
}

func headerMAC(fileKey, header []byte) ([]byte, error) {
	key, err := deriveKey(fileKey, infoHeader)
	if err != nil {
		return nil, err
	}

	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(header)

	return mac.Sum(nil), nil
}

func base64Raw(b []byte) string {
	return base64.RawStdEncoding.EncodeToString(b)
}
