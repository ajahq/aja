// Package seal seals operator-issued tokens to an agent's X25519 public key.
// Only the agent holding the matching private key can read the token; not
// even the operator can read it back.
package seal

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"golang.org/x/crypto/nacl/box"
)

// Seal seals msg to the recipient's X25519 public key using anonymous
// public-key encryption (curve25519/ChaCha20-Poly1305).
func Seal(recipient *[32]byte, msg []byte) ([]byte, error) {
	return box.SealAnonymous(nil, msg, recipient, rand.Reader)
}

// Open opens a sealed message with the recipient's key pair. It reports
// whether opening succeeded; a false return means the message could not be
// authenticated (wrong key or tampered ciphertext).
func Open(pub, priv *[32]byte, sealed []byte) ([]byte, bool) {
	return box.OpenAnonymous(nil, sealed, pub, priv)
}

// ParseRecipient decodes a standard-base64 X25519 public key of exactly
// 32 bytes and rejects a low-order point: sealing to one yields a shared key
// anyone can derive, so the token would be readable without the agent's
// private key.
func ParseRecipient(b64 string) (*[32]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("seal: bad base64 recipient key: %w", err)
	}
	if len(raw) != 32 {
		return nil, fmt.Errorf("seal: recipient key is %d bytes, want 32", len(raw))
	}
	if err := checkNotLowOrder(raw); err != nil {
		return nil, err
	}
	var key [32]byte
	copy(key[:], raw)
	return &key, nil
}

// probeScalar is a fixed X25519 private key used only to detect low-order
// public keys: crypto/ecdh refuses the exchange when the shared secret is
// all zero, which is exactly the low-order case.
var probeScalar = func() *ecdh.PrivateKey {
	seed := make([]byte, 32)
	seed[0] = 9
	k, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		panic(err)
	}
	return k
}()

// checkNotLowOrder rejects a public key with which X25519 yields an all-zero
// shared secret.
func checkNotLowOrder(raw []byte) error {
	pub, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return fmt.Errorf("seal: bad recipient key: %w", err)
	}
	if _, err := probeScalar.ECDH(pub); err != nil {
		return errors.New("seal: recipient key is a low-order point")
	}
	return nil
}
