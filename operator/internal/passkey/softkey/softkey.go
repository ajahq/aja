// Package softkey is a test helper that builds authenticator_data,
// client_data_json and a signature exactly as a browser would, for use in
// tests of internal/passkey. It is only used by tests.
package softkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
)

// Result holds a fully-signed assertion ready for passkey.Verify.
type Result struct {
	CredentialID      string
	ClientDataJSON    string
	AuthenticatorData string
	Signature         string
	// PublicKeySPKI is the base64url (no padding) SPKI of the key.
	PublicKeySPKI string
	// Alg is -7 (ES256) or -8 (EdDSA).
	Alg int
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

func buildAuthData(rpID string, flags byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	buf := make([]byte, 37)
	copy(buf[:32], h[:])
	buf[32] = flags
	return buf
}

func signBytes(key any, signed []byte) ([]byte, error) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		h := sha256.Sum256(signed)
		return ecdsa.SignASN1(rand.Reader, k, h[:])
	case ed25519.PrivateKey:
		return k.Sign(rand.Reader, signed, crypto.Hash(0))
	default:
		return nil, errors.New("unsupported key type")
	}
}

// NewES256 creates a P-256 key and returns its base64url (no padding) SPKI.
func NewES256() (spki string, key *ecdsa.PrivateKey, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return "", nil, err
	}
	return base64.RawURLEncoding.EncodeToString(der), priv, nil
}

// NewEd25519 creates an ed25519 key and returns its base64url (no padding) SPKI.
func NewEd25519() (spki string, key ed25519.PrivateKey, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", nil, err
	}
	return base64.RawURLEncoding.EncodeToString(der), priv, nil
}

// Assert signs a full webauthn.get assertion exactly as a browser would.
//
// key must be a *ecdsa.PrivateKey (alg -7) or ed25519.PrivateKey (alg -8);
// spkiB64 and alg must match the key.
//
// challenge is the 32-byte digest; origin and rpID are passed through
// verbatim; flags is the authenticator_data flags byte (0x05 for UP|UV).
func Assert(key any, spkiB64 string, alg int, credentialID string, challenge []byte, origin, rpID string, flags byte) *Result {
	cd := clientData{
		Type:        "webauthn.get",
		Challenge:   base64.RawURLEncoding.EncodeToString(challenge),
		Origin:      origin,
		CrossOrigin: false,
	}
	cdBytes, err := json.Marshal(cd)
	if err != nil {
		panic(err)
	}

	authData := buildAuthData(rpID, flags)
	signed := make([]byte, 0, len(authData)+32)
	signed = append(signed, authData...)
	cdHash := sha256.Sum256(cdBytes)
	signed = append(signed, cdHash[:]...)

	sig, err := signBytes(key, signed)
	if err != nil {
		panic(err)
	}

	return &Result{
		CredentialID:      credentialID,
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(cdBytes),
		AuthenticatorData: base64.RawURLEncoding.EncodeToString(authData),
		Signature:         base64.RawURLEncoding.EncodeToString(sig),
		PublicKeySPKI:     spkiB64,
		Alg:               alg,
	}
}
