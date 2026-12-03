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
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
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

func buildAuthData(rpID string, flags byte, counter uint32) []byte {
	h := sha256.Sum256([]byte(rpID))
	buf := make([]byte, 37)
	copy(buf[:32], h[:])
	buf[32] = flags
	binary.BigEndian.PutUint32(buf[33:], counter)
	return buf
}

func signBytes(key any, signed []byte) ([]byte, error) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		h := sha256.Sum256(signed)
		r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
		if err != nil {
			return nil, err
		}
		return asn1.Marshal(struct {
			R, S *big.Int
		}{r, s})
	case ed25519.PrivateKey:
		sig, err := k.Sign(rand.Reader, signed, crypto.Hash(0))
		return sig, err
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
	return AssertCounter(key, spkiB64, alg, credentialID, challenge, origin, rpID, flags, 0)
}

// AssertCounter is Assert with the authenticator's signature counter set.
func AssertCounter(key any, spkiB64 string, alg int, credentialID string, challenge []byte, origin, rpID string, flags byte, counter uint32) *Result {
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

	authData := buildAuthData(rpID, flags, counter)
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

// RegOptions builds a registration (webauthn.create) response. The zero value
// for each field is the correct, honest behaviour.
type RegOptions struct {
	// Type overrides the client data type ("webauthn.create").
	Type string
	// Flags is the authenticator data flags byte; 0 means UP|UV (0x05). The
	// attested-data bit (0x40) is added unless NoAttestedData is set.
	Flags          byte
	NoAttestedData bool
	// Fmt is the attestation format: "none" (default), "packed" (self
	// attestation) or any other name, sent with an empty statement.
	Fmt     string
	Counter uint32
	// Alg overrides the COSE algorithm written into the public key.
	Alg int
}

// RegResult is a registration ready to post. AttestationObject and
// ClientDataJSON are base64url without padding.
type RegResult struct {
	ClientDataJSON    string
	AttestationObject string
	// CredentialID is the stored form (base64url of the id in authData).
	CredentialID string
}

// coseKey encodes the public half of key as a COSE_Key.
func coseKey(key any, algOverride int) []byte {
	var m map[int]any
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		alg := -7
		if algOverride != 0 {
			alg = algOverride
		}
		m = map[int]any{1: 2, 3: alg, -1: 1,
			-2: k.X.FillBytes(make([]byte, 32)), -3: k.Y.FillBytes(make([]byte, 32))}
	case ed25519.PrivateKey:
		alg := -8
		if algOverride != 0 {
			alg = algOverride
		}
		m = map[int]any{1: 1, 3: alg, -1: 6, -2: []byte(k.Public().(ed25519.PublicKey))}
	default:
		panic("softkey: unsupported key type")
	}
	b, err := webauthncbor.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

// Register builds a registration exactly as a browser returns it from
// navigator.credentials.create. credID must be base64url text (the stored
// id is its decoded bytes re-encoded, and must equal it).
func Register(key any, credID string, challenge []byte, origin, rpID string, o RegOptions) *RegResult {
	idBytes, err := base64.RawURLEncoding.DecodeString(credID)
	if err != nil || base64.RawURLEncoding.EncodeToString(idBytes) != credID {
		panic("softkey: credID is not canonical base64url: " + credID)
	}
	typ := o.Type
	if typ == "" {
		typ = "webauthn.create"
	}
	cdBytes, err := json.Marshal(clientData{
		Type: typ, Challenge: base64.RawURLEncoding.EncodeToString(challenge), Origin: origin,
	})
	if err != nil {
		panic(err)
	}
	flags := o.Flags
	if flags == 0 {
		flags = 0x05
	}
	if !o.NoAttestedData {
		flags |= 0x40
	}
	authData := buildAuthData(rpID, flags, o.Counter)
	if !o.NoAttestedData {
		authData = append(authData, make([]byte, 16)...) // AAGUID
		authData = binary.BigEndian.AppendUint16(authData, uint16(len(idBytes)))
		authData = append(authData, idBytes...)
		authData = append(authData, coseKey(key, o.Alg)...)
	}
	stmt := map[string]any{}
	format := o.Fmt
	if format == "" {
		format = "none"
	}
	if format == "packed" {
		cdHash := sha256.Sum256(cdBytes)
		sig, err := signBytes(key, append(append([]byte{}, authData...), cdHash[:]...))
		if err != nil {
			panic(err)
		}
		alg := -7
		if _, ok := key.(ed25519.PrivateKey); ok {
			alg = -8
		}
		stmt = map[string]any{"alg": alg, "sig": sig}
	}
	att, err := webauthncbor.Marshal(map[string]any{"fmt": format, "attStmt": stmt, "authData": authData})
	if err != nil {
		panic(err)
	}
	return &RegResult{
		ClientDataJSON:    base64.RawURLEncoding.EncodeToString(cdBytes),
		AttestationObject: base64.RawURLEncoding.EncodeToString(att),
		CredentialID:      credID,
	}
}

// RegisterChallenge is Register over a base64url challenge as the server's
// begin step returns it.
func RegisterChallenge(key any, credID, challengeB64, origin, rpID string) *RegResult {
	ch, err := base64.RawURLEncoding.DecodeString(challengeB64)
	if err != nil {
		panic(err)
	}
	return Register(key, credID, ch, origin, rpID, RegOptions{})
}
