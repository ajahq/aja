package passkey

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"math/big"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// Registration proves that an authenticator holds the key being registered.
// The browser sends what navigator.credentials.create returned (the client
// data and the attestation object); the credential id and the public key
// are read from the authenticator data inside it, never from a separate
// field. The attestation statement is not checked and no certificate chain
// is trusted: aja does not do attestation trust. What is proved is that the
// client data names this server's challenge, origin and RP ID, and that an
// authenticator with user presence and user verification created the key.

// Error codes for registration, in addition to the ones above.
const (
	ErrBadAttestation = "bad_attestation"
	ErrUnsupportedAlg = "unsupported_alg"
)

// Registration is the body part a browser sends to register a passkey.
// Transports is accepted for completeness; aja does not store it.
type Registration struct {
	ClientDataJSON    string   `json:"client_data_json"`
	AttestationObject string   `json:"attestation_object"`
	Transports        []string `json:"transports,omitempty"`
}

// Credential is what a verified registration yields: the values to store.
type Credential struct {
	CredentialID  string // base64url, no padding
	PublicKeySPKI string // base64url, no padding
	Alg           int    // -7 (ES256) or -8 (EdDSA)
	SignCount     uint32
}

// ClientChallenge returns the challenge (base64url) named by the client data
// of a registration, so the server can find and spend it before verifying.
func ClientChallenge(clientDataJSON string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(clientDataJSON)
	if err != nil {
		return "", &Err{Code: ErrBadClientData}
	}
	cd, err := parseClientDataJSON(raw)
	if err != nil || cd.Challenge == "" {
		return "", &Err{Code: ErrBadClientData}
	}
	return cd.Challenge, nil
}

// VerifyRegistration checks a registration against the challenge the server
// issued (raw bytes), the origin of public_url and the rp_id.
func VerifyRegistration(r *Registration, challenge []byte, origin, rpID string) (*Credential, error) {
	cdRaw, err := base64.RawURLEncoding.DecodeString(r.ClientDataJSON)
	if err != nil {
		return nil, &Err{Code: ErrBadClientData}
	}
	cd, err := parseClientDataJSON(cdRaw)
	if err != nil {
		return nil, &Err{Code: ErrBadClientData}
	}
	if code := verifyClientData(cd, protocol.CreateCeremony, challenge, origin); code != "" {
		return nil, &Err{Code: code}
	}

	// The library only decodes here (CBOR and the authenticator data); it
	// verifies no attestation statement. Missing attested credential data
	// is refused by the decoding.
	attRaw, err := base64.RawURLEncoding.DecodeString(r.AttestationObject)
	if err != nil {
		return nil, &Err{Code: ErrBadAttestation}
	}
	parsed, err := (&protocol.AuthenticatorAttestationResponse{
		AuthenticatorResponse: protocol.AuthenticatorResponse{ClientDataJSON: cdRaw},
		AttestationObject:     attRaw,
	}).Parse()
	if err != nil {
		return nil, &Err{Code: ErrBadAttestation}
	}
	ad := parsed.AttestationObject.AuthData
	if len(ad.AttData.CredentialID) == 0 || len(ad.AttData.CredentialPublicKey) == 0 {
		return nil, &Err{Code: ErrBadAttestation}
	}

	rpIDHash := sha256.Sum256([]byte(rpID))
	if err := ad.Verify(rpIDHash[:], nil, false, false); err != nil {
		return nil, &Err{Code: ErrBadRPID}
	}
	if !ad.Flags.HasUserPresent() || !ad.Flags.HasUserVerified() {
		return nil, &Err{Code: ErrUserNotVerified}
	}

	spki, alg, err := coseToSPKI(ad.AttData.CredentialPublicKey)
	if err != nil {
		return nil, err
	}
	return &Credential{
		CredentialID:  base64.RawURLEncoding.EncodeToString(ad.AttData.CredentialID),
		PublicKeySPKI: spki,
		Alg:           alg,
		SignCount:     ad.Counter,
	}, nil
}

// coseToSPKI converts a COSE_Key into the stored form: a base64url SPKI and
// the algorithm. Only ES256 on P-256 (-7) and EdDSA on Ed25519 (-8) pass.
func coseToSPKI(cose []byte) (string, int, error) {
	var head webauthncose.PublicKeyData
	if err := webauthncbor.Unmarshal(cose, &head); err != nil {
		return "", 0, &Err{Code: ErrBadAttestation}
	}
	var pub any
	var alg int
	switch {
	case head.KeyType == int64(webauthncose.EllipticKey) && head.Algorithm == int64(webauthncose.AlgES256):
		var k webauthncose.EC2PublicKeyData
		if err := webauthncbor.Unmarshal(cose, &k); err != nil || k.Curve != int64(webauthncose.P256) ||
			len(k.XCoord) != 32 || len(k.YCoord) != 32 {
			return "", 0, &Err{Code: ErrBadAttestation}
		}
		x, y := new(big.Int).SetBytes(k.XCoord), new(big.Int).SetBytes(k.YCoord)
		if !elliptic.P256().IsOnCurve(x, y) {
			return "", 0, &Err{Code: ErrBadAttestation}
		}
		pub, alg = &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, -7
	case head.KeyType == int64(webauthncose.OctetKey) && head.Algorithm == int64(webauthncose.AlgEdDSA):
		var k webauthncose.OKPPublicKeyData
		if err := webauthncbor.Unmarshal(cose, &k); err != nil || k.Curve != int64(webauthncose.Ed25519) ||
			len(k.XCoord) != ed25519.PublicKeySize {
			return "", 0, &Err{Code: ErrBadAttestation}
		}
		pub, alg = ed25519.PublicKey(k.XCoord), -8
	default:
		return "", 0, &Err{Code: ErrUnsupportedAlg}
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", 0, &Err{Code: ErrBadAttestation}
	}
	return base64.RawURLEncoding.EncodeToString(der), alg, nil
}
