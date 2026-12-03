// Package passkey implements WebAuthn assertion verification (client
// data, origin, RP id hash, user-verification flags and signature) and
// parsing of stored passkeys.
package passkey

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
)

// Passkey is one trusted approver's passkey (the trust file's approvers
// entry: trust.Approver).
type Passkey struct {
	Name          string `json:"name"`
	CredentialID  string `json:"credential_id"`
	PublicKeySPKI string `json:"public_key_spki"`
	Alg           int    `json:"alg"`
}

// Error codes for passkey verification.
const (
	ErrUnknownCredential = "unknown_credential"
	ErrBadClientData     = "bad_client_data"
	ErrChallengeMismatch = "challenge_mismatch"
	ErrBadOrigin         = "bad_origin"
	ErrBadRPID           = "bad_rp_id"
	ErrUserNotVerified   = "user_not_verified"
	ErrBadSignature      = "bad_signature"
)

// Err is a verification error carrying one of the codes above.
type Err struct {
	Code string
}

func (e *Err) Error() string { return "passkey verification failed: " + e.Code }

// Code extracts the error code from an error returned by Verify.
func Code(err error) string {
	if e, ok := err.(*Err); ok {
		return e.Code
	}
	return ""
}

// Assertion is the passkey assertion body.
type Assertion struct {
	CredentialID      string `json:"credential_id"`
	ClientDataJSON    string `json:"client_data_json"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
}

// ClientData is the parsed client_data_json.
type ClientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin *bool  `json:"crossOrigin"`
}

// ParseSPKI parses a base64url (without padding) SPKI public key and returns
// the key. The returned key is *ecdsa.PublicKey for alg -7 (ES256) and
// ed25519.PublicKey for alg -8 (EdDSA); any other algorithm is an error.
func ParseSPKI(spkiB64 string, alg int) (any, error) {
	raw, err := base64.RawURLEncoding.DecodeString(spkiB64)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKIXPublicKey(raw)
	if err != nil {
		return nil, err
	}
	switch alg {
	case -7:
		k256, ok := k.(*ecdsa.PublicKey)
		if !ok || k256.Curve != elliptic.P256() {
			return nil, errors.New("alg -7 requires a P-256 ECDSA key")
		}
		return k256, nil
	case -8:
		if _, ok := k.(ed25519.PublicKey); !ok {
			return nil, errors.New("alg -8 requires an Ed25519 key")
		}
		return k, nil
	default:
		return nil, errors.New("unsupported algorithm")
	}
}

// Verify checks the assertion in order: credential, client data type,
// challenge, origin, authenticator data, signature.
//
// challenge is the 32-byte grant digest, origin is the origin of public_url,
// rpID is the rp_id from the configuration.
func Verify(p *Passkey, a *Assertion, challenge []byte, origin, rpID string) error {
	// 1. credential_id is in the passkeys file (caller passes it in, but
	// re-check defensively).
	if p == nil {
		return &Err{Code: ErrUnknownCredential}
	}
	if a.CredentialID != p.CredentialID {
		return &Err{Code: ErrUnknownCredential}
	}

	clientDataRaw, err := base64.RawURLEncoding.DecodeString(a.ClientDataJSON)
	if err != nil {
		return &Err{Code: ErrBadClientData}
	}

	// 2. type == "webauthn.get".
	var cd ClientData
	if err := json.Unmarshal(clientDataRaw, &cd); err != nil {
		return &Err{Code: ErrBadClientData}
	}
	if cd.Type != "webauthn.get" {
		return &Err{Code: ErrBadClientData}
	}

	// 3. challenge equals the 32-byte grant digest.
	challengeBytes, err := base64.RawURLEncoding.DecodeString(cd.Challenge)
	if err != nil || len(challengeBytes) != 32 {
		return &Err{Code: ErrChallengeMismatch}
	}
	if subtle.ConstantTimeCompare(challengeBytes, challenge) != 1 {
		return &Err{Code: ErrChallengeMismatch}
	}

	// 4. origin matches exactly; crossOrigin absent or false.
	if cd.Origin != origin {
		return &Err{Code: ErrBadOrigin}
	}
	if cd.CrossOrigin != nil && *cd.CrossOrigin {
		return &Err{Code: ErrBadOrigin}
	}

	// 5. authenticator_data checks.
	authData, err := base64.RawURLEncoding.DecodeString(a.AuthenticatorData)
	if err != nil || len(authData) < 37 {
		return &Err{Code: ErrBadRPID}
	}
	rpIDHash := sha256.Sum256([]byte(rpID))
	if subtle.ConstantTimeCompare(authData[:32], rpIDHash[:]) != 1 {
		return &Err{Code: ErrBadRPID}
	}
	flags := authData[32]
	if flags&0x01 == 0 || flags&0x04 == 0 {
		return &Err{Code: ErrUserNotVerified}
	}

	// 6. signature over authenticator_data || SHA-256(client_data_json).
	sig, err := base64.RawURLEncoding.DecodeString(a.Signature)
	if err != nil {
		return &Err{Code: ErrBadSignature}
	}
	cdHash := sha256.Sum256(clientDataRaw)
	signed := make([]byte, 0, len(authData)+32)
	signed = append(signed, authData...)
	signed = append(signed, cdHash[:]...)

	key, err := ParseSPKI(p.PublicKeySPKI, p.Alg)
	if err != nil {
		return &Err{Code: ErrBadSignature}
	}
	switch k := key.(type) {
	case *ecdsa.PublicKey: // alg -7: ASN.1 DER signature over SHA-256 of the signed bytes
		signedHash := sha256.Sum256(signed)
		if !ecdsa.VerifyASN1(k, signedHash[:], sig) {
			return &Err{Code: ErrBadSignature}
		}
	case ed25519.PublicKey: // alg -8: ed25519 over the signed bytes directly
		if !ed25519.Verify(k, signed, sig) {
			return &Err{Code: ErrBadSignature}
		}
	default:
		return &Err{Code: ErrBadSignature}
	}
	return nil
}
