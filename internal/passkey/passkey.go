// Package passkey implements WebAuthn assertion verification (the checks
// listed on Verify) and parsing of stored passkeys.
//
// The checks are made by github.com/go-webauthn/webauthn: the client data
// and the authenticator data are verified with the protocol package, and
// the signature with the COSE key the library verifies it against.
package passkey

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// Passkey is one entry of the passkeys file. CreatedAt and LastUsedAt are
// unix seconds; missing in older files they are 0. Person is the person the
// passkey belongs to; missing in older files it is "" (migrated to
// bootstrap_person at startup).
type Passkey struct {
	Name          string `json:"name"`
	Person        string `json:"person,omitempty"`
	CredentialID  string `json:"credential_id"`
	PublicKeySPKI string `json:"public_key_spki"`
	Alg           int    `json:"alg"`
	CreatedAt     int64  `json:"created_at,omitempty"`
	LastUsedAt    int64  `json:"last_used_at,omitempty"`
	// SignCount is the highest WebAuthn signature counter the server has
	// accepted from this passkey (clone detection). Missing in older files
	// it is 0; synced passkeys report 0 forever.
	SignCount uint32 `json:"sign_count,omitempty"`
}

// CounterAcceptable reports whether a signature counter seen in an assertion
// is acceptable against the stored one (WebAuthn clone detection). When both
// are 0 the authenticator keeps no counter (synced passkeys) and the check is
// skipped; otherwise the seen value must be strictly greater than the stored
// one. It never requires seen == stored+1: some keys share one counter.
func CounterAcceptable(stored, seen uint32) bool {
	if seen == 0 && stored == 0 {
		return true
	}
	return seen > stored
}

// PasskeyFile is the set of stored passkeys.
type PasskeyFile []Passkey

// CredentialID returns the passkey with the given credential id, or nil.
func (f PasskeyFile) CredentialID(id string) *Passkey {
	for i := range f {
		if f[i].CredentialID == id {
			return &f[i]
		}
	}
	return nil
}

// Error codes for passkey verification, one per check that Verify makes.
const (
	ErrNotPending        = "not_pending"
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

// Verify checks the assertion in this order: the credential is the given
// passkey; the client data holds the right type, challenge and origin; the
// authenticator data holds the RP ID hash and the user presence and
// verification flags; the signature is valid. The server checks that the
// request is still pending before it calls Verify.
//
// challenge is the 32-byte grant digest, origin is the origin of public_url,
// rpID is the rp_id from the configuration.
//
// Verify does not look at the signature counter: it is also used to re-check
// an assertion that was stored earlier, where a counter below the passkey's
// current one is normal. Callers that decide something live use
// VerifyCounter and enforce the counter themselves.
func Verify(p *Passkey, a *Assertion, challenge []byte, origin, rpID string) error {
	_, err := VerifyCounter(p, a, challenge, origin, rpID)
	return err
}

// VerifyCounter is Verify that also returns the signature counter of the
// assertion's authenticator data (0 on error). It enforces nothing about it:
// see CounterAcceptable.
func VerifyCounter(p *Passkey, a *Assertion, challenge []byte, origin, rpID string) (uint32, error) {
	// 1. credential_id is in the passkeys file (caller passes it in, but
	// re-check defensively).
	if p == nil {
		return 0, &Err{Code: ErrUnknownCredential}
	}
	if a.CredentialID != p.CredentialID {
		return 0, &Err{Code: ErrUnknownCredential}
	}

	// 2. client_data_json parses and holds the type, the challenge and the
	// origin.
	clientDataRaw, err := base64.RawURLEncoding.DecodeString(a.ClientDataJSON)
	if err != nil {
		return 0, &Err{Code: ErrBadClientData}
	}
	cd, err := parseClientDataJSON(clientDataRaw)
	if err != nil {
		return 0, &Err{Code: ErrBadClientData}
	}
	if code := verifyClientData(cd, protocol.AssertCeremony, challenge, origin); code != "" {
		return 0, &Err{Code: code}
	}

	// 3. authenticator_data holds the rp_id hash and the flags.
	authDataRaw, err := base64.RawURLEncoding.DecodeString(a.AuthenticatorData)
	if err != nil {
		return 0, &Err{Code: ErrBadRPID}
	}
	var authData protocol.AuthenticatorData
	if err := authData.Unmarshal(authDataRaw); err != nil {
		return 0, &Err{Code: ErrBadRPID}
	}
	rpIDHash := sha256.Sum256([]byte(rpID))
	// The rp_id hash is checked on its own first, so that a mismatch is
	// reported as such and not as a missing flag.
	if err := authData.Verify(rpIDHash[:], nil, false, false); err != nil {
		return 0, &Err{Code: ErrBadRPID}
	}
	if err := authData.Verify(rpIDHash[:], nil, true, true); err != nil {
		return 0, &Err{Code: ErrUserNotVerified}
	}

	// 4. signature over authenticator_data || SHA-256(client_data_json).
	sig, err := base64.RawURLEncoding.DecodeString(a.Signature)
	if err != nil {
		return 0, &Err{Code: ErrBadSignature}
	}
	cose, err := coseKey(p)
	if err != nil {
		return 0, &Err{Code: ErrBadSignature}
	}
	// The library verifies the assertion as a whole: the client data and the
	// authenticator data were checked above, so the signature is what can
	// fail here.
	parsed := &protocol.ParsedCredentialAssertionData{
		Response: protocol.ParsedAssertionResponse{
			CollectedClientData: *cd,
			AuthenticatorData:   authData,
			Signature:           sig,
		},
		Raw: protocol.CredentialAssertionResponse{
			AssertionResponse: protocol.AuthenticatorAssertionResponse{
				AuthenticatorResponse: protocol.AuthenticatorResponse{
					ClientDataJSON: clientDataRaw,
				},
				AuthenticatorData: authDataRaw,
				Signature:         sig,
			},
		},
	}
	err = parsed.Verify(
		base64.RawURLEncoding.EncodeToString(challenge), // stored challenge
		rpID,                       // relying party id
		"",                         // app id (the FIDO AppID extension is not used)
		[]string{origin}, nil, nil, // allowed origins, opaque origins, top origins
		protocol.TopOriginExplicitVerificationMode,
		false,      // cross-origin requests are not allowed
		true, true, // user verification and user presence are required
		cose, // the credential public key in COSE form
		protocol.SignaturePolicy{},
	)
	if err != nil {
		return 0, &Err{Code: ErrBadSignature}
	}
	return authData.Counter, nil
}

// parseClientDataJSON parses client_data_json into the library's client data
// structure, the same one the library fills in when it parses a credential
// assertion response.
func parseClientDataJSON(raw []byte) (*protocol.CollectedClientData, error) {
	var cd protocol.CollectedClientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return nil, err
	}
	return &cd, nil
}

// verifyClientData checks the client data with the library and returns the
// error code of the first failing check, or "" when the client data is good.
//
// The library checks the client data in a fixed order (type,
// challenge, origin, cross-origin) and reports only the first failure, so
// every check is run on its own here, with the other checks neutralised, to
// map the failure onto the package's own error codes.
func verifyClientData(cd *protocol.CollectedClientData, ceremony protocol.CeremonyType, challenge []byte, origin string) string {
	// The type is "webauthn.get" (or "webauthn.create" at registration).
	if cd.Type != ceremony {
		return ErrBadClientData
	}
	// The client data is checked with the top origin removed: aja does not
	// accept a top origin, so it is refused along with the origin below.
	noTopOrigin := *cd
	noTopOrigin.TopOrigin = ""

	// The library validates the (deprecated) token binding member of the
	// client data as well. With the challenge, the origin and the
	// cross-origin flag neutralised, only the token binding can fail this
	// check, and a client data carrying an invalid one is malformed.
	if err := noTopOrigin.Verify(
		cd.Challenge,
		ceremony,
		[]string{cd.Origin}, nil, nil,
		protocol.TopOriginExplicitVerificationMode,
		true,
	); err != nil {
		return ErrBadClientData
	}

	// The challenge equals the 32-byte grant digest. The client's own origin
	// is allowed and a cross-origin request is permitted for this check, so
	// that only the challenge can fail it.
	if err := noTopOrigin.Verify(
		base64.RawURLEncoding.EncodeToString(challenge),
		ceremony,
		[]string{cd.Origin}, nil, nil,
		protocol.TopOriginExplicitVerificationMode,
		true,
	); err != nil {
		return ErrChallengeMismatch
	}

	// The origin matches the origin of public_url exactly and crossOrigin is
	// absent or false. The client's own challenge is verified for this
	// check, so that only the origin or the cross-origin flag can fail it.
	// The library's matcher ignores case, default ports and paths; aja
	// keeps exact matching, so also compare the origins as strings.
	if cd.Origin != origin {
		return ErrBadOrigin
	}
	if err := cd.Verify(
		cd.Challenge,
		ceremony,
		[]string{origin}, nil, nil,
		protocol.TopOriginExplicitVerificationMode,
		false,
	); err != nil {
		return ErrBadOrigin
	}
	return ""
}

// coseKey converts the stored SPKI public key into the COSE_Key form the
// library verifies a signature against. Only the two algorithms aja
// accepts are supported: ES256 (-7) and EdDSA (-8).
func coseKey(p *Passkey) ([]byte, error) {
	key, err := ParseSPKI(p.PublicKeySPKI, p.Alg)
	if err != nil {
		return nil, err
	}
	switch k := key.(type) {
	case *ecdsa.PublicKey: // alg -7: ES256, a P-256 key
		return webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
			PublicKeyData: webauthncose.PublicKeyData{
				KeyType:   int64(webauthncose.EllipticKey),
				Algorithm: int64(webauthncose.AlgES256),
			},
			Curve:  int64(webauthncose.P256),
			XCoord: k.X.FillBytes(make([]byte, 32)),
			YCoord: k.Y.FillBytes(make([]byte, 32)),
		})
	case ed25519.PublicKey: // alg -8: EdDSA, an Ed25519 key
		return webauthncbor.Marshal(webauthncose.OKPPublicKeyData{
			PublicKeyData: webauthncose.PublicKeyData{
				KeyType:   int64(webauthncose.OctetKey),
				Algorithm: int64(webauthncose.AlgEdDSA),
			},
			Curve:  int64(webauthncose.Ed25519),
			XCoord: k,
		})
	default:
		return nil, errors.New("unsupported algorithm")
	}
}
