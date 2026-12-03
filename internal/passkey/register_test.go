package passkey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"testing"

	"github.com/ajahq/aja/internal/passkey/softkey"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
)

const (
	regOrigin = "https://aja.example.com"
	regRPID   = "aja.example.com"
	regCred   = "cred-reg"
)

var regChallenge = bytes.Repeat([]byte{7}, 32)

func regES256(t *testing.T) *ecdsaKey {
	t.Helper()
	spki, k, err := softkey.NewES256()
	if err != nil {
		t.Fatal(err)
	}
	return &ecdsaKey{spki, k}
}

type ecdsaKey struct {
	spki string
	k    *ecdsa.PrivateKey
}

func regEd(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	spki, k, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	return spki, k
}

func wantRegErr(t *testing.T, r *softkey.RegResult, code string) {
	t.Helper()
	_, err := VerifyRegistration(&Registration{ClientDataJSON: r.ClientDataJSON, AttestationObject: r.AttestationObject},
		regChallenge, regOrigin, regRPID)
	if Code(err) != code {
		t.Fatalf("error = %v, want code %q", err, code)
	}
}

func TestRegistrationValid(t *testing.T) {
	t.Parallel()
	ec := regES256(t)
	edSPKI, edKey := regEd(t)
	for _, tc := range []struct {
		name string
		key  any
		spki string
		alg  int
		opt  softkey.RegOptions
	}{
		{"es256 none", ec.k, ec.spki, -7, softkey.RegOptions{}},
		{"es256 packed self", ec.k, ec.spki, -7, softkey.RegOptions{Fmt: "packed", Counter: 5}},
		{"ed25519 none", edKey, edSPKI, -8, softkey.RegOptions{}},
		{"ed25519 packed self", edKey, edSPKI, -8, softkey.RegOptions{Fmt: "packed"}},
		{"other format, not verified", ec.k, ec.spki, -7, softkey.RegOptions{Fmt: "apple"}},
	} {
		r := softkey.Register(tc.key, regCred, regChallenge, regOrigin, regRPID, tc.opt)
		c, err := VerifyRegistration(&Registration{ClientDataJSON: r.ClientDataJSON, AttestationObject: r.AttestationObject},
			regChallenge, regOrigin, regRPID)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if c.CredentialID != regCred || c.PublicKeySPKI != tc.spki || c.Alg != tc.alg || c.SignCount != tc.opt.Counter {
			t.Fatalf("%s: credential = %+v", tc.name, c)
		}
		// The stored form parses with the sign-in code.
		if _, err := ParseSPKI(c.PublicKeySPKI, c.Alg); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
}

func TestRegistrationRefusals(t *testing.T) {
	t.Parallel()
	ec := regES256(t)
	reg := func(origin, rpID string, o softkey.RegOptions) *softkey.RegResult {
		return softkey.Register(ec.k, regCred, regChallenge, origin, rpID, o)
	}
	wantRegErr(t, softkey.Register(ec.k, regCred, bytes.Repeat([]byte{8}, 32), regOrigin, regRPID, softkey.RegOptions{}), ErrChallengeMismatch)
	wantRegErr(t, reg("https://evil.example.com", regRPID, softkey.RegOptions{}), ErrBadOrigin)
	wantRegErr(t, reg(regOrigin, "other.example.com", softkey.RegOptions{}), ErrBadRPID)
	wantRegErr(t, reg(regOrigin, regRPID, softkey.RegOptions{Type: "webauthn.get"}), ErrBadClientData)
	wantRegErr(t, reg(regOrigin, regRPID, softkey.RegOptions{Flags: 0x01}), ErrUserNotVerified) // UP only
	wantRegErr(t, reg(regOrigin, regRPID, softkey.RegOptions{Flags: 0x04}), ErrUserNotVerified) // UV only
	wantRegErr(t, reg(regOrigin, regRPID, softkey.RegOptions{NoAttestedData: true}), ErrBadAttestation)
	// Attested data present but with an empty credential id.
	wantRegErr(t, softkey.Register(ec.k, "", regChallenge, regOrigin, regRPID, softkey.RegOptions{}), ErrBadAttestation)
	wantRegErr(t, reg(regOrigin, regRPID, softkey.RegOptions{Alg: -35}), ErrUnsupportedAlg) // ES384 label
	wantRegErr(t, reg(regOrigin, regRPID, softkey.RegOptions{Alg: -257}), ErrUnsupportedAlg)
}

func TestRegistrationRSARefused(t *testing.T) {
	t.Parallel()
	// An RSA COSE key (kty 3, alg -257) is refused with a clear code.
	cose, err := webauthncbor.Marshal(map[int]any{1: 3, 3: -257, -1: []byte{1, 2, 3}, -2: []byte{1, 0, 1}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := coseToSPKI(cose); Code(err) != ErrUnsupportedAlg {
		t.Fatalf("error = %v", err)
	}
}

// A COSE key that names the right algorithm but a wrong curve, or a point that
// is not on the curve, or a short key, is refused.
func TestRegistrationBadKeys(t *testing.T) {
	t.Parallel()
	ec := regES256(t)
	x, y := ec.k.X.FillBytes(make([]byte, 32)), ec.k.Y.FillBytes(make([]byte, 32))
	_, edKey := regEd(t)
	edPub := []byte(edKey.Public().(ed25519.PublicKey))
	for name, key := range map[string]map[int]any{
		"p256 key labelled P-384":   {1: 2, 3: -7, -1: 2, -2: x, -3: y},
		"point off the curve":       {1: 2, 3: -7, -1: 1, -2: x, -3: x},
		"short coordinate":          {1: 2, 3: -7, -1: 1, -2: x[:31], -3: y},
		"ed25519 key labelled X448": {1: 1, 3: -8, -1: 5, -2: edPub},
		"short ed25519 key":         {1: 1, 3: -8, -1: 6, -2: edPub[:31]},
	} {
		cose, err := webauthncbor.Marshal(key)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := coseToSPKI(cose); Code(err) != ErrBadAttestation {
			t.Fatalf("%s: error = %v", name, err)
		}
	}
}

func TestRegistrationMalformed(t *testing.T) {
	t.Parallel()
	ec := regES256(t)
	good := softkey.Register(ec.k, regCred, regChallenge, regOrigin, regRPID, softkey.RegOptions{})
	raw, _ := base64.RawURLEncoding.DecodeString(good.AttestationObject)
	for name, att := range map[string][]byte{
		"empty":     {},
		"not cbor":  []byte("not cbor at all"),
		"truncated": raw[:len(raw)/2],
		"bad map":   {0xbf, 0xff, 0xff},
		"wrong type": func() []byte {
			b, _ := webauthncbor.Marshal("a string")
			return b
		}(),
		"short authData": func() []byte {
			b, _ := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": []byte{1, 2, 3}})
			return b
		}(),
	} {
		r := &softkey.RegResult{ClientDataJSON: good.ClientDataJSON, AttestationObject: base64.RawURLEncoding.EncodeToString(att)}
		t.Run(name, func(t *testing.T) { wantRegErr(t, r, ErrBadAttestation) })
	}
	wantRegErr(t, &softkey.RegResult{ClientDataJSON: "!!", AttestationObject: good.AttestationObject}, ErrBadClientData)
	wantRegErr(t, &softkey.RegResult{ClientDataJSON: good.ClientDataJSON, AttestationObject: "!!"}, ErrBadAttestation)
}

// A key or id the client sends beside the attestation is never read: Registration
// has no such fields, and the result comes from authData only.
func TestRegistrationIgnoresClientKey(t *testing.T) {
	t.Parallel()
	real := regES256(t)
	other := regES256(t)
	r := softkey.Register(real.k, regCred, regChallenge, regOrigin, regRPID, softkey.RegOptions{})
	c, err := VerifyRegistration(&Registration{ClientDataJSON: r.ClientDataJSON, AttestationObject: r.AttestationObject},
		regChallenge, regOrigin, regRPID)
	if err != nil {
		t.Fatal(err)
	}
	if c.PublicKeySPKI != real.spki || c.PublicKeySPKI == other.spki {
		t.Fatal("stored key is not the attested key")
	}
	der, _ := base64.RawURLEncoding.DecodeString(c.PublicKeySPKI)
	if k, err := x509.ParsePKIXPublicKey(der); err != nil || !k.(*ecdsa.PublicKey).Equal(&real.k.PublicKey) {
		t.Fatalf("spki does not hold the attested key: %v", err)
	}
}

func TestClientChallenge(t *testing.T) {
	t.Parallel()
	ec := regES256(t)
	ch := make([]byte, 32)
	_, _ = rand.Read(ch)
	r := softkey.Register(ec.k, regCred, ch, regOrigin, regRPID, softkey.RegOptions{})
	got, err := ClientChallenge(r.ClientDataJSON)
	if err != nil || got != base64.RawURLEncoding.EncodeToString(ch) {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := ClientChallenge("!!"); err == nil {
		t.Fatal("expected error")
	}
}
