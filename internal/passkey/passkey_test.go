package passkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/passkey/softkey"
)

const (
	testOrigin = "https://aja.example.com"
	testRPID   = "aja.example.com"
	testCredID = "cred-1_-"
)

func freshChallenge() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// newPasskey builds a stored passkey with a fresh key of the given COSE alg
// (-7 ES256, -8 EdDSA) and returns it with the private key for signing.
func newPasskey(t *testing.T, alg int) (*Passkey, any) {
	t.Helper()
	var (
		spki string
		priv any
		err  error
	)
	if alg == -7 {
		spki, priv, err = softkey.NewES256()
	} else {
		spki, priv, err = softkey.NewEd25519()
	}
	if err != nil {
		t.Fatal(err)
	}
	return &Passkey{Name: "test", CredentialID: testCredID, PublicKeySPKI: spki, Alg: alg}, priv
}

// signAssertion has the softkey authenticator sign challenge ch for the given
// origin, rpID and flags, and wraps the result as an Assertion.
func signAssertion(p *Passkey, key any, ch []byte, origin, rpID string, flags byte) *Assertion {
	res := softkey.Assert(key, p.PublicKeySPKI, p.Alg, testCredID, ch, origin, rpID, flags)
	return &Assertion{
		CredentialID:      res.CredentialID,
		ClientDataJSON:    res.ClientDataJSON,
		AuthenticatorData: res.AuthenticatorData,
		Signature:         res.Signature,
	}
}

var base64RawURLEncoding = base64.RawURLEncoding

func mustDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestVerify: the happy path for both algorithms, and one refusal per check
// Verify makes. Each refused assertion is validly signed (unless the signature
// is what is being tampered with), so the named check is the only thing wrong
// with it. The verifier's origin is always testOrigin.
func TestVerify(t *testing.T) {
	const (
		upuv = 0x05
		up   = 0x01 // UP only, no UV
		uv   = 0x04 // UV only, no UP
	)
	// rewriteClientData swaps old for new in the (signed) client data JSON.
	rewriteClientData := func(old, new string) func(*testing.T, *Assertion) {
		return func(t *testing.T, a *Assertion) {
			cd := string(mustDecode(t, a.ClientDataJSON))
			if !strings.Contains(cd, old) {
				t.Fatalf("client data %q lacks %q", cd, old)
			}
			a.ClientDataJSON = base64RawURLEncoding.EncodeToString([]byte(strings.Replace(cd, old, new, 1)))
		}
	}
	type verifyCase struct {
		name   string
		alg    int
		origin string // origin the authenticator signed for ("" = testOrigin)
		rpID   string // rp id the authenticator signed for ("" = testRPID)
		flags  byte   // 0 = upuv
		tweak  func(*testing.T, *Assertion)
		want   string // "" = success
	}
	cases := []verifyCase{
		{name: "ES256 success", alg: -7},
		{name: "EdDSA success", alg: -8},
		{name: "unknown credential", alg: -7, want: ErrUnknownCredential,
			tweak: func(_ *testing.T, a *Assertion) { a.CredentialID = "wrong-id" }},
		{name: "type is not webauthn.get", alg: -7, want: ErrBadClientData,
			tweak: rewriteClientData(`"webauthn.get"`, `"webauthn.create"`)},
		{name: "crossOrigin true", alg: -7, want: ErrBadOrigin,
			tweak: rewriteClientData(`"crossOrigin":false`, `"crossOrigin":true`)},
		{name: "user not verified (UP only)", alg: -7, flags: up, want: ErrUserNotVerified},
		{name: "user not present (UV only)", alg: -7, flags: uv, want: ErrUserNotVerified},
		{name: "bad signature", alg: -7, want: ErrBadSignature,
			tweak: func(_ *testing.T, a *Assertion) {
				a.Signature = base64RawURLEncoding.EncodeToString([]byte("bogus-signature"))
			}},
	}
	// Origin is an exact string match: the library matcher ignores case,
	// default ports and paths; aja refuses all of them.
	for _, o := range []string{
		"https://evil.example",
		"http://aja.example.com",               // wrong scheme
		"https://aja.example.com:8443",         // wrong port
		"https://aja.example.com.evil.example", // look-alike host
		"https://sub.aja.example.com",          // subdomain
		"https://AJA.example.com",              // case difference
		"https://aja.example.com:443",          // default port
		"https://aja.example.com/x",            // path
	} {
		cases = append(cases, verifyCase{name: "wrong origin " + o, alg: -7, origin: o, want: ErrBadOrigin})
	}
	for _, r := range []string{
		"other.rp",
		"aja.example.com.evil.example", // look-alike host
		"sub.aja.example.com",          // subdomain
		"aja.example",                  // parent domain
	} {
		for _, alg := range []int{-7, -8} {
			if alg == -8 && r != "other.rp" {
				continue
			}
			cases = append(cases, verifyCase{name: fmt.Sprintf("wrong rp id %s alg %d", r, alg), alg: alg, rpID: r, want: ErrBadRPID})
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, key := newPasskey(t, tc.alg)
			origin, rpID, flags := tc.origin, tc.rpID, tc.flags
			if origin == "" {
				origin = testOrigin
			}
			if rpID == "" {
				rpID = testRPID
			}
			if flags == 0 {
				flags = upuv
			}
			ch := freshChallenge()
			a := signAssertion(p, key, ch, origin, rpID, flags)
			if tc.tweak != nil {
				tc.tweak(t, a)
			}
			err := Verify(p, a, ch, testOrigin, testRPID)
			if Code(err) != tc.want || (tc.want == "" && err != nil) {
				t.Errorf("err = %v (code %q), want code %q", err, Code(err), tc.want)
			}
		})
	}
}

func p384SPKI() (string, *ecdsa.PrivateKey) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(der), priv
}

// TestP384Refused: a P-384 SPKI with alg -7 is rejected by ParseSPKI, and
// Verify with a stored passkey holding one returns bad_signature.
func TestP384Refused(t *testing.T) {
	spki, key := p384SPKI()
	if _, err := ParseSPKI(spki, -7); err == nil {
		t.Error("ParseSPKI accepted a P-384 key for alg -7")
	}
	ch := freshChallenge()
	p := &Passkey{Name: "test", CredentialID: testCredID, PublicKeySPKI: spki, Alg: -7}
	a := signAssertion(p, key, ch, testOrigin, testRPID, 0x05)
	if err := Verify(p, a, ch, testOrigin, testRPID); Code(err) != ErrBadSignature {
		t.Errorf("code = %q, want %q", Code(err), ErrBadSignature)
	}
}

// TestVerifyByteFlipFails: a successful verification fails once any single
// byte of the grant changes. The WebAuthn challenge is SHA-256 of the stored
// grant bytes, so flipping one byte of the grant bytes changes the digest and
// the assertion (which signed the original digest) must fail with
// challenge_mismatch.
func TestVerifyByteFlipFails(t *testing.T) {
	for i := 0; i < 32; i++ {
		p, key := newPasskey(t, -7)
		// Build a real grant; its digest is the challenge the browser signs.
		g, grantBytes, digest, err := grant.New(
			"assistant", "web1", "192.0.2.10:22", "deploy",
			"status", "SHA256:agentkey", 600, "deploy status",
			1700000000, 600, 1, []string{},
		)
		if err != nil {
			t.Fatal(err)
		}
		_ = g
		res := softkey.Assert(key, p.PublicKeySPKI, -7, testCredID, digest, testOrigin, testRPID, 0x05)
		a := &Assertion{
			CredentialID:      testCredID,
			ClientDataJSON:    res.ClientDataJSON,
			AuthenticatorData: res.AuthenticatorData,
			Signature:         res.Signature,
		}
		// Sanity: the assertion verifies against SHA-256 of the grant bytes.
		if err := Verify(p, a, digest, testOrigin, testRPID); err != nil {
			t.Fatalf("byte %d: expected success, got %v", i, err)
		}
		// Flip one byte of the stored grant bytes and recompute the digest.
		mutated := make([]byte, len(grantBytes))
		copy(mutated, grantBytes)
		mutated[i] ^= 0x01
		mutDigest := sha256.Sum256(mutated)
		if err := Verify(p, a, mutDigest[:], testOrigin, testRPID); err == nil || Code(err) != ErrChallengeMismatch {
			t.Errorf("byte %d: code = %q, want %q", i, Code(err), ErrChallengeMismatch)
		}
	}
}

// TestVerifySignedOverDifferentChallenge: an assertion whose signature was
// made over a challenge other than the one the server expects is refused
// with challenge_mismatch. The signature itself is valid: it covers the
// client data of the assertion, so only the challenge is wrong.
func TestVerifySignedOverDifferentChallenge(t *testing.T) {
	for _, alg := range []int{-7, -8} {
		p, key := newPasskey(t, alg)
		signed := freshChallenge()
		expected := freshChallenge()
		res := softkey.Assert(key, p.PublicKeySPKI, alg, testCredID, signed, testOrigin, testRPID, 0x05)
		a := &Assertion{
			CredentialID:      res.CredentialID,
			ClientDataJSON:    res.ClientDataJSON,
			AuthenticatorData: res.AuthenticatorData,
			Signature:         res.Signature,
		}
		// The assertion is sound against the challenge it was signed over.
		if err := Verify(p, a, signed, testOrigin, testRPID); err != nil {
			t.Fatalf("alg %d: assertion over its own challenge failed: %v", alg, err)
		}
		// It is refused against any other challenge.
		err := Verify(p, a, expected, testOrigin, testRPID)
		if Code(err) != ErrChallengeMismatch {
			t.Errorf("alg %d: code = %q, want %q", alg, Code(err), ErrChallengeMismatch)
		}
	}
}
