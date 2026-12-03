package passkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ajahq/aja/operator/internal/passkey/softkey"
)

const (
	testOrigin = "https://aja.example.com"
	testRPID   = "aja.example.com"
	testCredID = "cred-1"
)

func freshChallenge() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// es256Passkey builds a stored passkey with a fresh ES256 key and returns
// it together with the private key for signing.
func es256Passkey(t *testing.T) (*Passkey, any) {
	t.Helper()
	spki, priv, err := softkey.NewES256()
	if err != nil {
		t.Fatal(err)
	}
	return &Passkey{
		Name:          "test",
		CredentialID:  testCredID,
		PublicKeySPKI: spki,
		Alg:           -7,
	}, priv
}

func eddsaPasskey(t *testing.T) (*Passkey, any) {
	t.Helper()
	spki, priv, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	return &Passkey{
		Name:          "test",
		CredentialID:  testCredID,
		PublicKeySPKI: spki,
		Alg:           -8,
	}, priv
}

var base64RawURLEncoding = base64.RawURLEncoding

// TestVerifyES256Success: full happy path with ES256.
func TestVerifyES256Success(t *testing.T) {
	p, key := es256Passkey(t)
	res := softkey.Assert(key, p.PublicKeySPKI, -7, testCredID, freshChallenge(), testOrigin, testRPID, 0x05)
	a := &Assertion{
		CredentialID:      res.CredentialID,
		ClientDataJSON:    res.ClientDataJSON,
		AuthenticatorData: res.AuthenticatorData,
		Signature:         res.Signature,
	}
	challenge := extractChallenge(t, a)
	if err := Verify(p, a, challenge, testOrigin, testRPID); err != nil {
		t.Fatalf("err = %v", err)
	}
}

// TestVerifyEdDSASuccess: full happy path with EdDSA.
func TestVerifyEdDSASuccess(t *testing.T) {
	p, key := eddsaPasskey(t)
	res := softkey.Assert(key, p.PublicKeySPKI, -8, testCredID, freshChallenge(), testOrigin, testRPID, 0x05)
	a := &Assertion{
		CredentialID:      res.CredentialID,
		ClientDataJSON:    res.ClientDataJSON,
		AuthenticatorData: res.AuthenticatorData,
		Signature:         res.Signature,
	}
	challenge := extractChallenge(t, a)
	if err := Verify(p, a, challenge, testOrigin, testRPID); err != nil {
		t.Fatalf("err = %v", err)
	}
}

func extractChallenge(t *testing.T, a *Assertion) []byte {
	t.Helper()
	var cd ClientData
	if err := json.Unmarshal(mustDecode(t, a.ClientDataJSON), &cd); err != nil {
		t.Fatal(err)
	}
	ch, err := base64RawURLEncoding.DecodeString(cd.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

func mustDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestVerifyUnknownCredential: credential id does not match.
func TestVerifyUnknownCredential(t *testing.T) {
	p, key := es256Passkey(t)
	res := softkey.Assert(key, p.PublicKeySPKI, -7, testCredID, freshChallenge(), testOrigin, testRPID, 0x05)
	a := &Assertion{
		CredentialID:      "wrong-id",
		ClientDataJSON:    res.ClientDataJSON,
		AuthenticatorData: res.AuthenticatorData,
		Signature:         res.Signature,
	}
	err := Verify(p, a, extractChallenge(t, a), testOrigin, testRPID)
	if Code(err) != ErrUnknownCredential {
		t.Errorf("code = %q, want %q", Code(err), ErrUnknownCredential)
	}
}

// TestVerifyBadClientData: type is not webauthn.get.
func TestVerifyBadClientData(t *testing.T) {
	p, key := es256Passkey(t)
	ch := freshChallenge()
	res := softkey.Assert(key, p.PublicKeySPKI, -7, testCredID, ch, testOrigin, testRPID, 0x05)
	// Rebuild client_data_json with wrong type.
	cdRaw := mustDecode(t, res.ClientDataJSON)
	cdStr := string(cdRaw)
	bad := strings.Replace(cdStr, `"webauthn.get"`, `"webauthn.create"`, 1)
	a := &Assertion{
		CredentialID:      testCredID,
		ClientDataJSON:    base64RawURLEncoding.EncodeToString([]byte(bad)),
		AuthenticatorData: res.AuthenticatorData,
		Signature:         res.Signature,
	}
	err := Verify(p, a, ch, testOrigin, testRPID)
	if Code(err) != ErrBadClientData {
		t.Errorf("code = %q, want %q", Code(err), ErrBadClientData)
	}
}

// TestVerifyChallengeMismatch: challenge differs from grant digest.
func TestVerifyChallengeMismatch(t *testing.T) {
	p, key := es256Passkey(t)
	ch := freshChallenge()
	res := softkey.Assert(key, p.PublicKeySPKI, -7, testCredID, ch, testOrigin, testRPID, 0x05)
	a := &Assertion{
		CredentialID:      testCredID,
		ClientDataJSON:    res.ClientDataJSON,
		AuthenticatorData: res.AuthenticatorData,
		Signature:         res.Signature,
	}
	wrong := make([]byte, 32)
	copy(wrong, ch)
	wrong[0] ^= 0xff
	err := Verify(p, a, wrong, testOrigin, testRPID)
	if Code(err) != ErrChallengeMismatch {
		t.Errorf("code = %q, want %q", Code(err), ErrChallengeMismatch)
	}
}

// TestVerifyBadOrigin: origin does not match exactly.
func TestVerifyBadOrigin(t *testing.T) {
	p, key := es256Passkey(t)
	ch := freshChallenge()
	res := softkey.Assert(key, p.PublicKeySPKI, -7, testCredID, ch, "https://evil.example", testRPID, 0x05)
	a := &Assertion{
		CredentialID:      testCredID,
		ClientDataJSON:    res.ClientDataJSON,
		AuthenticatorData: res.AuthenticatorData,
		Signature:         res.Signature,
	}
	err := Verify(p, a, ch, testOrigin, testRPID)
	if Code(err) != ErrBadOrigin {
		t.Errorf("code = %q, want %q", Code(err), ErrBadOrigin)
	}
}

// TestVerifyCrossOriginTrue: crossOrigin is explicitly true.
func TestVerifyCrossOriginTrue(t *testing.T) {
	p, key := es256Passkey(t)
	ch := freshChallenge()
	res := softkey.Assert(key, p.PublicKeySPKI, -7, testCredID, ch, testOrigin, testRPID, 0x05)
	cdRaw := mustDecode(t, res.ClientDataJSON)
	cdStr := string(cdRaw)
	if strings.Contains(cdStr, `"crossOrigin":true`) {
		// already true — should not happen with our softkey default false
		t.Fatal("expected crossOrigin to be false in default assertion")
	}
	bad := strings.Replace(cdStr, `"crossOrigin":false`, `"crossOrigin":true`, 1)
	a := &Assertion{
		CredentialID:      testCredID,
		ClientDataJSON:    base64RawURLEncoding.EncodeToString([]byte(bad)),
		AuthenticatorData: res.AuthenticatorData,
		Signature:         res.Signature,
	}
	err := Verify(p, a, ch, testOrigin, testRPID)
	if Code(err) != ErrBadOrigin {
		t.Errorf("code = %q, want %q", Code(err), ErrBadOrigin)
	}
}

func ed25519Passkey(t *testing.T) (*Passkey, any) {
	t.Helper()
	return eddsaPasskey(t)
}

// TestVerifyBadRPID: authenticator_data rp_id hash does not match.
func TestVerifyBadRPID(t *testing.T) {
	p, key := ed25519Passkey(t)
	ch := freshChallenge()
	// Sign with a different rpID so the hash in authData won't match.
	res := softkey.Assert(key, p.PublicKeySPKI, -8, testCredID, ch, testOrigin, "other.rp", 0x05)
	a := &Assertion{
		CredentialID:      testCredID,
		ClientDataJSON:    res.ClientDataJSON,
		AuthenticatorData: res.AuthenticatorData,
		Signature:         res.Signature,
	}
	err := Verify(p, a, ch, testOrigin, testRPID)
	if Code(err) != ErrBadRPID {
		t.Errorf("code = %q, want %q", Code(err), ErrBadRPID)
	}
}

// TestVerifyUserNotVerified: UV bit not set.
func TestVerifyUserNotVerified(t *testing.T) {
	p, key := es256Passkey(t)
	ch := freshChallenge()
	// flags = 0x01 (UP only, no UV)
	res := softkey.Assert(key, p.PublicKeySPKI, -7, testCredID, ch, testOrigin, testRPID, 0x01)
	a := &Assertion{
		CredentialID:      testCredID,
		ClientDataJSON:    res.ClientDataJSON,
		AuthenticatorData: res.AuthenticatorData,
		Signature:         res.Signature,
	}
	err := Verify(p, a, ch, testOrigin, testRPID)
	if Code(err) != ErrUserNotVerified {
		t.Errorf("code = %q, want %q", Code(err), ErrUserNotVerified)
	}
}

// TestVerifyBadSignature: signature does not verify.
func TestVerifyBadSignature(t *testing.T) {
	p, key := es256Passkey(t)
	ch := freshChallenge()
	res := softkey.Assert(key, p.PublicKeySPKI, -7, testCredID, ch, testOrigin, testRPID, 0x05)
	a := &Assertion{
		CredentialID:      testCredID,
		ClientDataJSON:    res.ClientDataJSON,
		AuthenticatorData: res.AuthenticatorData,
		Signature:         base64RawURLEncoding.EncodeToString([]byte("bogus-signature")),
	}
	err := Verify(p, a, ch, testOrigin, testRPID)
	if Code(err) != ErrBadSignature {
		t.Errorf("code = %q, want %q", Code(err), ErrBadSignature)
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

// TestParseSPKIRejectsP384: a P-384 SPKI with alg -7 is rejected.
func TestParseSPKIRejectsP384(t *testing.T) {
	p384, _ := p384SPKI()
	if _, err := ParseSPKI(p384, -7); err == nil {
		t.Error("ParseSPKI accepted a P-384 key for alg -7")
	}
}

// TestVerifyP384BadSignature: Verify with a stored passkey holding a P-384
// SPKI and alg -7 returns bad_signature.
func TestVerifyP384BadSignature(t *testing.T) {
	ch := freshChallenge()
	p384, key := p384SPKI()
	p := &Passkey{
		Name:          "test",
		CredentialID:  testCredID,
		PublicKeySPKI: p384,
		Alg:           -7,
	}
	res := softkey.Assert(key, p384, -7, testCredID, ch, testOrigin, testRPID, 0x05)
	a := &Assertion{
		CredentialID:      res.CredentialID,
		ClientDataJSON:    res.ClientDataJSON,
		AuthenticatorData: res.AuthenticatorData,
		Signature:         res.Signature,
	}
	err := Verify(p, a, ch, testOrigin, testRPID)
	if Code(err) != ErrBadSignature {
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
		p, key := es256Passkey(t)
		grantBytes := []byte(`{"version":"test","id":"req_bytefliptest","ttl_seconds":600}`)
		sum := sha256.Sum256(grantBytes)
		digest := sum[:]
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
