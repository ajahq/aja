// Fuzz tests for the passkey package. They exercise every function in
// passkey.go that parses untrusted bytes:
//
//   - parseClientDataJSON (client_data_json bytes)
//   - ParseSPKI (COSE/SPKI public keys, base64url input)
//   - Verify (authenticator_data, client_data_json and signature bytes)
//
// The seed corpus is built from valid values the existing tests generate with
// the softkey test helper (webauthn.get client data, ES256 and Ed25519 SPKI
// keys, signed assertions), plus hand-written edge cases (empty, truncated
// and binary inputs).
//
// Properties:
//  1. None of the parsing entry points ever panics on any input (a panic is
//     recovered inside the goroutine and reported as a test failure, so the
//     triggering input stays visible in the output).
//  2. A parse that succeeds never returns a key or data that fails the
//     package's own validation:
//     - ParseSPKI: the returned key matches the algorithm contract (P-256
//       ECDSA for alg -7, Ed25519 for alg -8) and re-parsing the same input
//       returns an equal key.
//     - parseClientDataJSON: the returned client data is non-nil and the
//       parsed fields are stable under re-parsing the same bytes.
//  3. Verification of random signatures never succeeds: Verify on random
//     (passkey, assertion) bytes always fails with a *Err carrying one of
//     the package's own error codes (never nil, never a non-passkey error).
//
// The fuzzers run for 60 s under `go test -fuzz=... -fuzztime=60s`. Under a
// plain `go test ./...` run Go executes each fuzzer on its seed corpus plus
// a short fuzzing round, which is why every per-case input is size-capped so
// that the short round stays fast.

package passkey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/passkey/softkey"
)

// b64RawURLEncoding is the base64url (without padding) encoding used by the
// package; declared here (not in passkey_test.go) so the fuzz seeds and the
// fuzzer bodies below can share it.
var b64RawURLEncoding = base64.RawURLEncoding

const (
	// fuzzMaxInput caps the size of any single fuzz input. Larger inputs
	// are skipped: the properties are about correctness, not throughput.
	fuzzMaxInput = 64 * 1024

	// fuzzCaseCap is the time budget for processing one input (property 1):
	// it catches a hang or a blow-up. It is wall-clock time on a shared CI
	// runner running several fuzz targets at once, so it is generous; a 1s
	// cap failed there on CPU starvation alone.
	fuzzCaseCap = 10 * time.Second
)

// ---------------------------------------------------------------------------
// Helpers.

// runFuzzCase runs call in its own goroutine under a watchdog; a panic is
// recovered inside the goroutine and reported as a test failure message
// (not as a crash), so the input that triggered it stays visible in the
// output.
func runFuzzCase(t *testing.T, call func()) {
	t.Helper()
	done := make(chan struct{})
	failed := make(chan string, 1)
	go func() {
		defer close(done)
		defer func() {
			if r := recover(); r != nil {
				select {
				case failed <- fmt.Sprintf("panic: %v", r):
				default:
				}
			}
		}()
		call()
	}()
	select {
	case <-done:
	case <-time.After(fuzzCaseCap):
		t.Fatalf("input took longer than %s", fuzzCaseCap)
	}
	select {
	case msg := <-failed:
		t.Fatal(msg)
	default:
	}
}

func fuzzB64Decode(t *testing.T, s string) []byte {
	t.Helper()
	out, err := b64RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("base64 decode of %q: %v", s, err)
	}
	return out
}

// mustB64Decode panics on failure (used while building seeds, not on fuzz
// inputs).
func mustB64Decode(s string) []byte {
	out, err := b64RawURLEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return out
}

// fuzzES256 builds a fresh P-256 key and returns its SPKI and private key.
func fuzzES256() (spki string, key *ecdsa.PrivateKey) {
	spki, key, err := softkey.NewES256()
	if err != nil {
		panic(err)
	}
	return spki, key
}

// ---------------------------------------------------------------------------
// Seeds.

// clientDataSeeds returns the valid client_data_json bytes the existing
// tests use (built with the softkey helper), plus hand-written edge cases.
func clientDataSeeds() [][]byte {
	ch := freshChallenge()
	spki, key := fuzzES256()
	res := softkey.Assert(key, spki, -7, "seed", ch, testOrigin, testRPID, 0x05)
	out := [][]byte{mustB64Decode(res.ClientDataJSON)}

	// The same client data with crossOrigin explicitly true.
	orig := mustB64Decode(res.ClientDataJSON)
	out = append(out, bytes.Replace(orig, []byte(`"crossOrigin":false`), []byte(`"crossOrigin":true`), 1))

	// A client data with a different (valid) challenge.
	res2 := softkey.Assert(key, spki, -7, "seed", freshChallenge(), testOrigin, testRPID, 0x05)
	out = append(out, mustB64Decode(res2.ClientDataJSON))

	out = append(out,
		[]byte(""),
		[]byte("null"),
		[]byte("true"),
		[]byte("1"),
		[]byte(`{`),
		[]byte(`{"type":"webauthn.get"`),
		[]byte(`{"type":"webauthn.get","challenge":"`+b64RawURLEncoding.EncodeToString(ch)+`"}`),
		[]byte(`{"type":"webauthn.create","challenge":"","origin":""}`),
		[]byte(`{"type":"webauthn.get","challenge":"!!!","origin":"https://x"}`),
		[]byte(`{"type":"webauthn.get","crossOrigin":true}`),
		[]byte(`{"type":42,"challenge":"x","origin":"y"}`),
		[]byte(`{"type":"webauthn.get","challenge":123}`),
		[]byte{0xff, 0xfe, 0x41},
		[]byte{0x00},
	)
	return out
}

// spkiSeeds returns the valid SPKI base64url strings the existing tests use
// (ES256 and Ed25519), a P-384 key (rejected for alg -7), and edge cases.
func spkiSeeds() []string {
	es256, _ := fuzzES256()
	ed, _ := fuzzNewEd25519()
	out := []string{es256, ed, fuzzP384SPKI()}
	out = append(out,
		"",
		"!!!not base64!!!",
		"a",
		"ab",
		"abc",
		"abcd",
		b64RawURLEncoding.EncodeToString([]byte{0x30, 0x82}), // truncated DER
		b64RawURLEncoding.EncodeToString([]byte{0xff, 0xfe, 0xfd}),
	)
	return out
}

// fuzzNewEd25519 returns a fresh Ed25519 SPKI and key.
func fuzzNewEd25519() (string, ed25519.PrivateKey) {
	spki, key, err := softkey.NewEd25519()
	if err != nil {
		panic(err)
	}
	return spki, key
}

// fuzzP384SPKI is a P-384 SPKI, which ParseSPKI must reject for alg -7.
func fuzzP384SPKI() string {
	s, _ := p384SPKI()
	return s
}

// ---------------------------------------------------------------------------
// FuzzParseClientDataJSON.

func FuzzParseClientDataJSON(f *testing.F) {
	for _, seed := range clientDataSeeds() {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) > fuzzMaxInput {
			t.Skip("input larger than 64 KiB")
		}
		runFuzzCase(t, func() {
			cd, err := parseClientDataJSON(in)
			if err != nil {
				// A failing parse must not return a usable value.
				if cd != nil {
					t.Fatal("parseClientDataJSON returned non-nil client data on error")
				}
				return
			}
			if cd == nil {
				t.Fatal("parseClientDataJSON returned nil without an error")
			}
			// Property 2 (round trip): the parse is deterministic, so
			// re-parsing the same bytes yields the same fields.
			cd2, err2 := parseClientDataJSON(in)
			if err2 != nil || cd2 == nil {
				t.Fatalf("re-parse failed: %v", err2)
			}
			if cd.Type != cd2.Type || cd.Challenge != cd2.Challenge ||
				cd.Origin != cd2.Origin ||
				cd.CrossOrigin != cd2.CrossOrigin ||
				cd.TopOrigin != cd2.TopOrigin {
				t.Fatalf("re-parse differs: %+v vs %+v", cd, cd2)
			}
		})
	})
}

// ---------------------------------------------------------------------------
// FuzzParseSPKI.

func FuzzParseSPKI(f *testing.F) {
	for _, seed := range spkiSeeds() {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		if len(in) > fuzzMaxInput {
			t.Skip("input larger than 64 KiB")
		}
		runFuzzCase(t, func() {
			for _, alg := range []int{-7, -8, 0, 1} {
				key, err := ParseSPKI(in, alg)
				if err != nil {
					if key != nil {
						t.Fatalf("alg %d: ParseSPKI returned non-nil key on error", alg)
					}
					continue
				}
				if key == nil {
					t.Fatalf("alg %d: ParseSPKI returned nil without an error", alg)
				}
				// Property 2: the returned key must satisfy the
				// package's own algorithm contract.
				fuzzCheckSPKIKey(t, alg, key)
				// Property 2 (round trip): re-parsing the same input
				// returns an equal key.
				key2, err2 := ParseSPKI(in, alg)
				if err2 != nil {
					t.Fatalf("alg %d: re-parse failed: %v", alg, err2)
				}
				if !fuzzSameKey(key, key2) {
					t.Fatalf("alg %d: re-parse returned a different key", alg)
				}
			}
		})
	})
}

// fuzzCheckSPKIKey asserts the package's own validation contract on a
// successfully parsed SPKI key: alg -7 must be a P-256 ECDSA public key and
// alg -8 an Ed25519 public key; any other algorithm is rejected by
// ParseSPKI, so this path is unreachable with a non-nil key for other algs.
func fuzzCheckSPKIKey(t *testing.T, alg int, key any) {
	t.Helper()
	switch alg {
	case -7:
		k, ok := key.(*ecdsa.PublicKey)
		if !ok {
			t.Fatalf("alg -7: expected *ecdsa.PublicKey, got %T", key)
		}
		if k.Curve != elliptic.P256() {
			t.Fatalf("alg -7: expected P-256 curve, got %v", k.Curve)
		}
	case -8:
		if _, ok := key.(ed25519.PublicKey); !ok {
			t.Fatalf("alg -8: expected ed25519.PublicKey, got %T", key)
		}
	default:
		t.Fatalf("alg %d: ParseSPKI should have rejected this algorithm", alg)
	}
}

// fuzzSameKey reports whether two parsed keys are equal.
func fuzzSameKey(a, b any) bool {
	switch x := a.(type) {
	case *ecdsa.PublicKey:
		y, ok := b.(*ecdsa.PublicKey)
		return ok && x.Equal(y)
	case ed25519.PublicKey:
		y, ok := b.(ed25519.PublicKey)
		return ok && bytes.Equal(x, y)
	default:
		return a == b
	}
}

// ---------------------------------------------------------------------------
// FuzzVerify.
//
// Property 3: verification of random signatures never succeeds. The fuzzer
// mutates every field of the assertion (credential id, client_data_json,
// authenticator_data, signature) and the stored passkey; the result must
// always be a *Err carrying one of the package's own codes.

func FuzzVerify(f *testing.F) {
	for _, seed := range fuzzVerifySeeds() {
		f.Add(seed.credentialID, seed.clientDataJSON, seed.authenticatorData, seed.signature, fuzzPasskeyBytes(seed.passkey))
	}
	f.Fuzz(func(t *testing.T, credentialID, clientDataJSON, authenticatorData, signature string, passkeyRaw []byte) {
		if fuzzMaxStrLen(credentialID, clientDataJSON, authenticatorData, signature) > fuzzMaxInput {
			t.Skip("input larger than 64 KiB")
		}
		runFuzzCase(t, func() {
			var p Passkey
			if err := json.Unmarshal(passkeyRaw, &p); err != nil {
				// Unparseable passkey bytes still exercise the nil/zero
				// passkey path below.
				p = Passkey{}
			}
			a := &Assertion{
				CredentialID:      credentialID,
				ClientDataJSON:    clientDataJSON,
				AuthenticatorData: authenticatorData,
				Signature:         signature,
			}
			// Against the fuzzed passkey (parsed from the fuzzed bytes).
			fuzzCheckVerifyFails(t, &p, a)
			// Against a fresh random passkey too: a random SPKI must never
			// verify a random signature either.
			fuzzCheckVerifyFails(t, fuzzFixedPasskey(), a)
			// Against a nil passkey (defensive unknown_credential path).
			fuzzCheckVerifyFails(t, nil, a)
		})
	})
}

func fuzzMaxStrLen(ss ...string) int {
	m := 0
	for _, s := range ss {
		if len(s) > m {
			m = len(s)
		}
	}
	return m
}

// fuzzCheckVerifyFails asserts that Verify does not succeed on the given
// (passkey, assertion) and, when it fails, that the error is a *Err with a
// non-empty code (the package's own validation of its error type).
func fuzzCheckVerifyFails(t *testing.T, p *Passkey, a *Assertion) {
	t.Helper()
	err := Verify(p, a, freshChallenge(), testOrigin, testRPID)
	if err == nil {
		t.Fatal("Verify succeeded on random bytes")
	}
	if Code(err) == "" {
		t.Fatalf("Verify returned a non-passkey error: %v", err)
	}
}

// fuzzFixedPasskey returns a valid ES256 passkey for the Verify fuzzer.
func fuzzFixedPasskey() *Passkey {
	spki, _ := fuzzES256()
	return &Passkey{
		Name:          "fuzz-fixed",
		CredentialID:  "fuzz-cred",
		PublicKeySPKI: spki,
		Alg:           -7,
	}
}

// fuzzPasskeyBytes marshals a passkey to JSON so it can be a fuzz argument
// (fuzz arguments must be strings or []byte).
func fuzzPasskeyBytes(p Passkey) []byte {
	b, err := json.Marshal(p)
	if err != nil {
		panic(err)
	}
	return b
}

// fuzzVerifySeed is a valid (passkey, assertion) pair built from the softkey
// helper, matching the values the existing tests use.
type fuzzVerifySeed struct {
	credentialID      string
	clientDataJSON    string
	authenticatorData string
	signature         string
	passkey           Passkey
}

func fuzzVerifySeeds() []fuzzVerifySeed {
	var out []fuzzVerifySeed
	for _, alg := range []int{-7, -8} {
		spki, key := func() (string, any) {
			if alg == -7 {
				s, k := fuzzES256()
				return s, k
			}
			s, k := fuzzNewEd25519()
			return s, k
		}()
		res := softkey.Assert(key, spki, alg, "fuzz-cred", freshChallenge(), testOrigin, testRPID, 0x05)
		out = append(out, fuzzVerifySeed{
			credentialID:      "fuzz-cred",
			clientDataJSON:    res.ClientDataJSON,
			authenticatorData: res.AuthenticatorData,
			signature:         res.Signature,
			passkey: Passkey{
				Name:          "fuzz",
				CredentialID:  "fuzz-cred",
				PublicKeySPKI: spki,
				Alg:           alg,
			},
		})
	}
	return out
}

// ---------------------------------------------------------------------------
// Ordinary (non-fuzz) tests that run the same properties on the seed corpus
// and on mutated inputs, so that `go test ./...` (without -fuzz) still
// exercises them.

func TestFuzzParseClientDataJSONSeeds(t *testing.T) {
	for i, in := range clientDataSeeds() {
		if len(in) > fuzzMaxInput {
			continue
		}
		t.Run(fmt.Sprintf("seed-%d", i), func(t *testing.T) {
			runFuzzCase(t, func() {
				cd, err := parseClientDataJSON(in)
				if err != nil {
					if cd != nil {
						t.Fatal("non-nil client data on error")
					}
					return
				}
				if cd == nil {
					t.Fatal("nil client data without error")
				}
				cd2, err2 := parseClientDataJSON(in)
				if err2 != nil || cd2 == nil {
					t.Fatal("re-parse failed")
				}
				if cd.Type != cd2.Type || cd.Challenge != cd2.Challenge ||
					cd.Origin != cd2.Origin ||
					cd.CrossOrigin != cd2.CrossOrigin {
					t.Fatalf("re-parse differs: %+v vs %+v", cd, cd2)
				}
			})
		})
	}
}

func TestFuzzParseSPKISeeds(t *testing.T) {
	for i, in := range spkiSeeds() {
		t.Run(fmt.Sprintf("seed-%d", i), func(t *testing.T) {
			runFuzzCase(t, func() {
				for _, alg := range []int{-7, -8, 0, 1} {
					key, err := ParseSPKI(in, alg)
					if err != nil {
						if key != nil {
							t.Fatalf("alg %d: non-nil key on error", alg)
						}
						continue
					}
					if key == nil {
						t.Fatalf("alg %d: nil key without error", alg)
					}
					fuzzCheckSPKIKey(t, alg, key)
					key2, err2 := ParseSPKI(in, alg)
					if err2 != nil || !fuzzSameKey(key, key2) {
						t.Fatalf("alg %d: re-parse differs", alg)
					}
				}
			})
		})
	}
}

func TestFuzzVerifySeeds(t *testing.T) {
	for i, seed := range fuzzVerifySeeds() {
		t.Run(fmt.Sprintf("seed-%d", i), func(t *testing.T) {
			runFuzzCase(t, func() {
				a := &Assertion{
					CredentialID:      seed.credentialID,
					ClientDataJSON:    seed.clientDataJSON,
					AuthenticatorData: seed.authenticatorData,
					Signature:         seed.signature,
				}
				// The seed assertion is fully valid, so Verify must
				// succeed against the matching challenge (sanity check on
				// the seed itself).
				raw := fuzzB64Decode(t, seed.clientDataJSON)
				cd, err := parseClientDataJSON(raw)
				if err != nil {
					t.Fatal(err)
				}
				ch := fuzzB64Decode(t, cd.Challenge)
				if err := Verify(&seed.passkey, a, ch, testOrigin, testRPID); err != nil {
					t.Fatalf("seed assertion failed to verify: %v", err)
				}
				// Property 3: replacing the signature with a random one
				// must never verify.
				aRand := *a
				aRand.Signature = b64RawURLEncoding.EncodeToString(freshChallenge())
				fuzzCheckVerifyFails(t, &seed.passkey, &aRand)
			})
		})
	}
}

// TestFuzzVerifyMutated runs many mutated Verify cases (random bytes in each
// field) in the ordinary test pass, checking property 3.
func TestFuzzVerifyMutated(t *testing.T) {
	p := fuzzFixedPasskey()
	for i := 0; i < 200; i++ {
		a := &Assertion{
			CredentialID:      b64RawURLEncoding.EncodeToString(freshChallenge()[:8]),
			ClientDataJSON:    b64RawURLEncoding.EncodeToString(freshChallenge()),
			AuthenticatorData: b64RawURLEncoding.EncodeToString(freshChallenge()),
			Signature:         b64RawURLEncoding.EncodeToString(freshChallenge()),
		}
		runFuzzCase(t, func() {
			fuzzCheckVerifyFails(t, p, a)
			fuzzCheckVerifyFails(t, &Passkey{}, a)
			fuzzCheckVerifyFails(t, nil, a)
		})
	}
}
