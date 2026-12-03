package passkey

import (
	"testing"

	"github.com/ajahq/aja/internal/passkey/softkey"
)

func TestCounterAcceptable(t *testing.T) {
	for _, c := range []struct {
		stored, seen uint32
		ok           bool
	}{
		{0, 0, true}, {0, 1, true}, {5, 6, true}, {5, 100, true},
		{5, 5, false}, {5, 4, false}, {5, 0, false}, {0, 0, true},
	} {
		if got := CounterAcceptable(c.stored, c.seen); got != c.ok {
			t.Errorf("CounterAcceptable(%d, %d) = %v, want %v", c.stored, c.seen, got, c.ok)
		}
	}
}

// TestVerifyCounterReturnsCounter: VerifyCounter reports the counter, and
// Verify, which the operator path uses to re-check stored approvals, still
// accepts an old assertion whose counter is below the passkey's stored one.
func TestVerifyCounterAndOldAssertion(t *testing.T) {
	p, key := newPasskey(t, -7)
	ch := freshChallenge()
	res := softkey.AssertCounter(key, p.PublicKeySPKI, -7, testCredID, ch, testOrigin, testRPID, 0x05, 7)
	a := &Assertion{CredentialID: res.CredentialID, ClientDataJSON: res.ClientDataJSON, AuthenticatorData: res.AuthenticatorData, Signature: res.Signature}
	got, err := VerifyCounter(p, a, ch, testOrigin, testRPID)
	if err != nil || got != 7 {
		t.Fatalf("VerifyCounter = %d, %v; want 7, nil", got, err)
	}
	p.SignCount = 50 // the passkey has moved on since this assertion was stored
	if err := Verify(p, a, ch, testOrigin, testRPID); err != nil {
		t.Errorf("Verify of an old stored assertion: %v", err)
	}
}
