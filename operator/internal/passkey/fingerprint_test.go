package passkey

import "testing"

// A fixed key and the fingerprint made outside Go, so a change of the format
// fails here. Made with:
//
//	echo -n "$SPKI" | tr '_-' '/+' | base64 -d | openssl dgst -sha256 -binary | base64 | tr -d =
const (
	fingerprintSPKI = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE3NGJTH3FgZKfjRQOk9uvwmfaqQMLNPZ3ZU7okySMYw2kb0hMoB3pnROe1wnIPHUBSzkR1wNNxwCl7jw3bjQ4bQ"
	fingerprintWant = "SHA256:T/7znU8XrGfh+sF63KIIZJjGarGreGNlE4LeWYbkAdo"
)

func TestFingerprintKnownAnswer(t *testing.T) {
	got, err := Fingerprint(fingerprintSPKI)
	if err != nil {
		t.Fatal(err)
	}
	if got != fingerprintWant {
		t.Fatalf("Fingerprint = %q, want %q", got, fingerprintWant)
	}
}

func TestFingerprintRefusesBadInput(t *testing.T) {
	for _, in := range []string{"", "not base64!", "AAAA===="} {
		if got, err := Fingerprint(in); err == nil {
			t.Errorf("Fingerprint(%q) = %q, want an error", in, got)
		}
	}
}
