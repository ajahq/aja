package seal

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

// genKey generates a fresh X25519 key pair (public, private).
func genKey(t *testing.T) (*[32]byte, *[32]byte) {
	t.Helper()
	priv := new([32]byte)
	if _, err := rand.Read(priv[:]); err != nil {
		t.Fatalf("rand: %v", err)
	}
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

func TestRoundTrip(t *testing.T) {
	pub, priv := genKey(t)
	msg := []byte("eyJhbGciOiJSUzI1NiJ9.token")

	sealed, err := Seal(pub, msg)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	got, ok := Open(pub, priv, sealed)
	if !ok {
		t.Fatal("Open failed for the correct key")
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("Open returned %q, want %q", got, msg)
	}
}

func TestWrongKeyCannotOpen(t *testing.T) {
	pubA, _ := genKey(t)
	pubB, privB := genKey(t)

	sealed, err := Seal(pubA, []byte("secret"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, ok := Open(pubB, privB, sealed); ok {
		t.Fatal("Open succeeded with a different key")
	}
}

func TestTamperedCiphertextCannotOpen(t *testing.T) {
	pub, priv := genKey(t)
	sealed, err := Seal(pub, []byte("secret"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	tampered := make([]byte, len(sealed))
	copy(tampered, sealed)
	tampered[len(tampered)/2] ^= 0x01

	if _, ok := Open(pub, priv, tampered); ok {
		t.Fatal("Open succeeded on tampered ciphertext")
	}
}

func TestParseRecipient(t *testing.T) {
	priv := new([32]byte)
	if _, err := rand.Read(priv[:]); err != nil {
		t.Fatalf("rand: %v", err)
	}
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatalf("X25519: %v", err)
	}
	enc := base64.StdEncoding.EncodeToString(pub)

	got, err := ParseRecipient(enc)
	if err != nil {
		t.Fatalf("ParseRecipient: %v", err)
	}
	if !bytes.Equal(got[:], pub) {
		t.Fatal("ParseRecipient returned the wrong key")
	}
}

func TestParseRecipientRejectsWrongLength(t *testing.T) {
	short := make([]byte, 31)
	long := make([]byte, 33)
	if _, err := ParseRecipient(base64.StdEncoding.EncodeToString(short)); err == nil {
		t.Error("ParseRecipient accepted 31 bytes")
	}
	if _, err := ParseRecipient(base64.StdEncoding.EncodeToString(long)); err == nil {
		t.Error("ParseRecipient accepted 33 bytes")
	}
}

func TestParseRecipientRejectsBadBase64(t *testing.T) {
	for _, s := range []string{
		"!!!not-base64!!!",
		"abc",                   // wrong length and bad padding
		"aaa=bbb",               // malformed
		strings.Repeat("A", 43), // wrong length
	} {
		if _, err := ParseRecipient(s); err == nil {
			t.Errorf("ParseRecipient accepted bad input %q", s)
		}
	}
}
