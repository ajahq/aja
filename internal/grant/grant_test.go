package grant

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"testing"

	"golang.org/x/crypto/ssh"
)

func rsaLikeAuthorizedKey(t *testing.T) string {
	// Use a P-256 ECDSA key as a non-ed25519 key (simpler than RSA).
	pub := ecdsaGenerate(t)
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(ssh.MarshalAuthorizedKey(sshPub))
}

var testPubKey = ed25519AuthorizedKeyStatic()

func ed25519AuthorizedKeyStatic() string {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		panic(err)
	}
	return string(ssh.MarshalAuthorizedKey(sshPub))
}

func baseRequest() *Request {
	return &Request{
		Host:      "web1",
		Login:     "deploy",
		PublicKey: testPubKey,
		TTL:       300,
		TTLSet:    true,
		Command:   "ls -la",
		Reason:    "deploying",
	}
}

func validator() *Validator {
	return NewValidator(Options{
		Hosts: HostMap{
			"web1": {
				Address: "192.0.2.10:22",
				Logins:  map[string]bool{"deploy": true, "readonly": true},
			},
		},
		MaxTTLSeconds: 3600,
	})
}

func TestGrantNew(t *testing.T) {
	g, b, digest, err := New("assistant", "web1", "192.0.2.10:22", "deploy",
		"ls -la", "SHA256:abc", 300, "deploying", 1700000000, 600, 1, []string{"web-access"})
	if err != nil {
		t.Fatal(err)
	}
	// The marshalled bytes round-trip to the same grant.
	var g2 Grant
	if err := json.Unmarshal(b, &g2); err != nil {
		t.Fatal(err)
	}
	if g2.ID != g.ID {
		t.Errorf("round-tripped id = %q, want %q", g2.ID, g.ID)
	}
	if g.Version != "aja-poc/2" {
		t.Errorf("version = %q", g.Version)
	}
	if len(g.ID) != len("req_")+26 {
		t.Errorf("id length = %d, want %d", len(g.ID), len("req_")+26)
	}
	for _, c := range g.ID[4:] {
		if !((c >= 'a' && c <= 'z') || (c >= '2' && c <= '7')) {
			t.Errorf("id has unexpected char %q", c)
		}
	}
	if g.Principal != "deploy@web1" {
		t.Errorf("principal = %q", g.Principal)
	}
	if g.Expires != g.Created+600 {
		t.Errorf("expires = %d, created = %d", g.Expires, g.Created)
	}
	// digest = SHA-256 of the bytes
	if len(digest) != 32 {
		t.Errorf("digest length = %d", len(digest))
	}
}

// TestValidate: one refusal per validation rule, plus the accepted requests.
// An empty command means full shell; whether that is allowed is decided by the
// policy engine, not the validator.
func TestValidate(t *testing.T) {
	cases := []struct {
		name string
		mod  func(r *Request)
		want string // "" = accepted
	}{
		{"unknown host", func(r *Request) { r.Host = "nope" }, ErrUnknownHost},
		{"login not allowed", func(r *Request) { r.Login = "other" }, ErrLoginNotAllowed},
		{"public key does not parse", func(r *Request) { r.PublicKey = "not a key" }, ErrBadPublicKey},
		{"public key not ed25519", func(r *Request) { r.PublicKey = rsaLikeAuthorizedKey(t) }, ErrBadPublicKey},
		{"public key is a certificate", func(r *Request) { r.PublicKey = certAuthorizedKey(t) }, ErrBadPublicKey},
		{"ttl too small", func(r *Request) { r.TTL = 59 }, ErrBadTTL},
		{"ttl too large", func(r *Request) { r.TTL = 3601 }, ErrBadTTL},
		{"command too long", func(r *Request) { r.Command = string(make([]byte, 1025)) + "x" }, ErrBadCommand},
		{"command non-printable", func(r *Request) { r.Command = "ls\x01" }, ErrBadCommand},
		{"reason empty", func(r *Request) { r.Reason = "" }, ErrBadReason},
		{"reason too long", func(r *Request) { r.Reason = string(make([]byte, 501)) }, ErrBadReason},
		{"reason non-printable", func(r *Request) { r.Reason = "ok\x7f" }, ErrBadReason},
		{"empty command is full shell", func(r *Request) { r.Command = "" }, ""},
		{"full shell, readonly login", func(r *Request) { r.Login = "readonly"; r.Command = "" }, ""},
		{"with command", func(r *Request) {}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := baseRequest()
			tc.mod(r)
			err := validator().Validate(r)
			if Code(err) != tc.want || (tc.want == "" && err != nil) {
				t.Errorf("err = %v (code %q), want code %q", err, Code(err), tc.want)
			}
		})
	}
}

// TestDenyChallenge: the deny challenge is the independently computed
// SHA-256("aja-poc deny v1" || 0x00 || digest), and it differs from
// the plain digest, the charter challenge and the standing challenge for the
// same digest.
func TestDenyChallenge(t *testing.T) {
	digest := make([]byte, 32)
	for i := range digest {
		digest[i] = byte(i * 7)
	}

	// Independently computed: build the exact bytes and hash them.
	msg := append(append([]byte("aja-poc deny v1"), 0x00), digest...)
	want := sha256.Sum256(msg)

	got := DenyChallenge(digest)
	if string(got) != string(want[:]) {
		t.Fatalf("DenyChallenge = %x, want %x", got, want)
	}

	plain := sha256.Sum256(digest)
	if string(got) == string(plain[:]) {
		t.Errorf("DenyChallenge equals the plain digest for %x", digest)
	}
	if string(got) == string(CharterChallenge(digest)) {
		t.Errorf("DenyChallenge equals CharterChallenge for %x", digest)
	}
	if string(got) == string(StandingChallenge(digest, 3600)) {
		t.Errorf("DenyChallenge equals StandingChallenge for %x", digest)
	}
}
