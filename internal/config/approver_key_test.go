package config

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// validateAgents mirrors the agents loop of Validate, which is what this
// test exercises (a full Validate needs real files on disk).
func validateAgents(t *testing.T, c *Config) error {
	t.Helper()
	for name, a := range c.Agents {
		if a.ApproverKey != "" {
			pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(a.ApproverKey))
			if err != nil {
				return errors.New("agents[" + name + "].approver_key: " + err.Error())
			}
			if !approverKeyTypes[pub.Type()] {
				return errors.New("agents[" + name + "].approver_key: key type " + pub.Type() + " is not one of " + strings.Join(approverKeyTypeNames, ", "))
			}
		}
	}
	return nil
}

func testConfigWithAgent(t *testing.T, approverKey string) *Config {
	t.Helper()
	return &Config{
		Agents: AgentConfig{"reviewer": {TokenSHA256: "bb", ApproverKey: approverKey}},
	}
}

func ed25519KeyLine(t *testing.T, comment string) string {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	signer, err := ssh.NewSignerFromSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	if comment != "" {
		line += " " + comment
	}
	return line
}

// marshalPublicKeyLine renders a public key as an OpenSSH authorized-key
// line.
func marshalPublicKeyLine(t *testing.T, pub ssh.PublicKey) string {
	t.Helper()
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

// skKeyLine builds a fixed valid sk-ssh-ed25519@openssh.com authorized-key
// line by marshalling the wire format directly: the type string, the
// ed25519 public key bytes and the application string "ssh:".
func skKeyLine(t *testing.T) string {
	t.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	pub := ed25519.PublicKey(seed)
	sk := &skEd25519{Pub: pub}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sk)))
	if !strings.HasPrefix(line, "sk-ssh-ed25519@openssh.com ") {
		t.Fatalf("sk key line has unexpected type prefix: %s", line)
	}
	return line
}

// skEd25519 is an OpenSSH security-key ed25519 public key in wire form:
// string type, string key bytes, string application.
type skEd25519 struct {
	Pub ed25519.PublicKey
}

func (k *skEd25519) Type() string { return ssh.KeyAlgoSKED25519 }
func (k *skEd25519) Marshal() []byte {
	w := struct {
		Name        string
		KeyBytes    []byte
		Application string
	}{
		ssh.KeyAlgoSKED25519,
		[]byte(k.Pub),
		"ssh:",
	}
	return ssh.Marshal(&w)
}
func (k *skEd25519) Verify(sig []byte, sigStruct *ssh.Signature) error {
	return errors.New("not implemented")
}
func (k *skEd25519) Permissions() (*ssh.Permissions, error) {
	return nil, nil
}

// ecdsaKeyLine returns an authorized-key line for a fresh ECDSA key on curve.
func ecdsaKeyLine(t *testing.T, curve elliptic.Curve) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return marshalPublicKeyLine(t, k)
}

// TestApproverKeyTypes: ed25519, ecdsa-sha2-nistp256 and
// sk-ssh-ed25519@openssh.com approver keys are accepted; RSA, P-384 and
// garbage are rejected, with the error naming agents[reviewer].approver_key.
func TestApproverKeyTypes(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPub, err := ssh.NewPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, line, wantErr string // wantErr "": accepted; "-": any error naming the field
	}{
		{"ed25519", ed25519KeyLine(t, "reviewer@aja"), ""},
		{"ecdsa-sha2-nistp256", ecdsaKeyLine(t, elliptic.P256()), ""},
		{"sk-ssh-ed25519@openssh.com", skKeyLine(t), ""},
		{"rsa", marshalPublicKeyLine(t, rsaPub), "ssh-rsa"},
		{"ecdsa-sha2-nistp384", ecdsaKeyLine(t, elliptic.P384()), "ecdsa-sha2-nistp384"},
		{"garbage", "not a key at all", "-"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateAgents(t, testConfigWithAgent(t, tc.line))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("valid approver_key rejected: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "agents[reviewer].approver_key") ||
				(tc.wantErr != "-" && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("approver_key should be rejected naming agents[reviewer].approver_key (%s), got: %v", tc.wantErr, err)
			}
		})
	}
}
