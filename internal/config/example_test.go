package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// TestExampleConfigLoads loads examples/config.json, so the example cannot
// drift from the configuration that the server reads. The test replaces the
// paths with files in a temporary directory and the host key placeholder
// with a real key.
func TestExampleConfigLoads(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("ca_key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	write("prod-ca.crt", []byte("placeholder\n"))
	write("prod-token", []byte("placeholder\n"))
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	text = strings.ReplaceAll(text, "/etc/aja-secrets", dir)
	text = strings.ReplaceAll(text, "/var/lib/aja", dir)
	text = strings.ReplaceAll(text, "ssh-ed25519 REPLACE_WITH_THE_HOST_PUBLIC_KEY",
		strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))))
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("examples/config.json does not load: %v", err)
	}
	// The hosts, clusters and agents are not in the config any more: they are
	// in the Targets text and the enrolled agents (0.4).
	if keys := c.MovedKeys(); len(keys) != 0 {
		t.Fatalf("the example config still has moved keys: %v", keys)
	}
	if c.SecretsDir != dir {
		t.Fatalf("secrets_dir = %q, want %q", c.SecretsDir, dir)
	}
}
