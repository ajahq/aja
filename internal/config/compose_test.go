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

	"github.com/ajahq/aja/internal/policy"
)

// TestComposeExampleLoads loads deploy/compose/config.example.json and
// compiles deploy/compose/policy.example.aja against it, so the compose
// option cannot drift from what the server accepts. The test replaces the
// container paths with a temporary directory and the host key placeholder
// with a real key.
func TestComposeExampleLoads(t *testing.T) {
	compose := filepath.Join("..", "..", "deploy", "compose")
	raw, err := os.ReadFile(filepath.Join(compose, "config.example.json"))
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
	if err := os.WriteFile(filepath.Join(dir, "ca_key"),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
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
		t.Fatalf("deploy/compose/config.example.json does not load: %v", err)
	}
	if c.RPID != "localhost" || c.PublicURL != "http://localhost:8740" {
		t.Fatalf("compose config must default to localhost:8740, got %q and %q", c.PublicURL, c.RPID)
	}

	// A new user can use the public ntfy.sh with a private topic at once. The
	// server default stays an empty list (fail closed): only this example sets it.
	if got := c.NTFYAllowedHosts(); len(got) != 1 || got[0] != "ntfy.sh" {
		t.Fatalf("compose config ntfy.allowed_hosts = %v, want [ntfy.sh]", got)
	}
	if (&Config{}).NTFYAllowedHosts() != nil {
		t.Fatal("the default of ntfy.allowed_hosts must stay empty")
	}

	if keys := c.MovedKeys(); len(keys) != 0 {
		t.Fatalf("the compose config has moved keys: %v", keys)
	}
	var texts policy.ModelTexts
	for _, name := range []string{policy.TextPeople, policy.TextTargets, policy.TextRules} {
		src, err := os.ReadFile(filepath.Join(compose, name+".example.aja"))
		if err != nil {
			t.Fatal(err)
		}
		texts = texts.With(name, string(src))
	}
	if _, errs := policy.CompileModel(texts, policy.ModelOptions{}); len(errs) > 0 {
		t.Fatal("deploy/compose/*.example.aja do not compile together:", errs)
	}
}
