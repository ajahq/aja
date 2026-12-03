package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// secretsFixture is a secrets directory with the keys of aja in it and a
// targets directory with one file.
func secretsFixture(t *testing.T) (*Config, string) {
	t.Helper()
	dir := t.TempDir()
	secrets := filepath.Join(dir, "secrets")
	if err := os.MkdirAll(filepath.Join(secrets, "targets"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"ca_key", "saml_key", "oidc-secret", "metrics-token"} {
		if err := os.WriteFile(filepath.Join(secrets, f), []byte("private"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(secrets, "keys"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secrets, "keys", "session.key"), []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secrets, "targets", "prod-token"), []byte("t"), 0600); err != nil {
		t.Fatal(err)
	}
	return &Config{SecretsDir: secrets, StateFile: filepath.Join(dir, "state.json")}, secrets
}

func TestSecretFileResolvesAPlainNameInTheTargetsDirectory(t *testing.T) {
	c, secrets := secretsFixture(t)
	got, err := c.SecretFile("prod-token")
	if err != nil || got != filepath.Join(secrets, "targets", "prod-token") {
		t.Fatalf("SecretFile = %q, %v", got, err)
	}
}

// A name is never a path: traversal, a directory part, a leading dot and an
// absolute path are all refused before any file is looked at. The keys of aja
// are in the secrets directory, and a name reaches only the targets
// directory: none of them is reachable by any name.
func TestSecretFileRefusesNamesThatEscape(t *testing.T) {
	c, _ := secretsFixture(t)
	for _, name := range []string{
		"../ca_key", "../../etc/passwd", "targets/prod-token", "/etc/passwd", ".hidden", "..", ".", "", "a/../ca_key", "x\\y", strings.Repeat("a", 65),
		"ca_key", "saml_key", "oidc-secret", "metrics-token", "session.key", "keys", "targets",
	} {
		if _, err := c.SecretFile(name); err == nil {
			t.Errorf("SecretFile(%q) was accepted", name)
		}
	}
}

func TestSecretFileRefusesASymlinkThatLeavesTheDirectory(t *testing.T) {
	c, secrets := secretsFixture(t)
	if err := os.Symlink(filepath.Join(secrets, "ca_key"), filepath.Join(secrets, "targets", "stolen")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SecretFile("stolen"); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("SecretFile(stolen) = %v, want a symbolic link refusal", err)
	}
	// A relative link out of the directory is refused the same way.
	if err := os.Symlink("../ca_key", filepath.Join(secrets, "targets", "rel")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SecretFile("rel"); err == nil {
		t.Fatal("a relative link out of the directory was accepted")
	}
	// A link inside the directory is the layout of a Kubernetes projected
	// volume (file -> ..data/file): it is accepted.
	if err := os.MkdirAll(filepath.Join(secrets, "targets", "..data"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secrets, "targets", "..data", "kube-token"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..data/kube-token", filepath.Join(secrets, "targets", "kube-token")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SecretFile("kube-token"); err != nil {
		t.Fatalf("a projected-volume link was refused: %v", err)
	}
}

func TestSecretFileRefusesASymlinkedTargetsDirectory(t *testing.T) {
	c, secrets := secretsFixture(t)
	if err := os.Rename(filepath.Join(secrets, "targets"), filepath.Join(secrets, "real")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secrets, filepath.Join(secrets, "targets")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SecretFile("ca_key"); err == nil {
		t.Fatal("a symlinked targets directory reached the keys")
	}
}

func TestSecretFileRefusesADirectoryAndAMissingFile(t *testing.T) {
	c, secrets := secretsFixture(t)
	if err := os.Mkdir(filepath.Join(secrets, "targets", "adir"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SecretFile("adir"); err == nil {
		t.Error("a directory was accepted")
	}
	if _, err := c.SecretFile("nothing"); err == nil {
		t.Error("a missing file was accepted")
	}
}

func TestValidateClusterRefusesHTTPAndInsecure(t *testing.T) {
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca")
	tok := filepath.Join(dir, "tok")
	_ = os.WriteFile(ca, []byte("x"), 0600)
	_ = os.WriteFile(tok, []byte("x"), 0600)
	good := Cluster{Mode: "direct", APIServer: "https://k", CAFile: ca, TokenFile: tok, IdentityNamespace: "ids"}
	if err := ValidateCluster("c", good); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(c *Cluster){
		func(c *Cluster) { c.APIServer = "http://k" },
		func(c *Cluster) { c.APIServer = "http://k"; c.Insecure = true },
		func(c *Cluster) { c.Insecure = true },
		func(c *Cluster) { c.CAFile = "" },
	} {
		cl := good
		mutate(&cl)
		if err := ValidateCluster("c", cl); err == nil {
			t.Errorf("cluster %+v was accepted", cl)
		}
	}
}
