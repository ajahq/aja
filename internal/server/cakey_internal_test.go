package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// The loader checks the mode of the file it reads (one open for the check
// and the bytes), so a key made group-readable after the config check is
// refused at load, for ca_key_file and ca_next_key_file alike.
func TestLoadCASignerChecksModeOnTheFileItReads(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ca")
	if err := os.WriteFile(path, pem.EncodeToMemory(blk), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ca_key_file", "ca_next_key_file"} {
		if _, err := loadCASignerAs(name, path); err != nil {
			t.Fatalf("%s 0600: %v", name, err)
		}
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ca_key_file", "ca_next_key_file"} {
		_, err := loadCASignerAs(name, path)
		if err == nil || !strings.Contains(err.Error(), name+" ") || !strings.Contains(err.Error(), "readable by group or others") {
			t.Fatalf("%s 0644: err = %v", name, err)
		}
	}
}
