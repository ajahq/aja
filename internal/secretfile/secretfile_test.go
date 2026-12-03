package secretfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadFollowsALinkInsideItsDirectoryAtEachRead(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "v1"), []byte("one"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "v2"), []byte("two"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "token")
	if err := os.Symlink("v1", link); err != nil {
		t.Fatal(err)
	}
	if b, err := Read(link); err != nil || string(b) != "one" {
		t.Fatalf("Read = %q %v", b, err)
	}
	// The kubelet replaces the link when the token rotates: the next read sees it.
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("v2", link); err != nil {
		t.Fatal(err)
	}
	if b, err := Read(link); err != nil || string(b) != "two" {
		t.Fatalf("Read after rotation = %q %v", b, err)
	}
}

// A link that was retargeted outside the directory after the first check is
// refused at the read.
func TestReadRefusesALinkThatLeavesItsDirectory(t *testing.T) {
	dir, other := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "ca_key"), []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "token")
	if err := os.Symlink(filepath.Join(other, "ca_key"), link); err != nil {
		t.Fatal(err)
	}
	if b, err := Read(link); err == nil {
		t.Fatalf("Read followed a link out of its directory: %q", b)
	}
	if _, err := Read(dir); err == nil {
		t.Fatal("Read read a directory")
	}
}
