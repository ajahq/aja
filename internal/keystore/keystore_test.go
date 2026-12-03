package keystore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A key file that appeared meanwhile is never replaced.
func TestWriteNewNeverClobbers(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "k")
	if ok, err := WriteNew(p, []byte("first")); err != nil || !ok {
		t.Fatalf("first: %v %v", ok, err)
	}
	ok, err := WriteNew(p, []byte("second"))
	if err != nil || ok {
		t.Fatalf("second: created=%v err=%v", ok, err)
	}
	if b, _ := os.ReadFile(p); string(b) != "first" {
		t.Fatalf("clobbered: %q", b)
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".tmp-*"))
	if len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

func TestSymlinkedKeyRefused(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.WriteFile(real, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "ssh_ca")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureSSHCA(link, ""); err == nil {
		t.Fatal("a symlink at the CA path was accepted")
	}
}

func TestLooseKeysDirRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDir(dir); err == nil {
		t.Fatal("a 0755 keys directory was accepted")
	}
	fresh := filepath.Join(t.TempDir(), "a", "keys")
	if err := EnsureDir(fresh); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(fresh); st.Mode().Perm() != 0o700 {
		t.Fatalf("created keys dir mode %o", st.Mode().Perm())
	}
}

func TestPinnedMissingKeyIsNeverMade(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ssh_ca")
	if _, err := EnsureSSHCA(p, "SHA256:abc"); err == nil {
		t.Fatal("made a key with a pin")
	}
	if _, err := os.Stat(p); err == nil {
		t.Fatal("key file exists")
	}
}

// The next CA key of a rotation: an exclusive create (never replaces a file),
// mode 0600 in a keys directory of mode 0700, and Promote moves it over the
// old key's file.
func TestCreateSSHCAIsExclusiveAndPromoteReplaces(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	first := filepath.Join(dir, "ssh_ca")
	next := filepath.Join(dir, NextCAName)
	g1, err := CreateSSHCA(first)
	if err != nil {
		t.Fatal(err)
	}
	g2, err := CreateSSHCA(next)
	if err != nil {
		t.Fatal(err)
	}
	if g1.Fingerprint == g2.Fingerprint {
		t.Fatal("two keys with one fingerprint")
	}
	if st, _ := os.Stat(next); st.Mode().Perm() != 0o600 {
		t.Fatalf("next key mode %o, want 600", st.Mode().Perm())
	}
	before, _ := os.ReadFile(next)
	if _, err := CreateSSHCA(next); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("second create: err %v, want ErrKeyExists", err)
	}
	if after, _ := os.ReadFile(next); string(after) != string(before) {
		t.Fatal("an existing next key was replaced")
	}
	if err := Promote(next, first); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(next); err == nil {
		t.Fatal("the next key file is still there after Promote")
	}
	if got, _ := os.ReadFile(first); string(got) != string(before) {
		t.Fatal("Promote did not put the next key in the old key's place")
	}
}
