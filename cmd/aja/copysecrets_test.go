package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCopySecretsCopiesWithMode0400(t *testing.T) {
	src, aws, dst := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "d")
	if err := os.Mkdir(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(src, "ca_key"), []byte("k"), 0o444))
	must(os.WriteFile(filepath.Join(src, ".hidden"), []byte("h"), 0o444))
	must(os.Mkdir(filepath.Join(src, "sub"), 0o755))
	must(os.WriteFile(filepath.Join(aws, "saml_key"), []byte("s"), 0o444))
	must(os.WriteFile(filepath.Join(aws, "other"), []byte("o"), 0o444))
	must(run([]string{"copy-secrets", "--from", src, "--to", dst, "--also-from", aws, "--also", "saml_key"}))
	for name, want := range map[string]string{"ca_key": "k", "saml_key": "s"} {
		b, err := os.ReadFile(filepath.Join(dst, name))
		if err != nil || string(b) != want {
			t.Fatalf("%s: %q %v", name, b, err)
		}
		st, _ := os.Stat(filepath.Join(dst, name))
		if st.Mode().Perm() != 0o400 {
			t.Errorf("%s mode %o", name, st.Mode().Perm())
		}
	}
	for _, n := range []string{".hidden", "sub", "other"} {
		if _, err := os.Lstat(filepath.Join(dst, n)); err == nil {
			t.Errorf("%s was copied", n)
		}
	}
	if st, err := os.Stat(filepath.Join(dst, "targets")); err != nil || !st.IsDir() {
		t.Error("no targets directory")
	}
	// A second run replaces the files.
	must(os.Remove(filepath.Join(src, "ca_key")))
	must(os.WriteFile(filepath.Join(src, "ca_key"), []byte("k2"), 0o444))
	must(run([]string{"copy-secrets", "--from", src, "--to", dst}))
	if b, _ := os.ReadFile(filepath.Join(dst, "ca_key")); string(b) != "k2" {
		t.Errorf("not replaced: %q", b)
	}
}

func TestCopySecretsRefusesBadAlsoName(t *testing.T) {
	d := t.TempDir()
	if err := run([]string{"copy-secrets", "--from", d, "--to", t.TempDir(), "--also-from", d, "--also", "../x"}); err == nil {
		t.Error("a path in --also was accepted")
	}
}
