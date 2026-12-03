package client

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAgentsRootRefusesLooseOrLinkedDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	base := filepath.Join(home, ".aja-poc")
	if err := os.MkdirAll(base, 0700); err != nil {
		t.Fatal(err)
	}
	loose := filepath.Join(base, "agents")
	if err := os.Mkdir(loose, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0777); err != nil {
		t.Fatal(err)
	}
	if _, err := AgentsRoot(); err == nil {
		t.Fatal("a 0777 agents dir was accepted")
	}
	if st, _ := os.Stat(loose); st.Mode().Perm() != 0777 {
		t.Errorf("the mode was changed silently to %o", st.Mode().Perm())
	}
	if err := os.Remove(loose); err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	if err := os.Symlink(target, loose); err != nil {
		t.Fatal(err)
	}
	if _, err := AgentsRoot(); err == nil {
		t.Fatal("a symlinked agents dir was accepted")
	}
	os.Remove(loose)
	if r, err := AgentsRoot(); err != nil || r != loose {
		t.Fatalf("fresh dir: %q %v", r, err)
	}
}
