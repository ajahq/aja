package k8sclient

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestRequestsRootRefusesLooseOrLinkedDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	base := filepath.Join(home, ".aja-poc")
	if err := os.MkdirAll(base, 0700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(base, "requests")
	if err := os.Mkdir(p, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0777); err != nil {
		t.Fatal(err)
	}
	if _, err := RequestsRoot(); err == nil {
		t.Fatal("a 0777 requests dir was accepted")
	}
	os.Remove(p)
	if err := os.Symlink(t.TempDir(), p); err != nil {
		t.Fatal(err)
	}
	if _, err := RequestsRoot(); err == nil {
		t.Fatal("a symlinked requests dir was accepted")
	}
}

func TestK8sClientDoesNotFollowRedirects(t *testing.T) {
	var hits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer evil.Close()
	pinned := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL, http.StatusFound)
	}))
	defer pinned.Close()
	c, err := New(pinned.URL, "SECRET")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.do(t.Context(), http.MethodGet, "/api/x", nil, nil); err == nil || hits.Load() != 0 {
		t.Errorf("err %v hits %d", err, hits.Load())
	}
}
