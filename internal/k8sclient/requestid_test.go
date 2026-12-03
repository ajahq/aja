package k8sclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// A create answer whose id is not a plain id is an error and nothing is
// written, inside or outside the requests root.
func TestCreateRequestBadIDWritesNothing(t *testing.T) {
	for _, id := range []string{"../../victim", "req_/../x", "a/b", "..", ""} {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"` + id + `","approve_url":"http://x/approve","state":"pending"}`))
		}))
		home := t.TempDir()
		root := filepath.Join(home, ".aja-poc", "requests")
		if err := os.MkdirAll(root, 0700); err != nil {
			t.Fatal(err)
		}
		cli, err := New(ts.URL, "tok")
		if err != nil {
			t.Fatal(err)
		}
		_, err = cli.CreateRequest(context.Background(), root, "lab", "default", []Rule{{Resource: "pods", Verbs: []string{"get"}}}, 600, "r")
		ts.Close()
		if err == nil {
			t.Fatalf("id %q: want an error", id)
		}
		var found []string
		_ = filepath.Walk(home, func(p string, fi os.FileInfo, err error) error {
			if err == nil && !fi.IsDir() {
				found = append(found, p)
			}
			return nil
		})
		if len(found) != 0 {
			t.Fatalf("id %q: files written: %v", id, found)
		}
	}
}

func TestSinksRefuseBadID(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".aja-poc", "requests")
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := SaveKeyPair(root, "../../victim", &KeyPair{}); err == nil {
		t.Fatal("SaveKeyPair accepted a path id")
	}
	cluster, token, ep, ca, ns := "lab", "T", "https://10.0.0.1:6443", "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n", "default"
	st := &Status{State: "approved", Cluster: &cluster, Token: &token, APIServer: &ep, CA: &ca, Namespace: &ns}
	if _, err := WriteKubeconfig(root, "../../victim", st); err == nil {
		t.Fatal("WriteKubeconfig accepted a path id")
	}
	if _, err := os.Stat(filepath.Join(home, "victim")); err == nil {
		t.Fatal("wrote outside the root")
	}
}
