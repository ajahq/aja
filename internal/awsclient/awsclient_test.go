package awsclient

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/k8sclient"

	"golang.org/x/crypto/nacl/box"
)

func sealedStatus(t *testing.T, root, id string, c Credentials) *Status {
	t.Helper()
	_, kp, _ := k8sclient.GenerateKeyPair()
	if err := k8sclient.SaveKeyPair(root, id, kp); err != nil {
		t.Fatal(err)
	}
	plain, _ := json.Marshal(c)
	sealed, _ := box.SealAnonymous(nil, plain, &kp.Public, rand.Reader)
	b := base64.StdEncoding.EncodeToString(sealed)
	return &Status{ID: id, State: "approved", SealedCredentials: &b}
}

func TestOpenAndFormats(t *testing.T) {
	root := t.TempDir()
	want := Credentials{AccessKeyID: "ASIAX", SecretAccessKey: "sec'ret", SessionToken: "tok", Expiration: "2099-01-01T00:00:00Z"}
	st := sealedStatus(t, root, "req_a", want)
	got, err := Open(root, "req_a", st)
	if err != nil || *got != want {
		t.Fatalf("Open = %+v %v", got, err)
	}

	env, _ := Format(got, "env")
	if env != "export AWS_ACCESS_KEY_ID='ASIAX' AWS_SECRET_ACCESS_KEY='sec'\\''ret' AWS_SESSION_TOKEN='tok'\n" {
		t.Fatalf("env = %q", env)
	}
	if def, _ := Format(got, ""); def != env {
		t.Fatal("default format is not env")
	}
	proc, _ := Format(got, "process")
	var m map[string]any
	if err := json.Unmarshal([]byte(proc), &m); err != nil {
		t.Fatal(err)
	}
	if m["Version"] != float64(1) || m["AccessKeyId"] != "ASIAX" || m["SecretAccessKey"] != "sec'ret" || m["SessionToken"] != "tok" || m["Expiration"] != "2099-01-01T00:00:00Z" || len(m) != 5 {
		t.Fatalf("process = %v", m)
	}
	if _, err := Format(got, "xml"); err == nil {
		t.Fatal("unknown format accepted")
	}

	env2, js2, err := WriteFiles(root, "req_a", got)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{env2, js2} {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0600 {
			t.Errorf("%s mode %v", p, fi.Mode().Perm())
		}
	}
	if filepath.Dir(env2) != filepath.Join(root, "req_a") {
		t.Fatal(env2)
	}
}

func TestOpenFailures(t *testing.T) {
	root := t.TempDir()
	st := sealedStatus(t, root, "req_a", Credentials{AccessKeyID: "A", SecretAccessKey: "S"})
	// Wrong key.
	_, kp, _ := k8sclient.GenerateKeyPair()
	_ = k8sclient.SaveKeyPair(root, "req_b", kp)
	if _, err := Open(root, "req_b", st); err == nil || !strings.Contains(err.Error(), "cannot_open_sealed_credentials") {
		t.Fatalf("wrong key: %v", err)
	}
	// Not approved.
	if _, err := Open(root, "req_a", &Status{State: "denied"}); err == nil {
		t.Fatal("denied opened")
	}
	// Expired (no sealed credentials).
	if _, err := Open(root, "req_a", &Status{State: "approved"}); err == nil {
		t.Fatal("missing credentials opened")
	}
}

// A request that ends without credentials loses its private key.
func TestPollRemovesKeyWhenDenied(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	root := filepath.Join(home, ".aja-poc", "requests")
	_, kp, _ := k8sclient.GenerateKeyPair()
	if err := k8sclient.SaveKeyPair(root, "req_den", kp); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "req_den", "state": "denied"})
	}))
	defer srv.Close()
	c, err := New(srv.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Poll(context.Background(), "req_den"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(k8sclient.KeyPath(root, "req_den")); err == nil {
		t.Fatal("the private key stayed after a denied request")
	}
}

// After expiry the credential files and the directory are gone; an earlier
// wait had written them.
func TestPollExpiredRemovesCredentialFiles(t *testing.T) {
	root := t.TempDir()
	st := sealedStatus(t, root, "req_exp", Credentials{AccessKeyID: "A", SecretAccessKey: "S"})
	cr, err := Open(root, "req_exp", st)
	if err != nil {
		t.Fatal(err)
	}
	envPath, jsonPath, err := WriteFiles(root, "req_exp", cr)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "req_exp", "state": "expired"})
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "tok")
	c.roots = map[string]string{"req_exp": root}
	if _, err := c.Poll(context.Background(), "req_exp"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{envPath, jsonPath, filepath.Join(root, "req_exp")} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s stayed after expiry", p)
		}
	}
}
