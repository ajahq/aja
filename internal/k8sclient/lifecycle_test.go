package k8sclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/nacl/box"
)

func sealedApproved(t *testing.T, root, id, token string) *Status {
	t.Helper()
	_, kp, _ := GenerateKeyPair()
	if err := SaveKeyPair(root, id, kp); err != nil {
		t.Fatal(err)
	}
	sealed, err := box.SealAnonymous(nil, []byte(token), &kp.Public, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &Status{
		ID: id, State: "approved", Cluster: ptr("prod"), APIServer: ptr("https://10.0.0.1:6443"),
		CA: ptr("ca-pem"), Namespace: ptr("ns"), SealedToken: ptr(base64.StdEncoding.EncodeToString(sealed)),
	}
}

// A second wait after the kubeconfig was written (the key is gone) returns the
// same file instead of failing to open the sealed token.
func TestWriteKubeconfigSecondCallReturnsExisting(t *testing.T) {
	root := t.TempDir()
	st := sealedApproved(t, root, "req_2x", "tok-secret")
	first, err := WriteKubeconfig(root, "req_2x", st)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(KeyPath(root, "req_2x")); err == nil {
		t.Fatal("key stayed")
	}
	second, err := WriteKubeconfig(root, "req_2x", st)
	if err != nil || second != first {
		t.Fatalf("second = %q %v, want %q", second, err, first)
	}
}

// Two waits at once both end with the kubeconfig, whole.
func TestWriteKubeconfigConcurrent(t *testing.T) {
	root := t.TempDir()
	st := sealedApproved(t, root, "req_cc", "tok-secret")
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := *st
			_, errs[i] = WriteKubeconfig(root, "req_cc", &s)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("call %d: %v", i, err)
		}
	}
}

// Two tool calls at once share one client: with -race this fails when the
// requests root is a shared field.
func TestCreateRequestConcurrentSharesNoRoot(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"id": strings.TrimPrefix(r.URL.Path, "/api/requests/"), "state": "denied"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "req_" + strconv.FormatInt(n.Add(1), 10), "state": "pending"})
	}))
	defer srv.Close()
	c, err := New(srv.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			root := t.TempDir()
			created, err := c.CreateRequest(context.Background(), root, "prod", "ns", []Rule{{Resource: "pods", Verbs: []string{"get"}}}, 60, "r")
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := c.Poll(context.Background(), created.ID); err != nil {
				t.Error(err)
			}
			if _, err := os.Stat(KeyPath(root, created.ID)); err == nil {
				t.Errorf("%s: the key stayed under its own root", created.ID)
			}
		}()
	}
	wg.Wait()
}

func TestRemoveRequestFiles(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "req_r")
	_ = os.MkdirAll(dir, 0700)
	for _, n := range []string{"x25519.key", "kubeconfig", "aws.env", "aws-credentials.json"} {
		_ = os.WriteFile(filepath.Join(dir, n), []byte("x"), 0600)
	}
	RemoveRequestFiles(root, "req_r")
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("request directory stayed")
	}
}

// A request that ends without access also loses the kubeconfig a wait wrote
// before it ended.
func TestPollEndedRemovesKubeconfig(t *testing.T) {
	root := t.TempDir()
	st := sealedApproved(t, root, "req_ex", "tok")
	if _, err := WriteKubeconfig(root, "req_ex", st); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "req_ex", "state": "expired"})
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "tok")
	c.roots = map[string]string{"req_ex": root}
	if _, err := c.Poll(context.Background(), "req_ex"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "req_ex")); err == nil {
		t.Fatal("the kubeconfig directory stayed after expiry")
	}
}
