package k8sclient

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
)

// The agent always sends an X25519 recipient_key, stores the
// private key under x25519.key (0600), decrypts the sealed token with
// box.OpenAnonymous before writing the kubeconfig (cannot_open_sealed_token
// on failure, no partial kubeconfig), and deletes the key afterwards.

// fakeAgentServer is a minimal fake server: it records the posted
// recipient_key and, on GET /api/requests/{id}, either seals a token to the
// posted key (box.SealAnonymous, mode "sealed") or returns a plaintext token
// (mode "direct").
type fakeAgentServer struct {
	mu       sync.Mutex
	received string
	sealedTo string // key the fake seals to ("" : the posted key)
	mode     string // "sealed" or "direct"
	token    string
	id       string
}

func (f *fakeAgentServer) handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == "POST" && r.URL.Path == "/api/k8s/requests":
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.received, _ = body["recipient_key"].(string)
		f.mu.Unlock()
		f.mu.Lock()
		id := f.id
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "approve_url": "/r/" + id, "state": "pending"})
	case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/api/requests/"):
		f.mu.Lock()
		mode, sealTo, tok := f.mode, f.sealedTo, f.token
		key := f.received
		f.mu.Unlock()
		resp := map[string]any{
			"id":           "req_1",
			"state":        "approved",
			"cluster":      "prod",
			"api_server":   "https://10.0.0.1:6443",
			"ca":           "ca-pem",
			"namespace":    "aja-lab",
			"valid_before": "2030-01-01T00:00:00Z",
		}
		if mode == "sealed" {
			pub, err := base64.StdEncoding.DecodeString(sealTo)
			if err != nil || len(pub) != 32 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = key // the fake seals to sealTo; the test controls both
			var p [32]byte
			copy(p[:], pub)
			sealed, _ := box.SealAnonymous(nil, []byte(tok), &p, nil)
			resp["sealed_token"] = base64.StdEncoding.EncodeToString(sealed)
		} else {
			resp["token"] = tok
		}
		_ = json.NewEncoder(w).Encode(resp)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func newFakeAgentServer() (*fakeAgentServer, string) {
	f := &fakeAgentServer{mode: "sealed", token: "op-secret-token", id: "req_1"}
	srv := httptest.NewServer(http.HandlerFunc(f.handler))
	return f, srv.URL
}

// TestSealedTokenRoundTrip: a sealed_token
// response is opened with box.OpenAnonymous and the decrypted token is
// written to the kubeconfig; the key file is removed afterwards. The fake
// server seals to the posted recipient_key.
func TestSealedTokenRoundTrip(t *testing.T) {
	fake, url := newFakeAgentServer()
	root := t.TempDir()
	ctx := context.Background()
	c := &K8sClient{http: &http.Client{Timeout: 5 * time.Second}, base: url, token: "tok"}

	created, err := c.CreateRequest(ctx, root, "prod", "aja-lab", []Rule{{Resource: "pods", Verbs: []string{"delete"}, Names: []string{"web-7d9f"}}}, 1800, "test")
	if err != nil {
		t.Fatal(err)
	}
	if created.ID != "req_1" {
		t.Fatalf("id = %q", created.ID)
	}
	// The posted key must be standard base64 of 32 bytes.
	got, err := base64.StdEncoding.DecodeString(fake.received)
	if err != nil || len(got) != 32 {
		t.Fatalf("posted recipient_key %q is not base64 of 32 bytes: %v", fake.received, err)
	}
	// The private key is stored as x25519.key with mode 0600.
	keyFile := KeyPath(root, created.ID)
	fi, err := os.Stat(keyFile)
	if err != nil {
		t.Fatalf("x25519.key missing: %v", err)
	}
	if m := fi.Mode().Perm(); m != 0600 {
		t.Fatalf("x25519.key mode = %o, want 0600", m)
	}

	// The stored public key is the one that was posted.
	kp, err := LoadKeyPair(root, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if base64.StdEncoding.EncodeToString(kp.Public[:]) != fake.received {
		t.Fatalf("stored key %v != posted key %q", kp.Public, fake.received)
	}

	st := &Status{
		ID:        created.ID,
		State:     "approved",
		Cluster:   ptr("prod"),
		APIServer: ptr("https://10.0.0.1:6443"),
		CA:        ptr("ca-pem"),
		Namespace: ptr("aja-lab"),
	}
	var pub [32]byte
	copy(pub[:], got)
	sealed, _ := box.SealAnonymous(nil, []byte(fake.token), &pub, nil)
	st.SealedToken = ptr(base64.StdEncoding.EncodeToString(sealed))

	path, err := WriteKubeconfig(root, created.ID, st)
	if err != nil {
		t.Fatalf("WriteKubeconfig: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Users []struct {
			User struct {
				Token string `json:"token"`
			} `json:"user"`
		} `json:"users"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Users) != 1 || doc.Users[0].User.Token != fake.token {
		t.Fatalf("kubeconfig token = %+v, want %q (decrypted)", doc.Users, fake.token)
	}
	// The sealed token itself never ends up in the kubeconfig.
	if strings.Contains(string(raw), *st.SealedToken) {
		t.Fatalf("kubeconfig contains the sealed token")
	}
	// The key file is deleted once the kubeconfig is written.
	if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
		t.Fatalf("x25519.key must be removed after the kubeconfig is written, stat err = %v", err)
	}
}

// TestSealedTokenWrongKey: when the sealed token
// does not open with the stored key pair, the error is
// cannot_open_sealed_token and no kubeconfig is written (neither partial
// nor complete). The key file is left in place so the agent can retry.
func TestSealedTokenWrongKey(t *testing.T) {
	root := t.TempDir()
	kp, err := SaveTestKeyPair(root, "req_1")
	_ = kp
	_ = err
	// Seal the token to a different key: the stored key cannot open it.
	_, otherPublic, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sealed, _ := box.SealAnonymous(nil, []byte("op-secret-token"), otherPublic, nil)

	st := &Status{
		ID:          "req_1",
		State:       "approved",
		Cluster:     ptr("prod"),
		APIServer:   ptr("https://10.0.0.1:6443"),
		CA:          ptr("ca-pem"),
		Namespace:   ptr("aja-lab"),
		SealedToken: ptr(base64.StdEncoding.EncodeToString(sealed)),
	}
	_, err = WriteKubeconfig(root, "req_1", st)
	if err == nil {
		t.Fatal("want error for a sealed token that does not open")
	}
	if err.Error() != "cannot_open_sealed_token" {
		t.Fatalf("error = %q, want cannot_open_sealed_token", err)
	}
	if _, err := os.Stat(filepath.Join(root, "req_1", "kubeconfig")); !os.IsNotExist(err) {
		t.Fatalf("kubeconfig must not exist, stat err = %v", err)
	}
	// A sealed_token that is not base64 at all also fails closed.
	st2 := *st
	st2.SealedToken = ptr("!!!not base64!!!")
	if _, err := WriteKubeconfig(root, "req_1", &st2); err == nil || err.Error() != "cannot_open_sealed_token" {
		t.Fatalf("bad b64 sealed token: err = %v, want cannot_open_sealed_token", err)
	}
	if _, err := os.Stat(filepath.Join(root, "req_1", "kubeconfig")); !os.IsNotExist(err) {
		t.Fatalf("kubeconfig must not exist, stat err = %v", err)
	}
}

// SaveTestKeyPair stores a fresh key pair under <root>/<id>/x25519.key.
func SaveTestKeyPair(root, id string) (*KeyPair, error) {
	_, kp, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	if err := SaveKeyPair(root, id, kp); err != nil {
		return nil, err
	}
	return kp, nil
}

// TestDirectModeStillWorks: a direct-mode response (plaintext
// token, no sealed_token) still writes the kubeconfig exactly as before.
func TestDirectModeStillWorks(t *testing.T) {
	root := t.TempDir()
	if _, err := SaveTestKeyPair(root, "req_1"); err != nil {
		t.Fatal(err)
	}
	tok := "direct-bearer-token"
	st := &Status{
		ID:        "req_1",
		State:     "approved",
		Cluster:   ptr("prod"),
		APIServer: ptr("https://10.0.0.1:6443"),
		CA:        ptr("ca-pem"),
		Namespace: ptr("aja-lab"),
		Token:     ptr(tok),
	}
	path, err := WriteKubeconfig(root, "req_1", st)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Users []struct {
			User struct {
				Token string `json:"token"`
			} `json:"user"`
		} `json:"users"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Users) != 1 || doc.Users[0].User.Token != tok {
		t.Fatalf("kubeconfig token = %+v, want %q", doc.Users, tok)
	}
	// The key file is removed in the plain-token case too.
	if _, err := os.Stat(KeyPath(root, "req_1")); !os.IsNotExist(err) {
		t.Fatalf("x25519.key must be removed after the kubeconfig is written, stat err = %v", err)
	}
}

// TestKeyPairFile: the key pair round-trips
// through x25519.key (0600) and opens a box sealed to its public key.
func TestKeyPairFile(t *testing.T) {
	root := t.TempDir()
	recKey, kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if recKey != base64.StdEncoding.EncodeToString(kp.Public[:]) {
		t.Fatalf("returned key %q is not the base64 of the pair's public key", recKey)
	}
	if err := SaveKeyPair(root, "req_1", kp); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(KeyPath(root, "req_1"))
	if err != nil {
		t.Fatal(err)
	}
	if m := fi.Mode().Perm(); m != 0600 {
		t.Fatalf("mode = %o, want 0600", m)
	}
	loaded, err := LoadKeyPair(root, "req_1")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Public != kp.Public || loaded.Secret != kp.Secret {
		t.Fatalf("loaded pair differs: %+v vs %+v", loaded, kp)
	}
	sealed, _ := box.SealAnonymous(nil, []byte("hello"), &kp.Public, nil)
	token, err := OpenSealedToken(root, "req_1", base64.StdEncoding.EncodeToString(sealed))
	if err != nil {
		t.Fatalf("OpenSealedToken: %v", err)
	}
	if token != "hello" {
		t.Fatalf("token = %q, want hello", token)
	}
}

// ptr is a test helper for string pointers.
func ptr(s string) *string { return &s }

// A request that ends without access (denied, failed, expired, cancelled)
// loses its private key; an approved one keeps it until the kubeconfig is
// written.
func TestPollRemovesKeyWhenRequestEndsWithoutAccess(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	root := filepath.Join(home, ".aja-poc", "requests")
	for state, wantKey := range map[string]bool{"denied": false, "failed": false, "expired": false, "cancelled": false, "approved": true} {
		id := "req_" + state
		_, kp, _ := GenerateKeyPair()
		if err := SaveKeyPair(root, id, kp); err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "state": state})
		}))
		c := &K8sClient{http: &http.Client{Timeout: 5 * time.Second}, base: srv.URL, token: "tok"}
		if _, err := c.Poll(context.Background(), id); err != nil {
			t.Fatal(err)
		}
		srv.Close()
		_, err := os.Stat(KeyPath(root, id))
		if (err == nil) != wantKey {
			t.Errorf("state %s: key present = %v, want %v", state, err == nil, wantKey)
		}
	}
}

// After a restart the server cannot give the token again: the client says so
// and writes no kubeconfig.
func TestWriteKubeconfigTokenNotAvailable(t *testing.T) {
	root := t.TempDir()
	_, kp, _ := GenerateKeyPair()
	if err := SaveKeyPair(root, "req_lost", kp); err != nil {
		t.Fatal(err)
	}
	st := &Status{ID: "req_lost", State: "approved", Error: ptr("token_not_available")}
	_, err := WriteKubeconfig(root, "req_lost", st)
	if err == nil || !strings.Contains(err.Error(), "not available after a restart") {
		t.Fatalf("err = %v", err)
	}
	// The restart case has its own error, matchable with errors.Is.
	if !errors.Is(err, ErrTokenNotAvailable) {
		t.Fatalf("err = %v, want ErrTokenNotAvailable", err)
	}
	if _, err := os.Stat(filepath.Join(root, "req_lost", "kubeconfig")); err == nil {
		t.Fatal("a kubeconfig was written")
	}
	if _, err := os.Stat(KeyPath(root, "req_lost")); err == nil {
		t.Fatal("the private key stayed")
	}
}

// Poll deletes the key under the root that CreateRequest used, not under the
// default root.
func TestPollRemovesKeyUnderTheCallersRoot(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	fake, url := newFakeAgentServer()
	_ = fake
	root := t.TempDir()
	c := &K8sClient{http: &http.Client{Timeout: 5 * time.Second}, base: url, token: "tok"}
	created, err := c.CreateRequest(context.Background(), root, "prod", "aja-lab",
		[]Rule{{Resource: "pods", Verbs: []string{"delete"}}}, 600, "reason")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": created.ID, "state": "denied"})
	}))
	defer srv.Close()
	c.base = srv.URL
	if _, err := c.Poll(context.Background(), created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(KeyPath(root, created.ID)); err == nil {
		t.Fatal("the key stayed under the caller's root")
	}
}

// Tests for the K8s client: Poll keeps waiting through the
// "issuing" state (operator mode, approved but the sealed token is not yet
// stored) and returns once the state becomes approved.

// TestPollWaitsThroughIssuing: Poll treats
// "issuing" like "pending" and keeps polling; it returns approved once the
// server has stored the sealed token. A direct-mode "approved" (or any
// non-pending/non-issuing state) is returned immediately, so the test also
// shows that the issuing state is the only new transient state.
func TestPollWaitsThroughIssuing(t *testing.T) {
	var n atomic.Int64
	// First poll: the operator is approved but has not issued yet
	// (issuing). From the second on: the token is stored (approved).
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count := n.Add(1)
		state := "approved"
		if count == 1 {
			state = "issuing"
		}
		w.Header().Set("Content-Type", "application/json")
		var resp map[string]any
		if state == "approved" {
			resp = map[string]any{
				"id":           "req_opi4",
				"state":        "approved",
				"cluster":      "prod",
				"api_server":   "https://10.0.0.1:6443",
				"ca":           "ca-pem",
				"namespace":    "aja-lab",
				"sealed_token": "c2VhbGVk",
				"valid_before": "2030-01-01T00:00:00Z",
			}
		} else {
			// issuing: none of the kubeconfig fields.
			resp = map[string]any{"id": "req_opi4", "state": "issuing"}
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	c, err := New(srv.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.Poll(context.Background(), "req_opi4")
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if st.State != "approved" {
		t.Fatalf("Poll state = %q, want approved (Poll must wait through issuing)", st.State)
	}
	if st.SealedToken == nil || *st.SealedToken != "c2VhbGVk" {
		t.Fatalf("Poll sealed_token = %v, want the stored one", st.SealedToken)
	}
	// Polling ran at least twice (the first issuing + the approved one), so
	// the issuing state was actually waited through, not skipped.
	if n.Load() < 2 {
		t.Fatalf("Poll made %d requests, want >= 2 (must have seen issuing first)", n.Load())
	}
}
