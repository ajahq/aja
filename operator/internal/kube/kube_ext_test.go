package kube

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// writeCA writes the TLS server's self-signed certificate as PEM to dir/ca.crt.
func writeCA(t *testing.T, dir string, cert *x509.Certificate) {
	t.Helper()
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
}

// newTestEnv returns a Conn to a TLS httptest server running handler, with
// the token "tok-1".
func newTestEnv(t *testing.T, handler http.Handler) *Conn {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	return testConn(t, srv)
}

// testConn returns a Conn to srv (started with TLS), with the token "tok-1".
func testConn(t *testing.T, srv *httptest.Server) *Conn {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return &Conn{apiServer: srv.URL, caPool: pool, tokenFile: tokenFile(t)}
}

// TestInCluster: URL from env, CA from ca.crt in dir, token re-read on every call.
func TestInCluster(t *testing.T) {
	var gotAuths []string
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		gotAuths = append(gotAuths, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_, _ = io.WriteString(w, `{"items":[]}`)
		case http.MethodPatch:
			_, _ = io.WriteString(w, `{}`)
		}
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	writeCA(t, dir, srv.Certificate())
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte("tok-1"), 0o600); err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", host)
	t.Setenv("KUBERNETES_SERVICE_PORT", port)
	t.Cleanup(func() {
		os.Unsetenv("KUBERNETES_SERVICE_HOST")
		os.Unsetenv("KUBERNETES_SERVICE_PORT")
	})

	conn, err := InCluster(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := conn.ListAccessGrants(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("items %d", len(got))
	}

	// Token rotates: change the file, next call must use it.
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte("tok-2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := conn.PatchAccessGrantStatus(context.Background(), "g1", AccessGrantStatus{Phase: "Rejected"}); err != nil {
		t.Fatal(err)
	}
	if len(gotAuths) != 2 || gotAuths[0] != "Bearer tok-1" || gotAuths[1] != "Bearer tok-2" {
		t.Fatalf("auths %v", gotAuths)
	}
}

// TestInClusterMissing: missing ca.crt fails.
func TestInClusterMissing(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "127.0.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "6443")
	t.Cleanup(func() {
		os.Unsetenv("KUBERNETES_SERVICE_HOST")
		os.Unsetenv("KUBERNETES_SERVICE_PORT")
	})
	if _, err := InCluster(t.TempDir()); err == nil {
		t.Fatal("expected an error for a missing ca.crt")
	}
}

// TestListAccessGrantsRequest: GET on the cluster-scoped path.
func TestListAccessGrantsRequest(t *testing.T) {
	var gotMethod, gotPath string
	c := newTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"items":[{"metadata":{"name":"req-ab12","uid":"u1"},"spec":{"grant":"Zw=="},"status":{"phase":"Issued"}}]}`)
	}))
	grants, err := c.ListAccessGrants(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodGet || gotPath != "/apis/aja.dev/v1alpha1/accessgrants" {
		t.Fatalf("request %s %s", gotMethod, gotPath)
	}
	if len(grants) != 1 || grants[0].Metadata.Name != "req-ab12" || grants[0].Metadata.UID != "u1" || grants[0].Status.Phase != "Issued" {
		t.Fatalf("unexpected grants %v", grants)
	}
}

// TestPatchAccessGrantStatusRequest: JSON merge patch to the status
// subresource, with the body wrapped as {"status": {...}} (the status is a
// subresource; a bare status object would be merged into the top level and
// change nothing).
func TestPatchAccessGrantStatusRequest(t *testing.T) {
	var gotMethod, gotPath, gotCT, gotAuth string
	var gotBody map[string]any
	c := newTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotCT = r.Header.Get("Content-Type")
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &gotBody); err != nil {
			t.Errorf("body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	}))
	empty := ""
	err := c.PatchAccessGrantStatus(context.Background(), "req-ab12", AccessGrantStatus{
		Phase:       "Expired",
		SealedToken: &empty,
	})
	if err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodPatch || gotPath != "/apis/aja.dev/v1alpha1/accessgrants/req-ab12/status" {
		t.Fatalf("request %s %s", gotMethod, gotPath)
	}
	if gotCT != "application/merge-patch+json" {
		t.Fatalf("content type %q", gotCT)
	}
	if gotAuth != "Bearer tok-1" {
		t.Fatalf("auth %q", gotAuth)
	}
	// The body is exactly {"status": {...}}: nothing at the top level but
	// "status".
	if len(gotBody) != 1 {
		t.Fatalf("body = %v, want exactly one top-level key", gotBody)
	}
	st, ok := gotBody["status"].(map[string]any)
	if !ok {
		t.Fatalf("body has no status object: %v", gotBody)
	}
	if st["phase"] != "Expired" {
		t.Fatalf("status %v", st)
	}
	if sealed, ok := st["sealedToken"].(string); !ok || sealed != "" {
		t.Fatalf("sealedToken not an explicit empty string: %v", st["sealedToken"])
	}
	for _, f := range []string{"reason", "grantDigest", "namespace", "serviceAccount", "issuedAt", "expiresAt"} {
		if _, ok := st[f]; ok {
			t.Fatalf("status should omit %q: %v", f, st)
		}
	}
}

// TestOwnerReferenceMarshal: ownerReferences and uid marshal correctly.
func TestOwnerReferenceMarshal(t *testing.T) {
	ctrl := true
	om := ObjectMeta{
		Name: "aja-ab12",
		UID:  "uid-1",
		OwnerReferences: []OwnerReference{
			{APIVersion: "aja.dev/v1alpha1", Kind: "AccessGrant", Name: "req-ab12", UID: "u1", Controller: &ctrl},
		},
	}
	raw, err := json.Marshal(om)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m["uid"] != "uid-1" {
		t.Fatalf("uid %v", m["uid"])
	}
	ors, ok := m["ownerReferences"].([]any)
	if !ok || len(ors) != 1 {
		t.Fatalf("ownerReferences %v", m["ownerReferences"])
	}
	or, _ := ors[0].(map[string]any)
	if or["apiVersion"] != "aja.dev/v1alpha1" || or["kind"] != "AccessGrant" ||
		or["name"] != "req-ab12" || or["uid"] != "u1" || or["controller"] != true {
		t.Fatalf("ownerReference %v", or)
	}

	// No owner references or UID: both fields are absent.
	raw, err = json.Marshal(ObjectMeta{Name: "x"})
	if err != nil {
		t.Fatal(err)
	}
	var m2 map[string]any
	if err := json.Unmarshal(raw, &m2); err != nil {
		t.Fatal(err)
	}
	if _, ok := m2["ownerReferences"]; ok {
		t.Fatalf("ownerReferences should be omitted: %s", raw)
	}
	if _, ok := m2["uid"]; ok {
		t.Fatalf("uid should be omitted: %s", raw)
	}
}

// TestConnMethods: thin Conn methods use the connection URL, CA pool and token.
func TestConnMethods(t *testing.T) {
	var auths []string
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		auths = append(auths, r.Header.Get("Authorization"))
		switch {
		case r.Method == http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"items":[{"metadata":{"name":"n"}}]}`)
		case r.Method == http.MethodPatch:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodPost:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600},"status":{"token":"tok","expirationTimestamp":"2030-01-01T00:00:00Z"}}`)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	writeCA(t, dir, srv.Certificate())
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte("tok-1"), 0o600); err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", host)
	t.Setenv("KUBERNETES_SERVICE_PORT", port)
	t.Cleanup(func() {
		os.Unsetenv("KUBERNETES_SERVICE_HOST")
		os.Unsetenv("KUBERNETES_SERVICE_PORT")
	})

	conn, err := InCluster(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := conn.CreateServiceAccount(ctx, &ServiceAccount{Metadata: ObjectMeta{Namespace: "aja-identities", Name: "aja-x"}}); err != nil {
		t.Fatal(err)
	}
	if err := conn.DeleteServiceAccount(ctx, "aja-identities", "aja-x", ""); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte("tok-2"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := conn.CreateToken(ctx, "aja-identities", "aja-x", 600)
	if err != nil {
		t.Fatal(err)
	}
	if st.Token != "tok" {
		t.Fatalf("token %q", st.Token)
	}
	if err := conn.PatchAccessGrantStatus(ctx, "req-ab12", AccessGrantStatus{Phase: "Rejected"}); err != nil {
		t.Fatal(err)
	}
	if len(auths) != 4 || auths[0] != "Bearer tok-1" || auths[1] != "Bearer tok-1" ||
		auths[2] != "Bearer tok-2" || auths[3] != "Bearer tok-2" {
		t.Fatalf("auths %v", auths)
	}
}

// TestCallDefaultContentType: a call that is not a PATCH sends application/json.
func TestCallDefaultContentType(t *testing.T) {
	var gotCT string
	c := newTestEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	}))
	if err := c.call(context.Background(), http.MethodPost, "/x", map[string]any{"a": 1}, nil); err != nil {
		t.Fatal(err)
	}
	if gotCT != "application/json" {
		t.Fatalf("content type %q", gotCT)
	}
}
