package k8s

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestCreateTokenBody: the request body must carry only apiVersion, kind and spec. A real API
// server rejects an empty status.expirationTimestamp with 400, which broke the first e2e run.
func TestCreateTokenBody(t *testing.T) {
	var got map[string]any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &got); err != nil {
			t.Errorf("body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"expirationSeconds":600},"status":{"token":"tok","expirationTimestamp":"2030-01-01T00:00:00Z"}}`)
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	st, err := CreateToken(context.Background(), srv.URL, NewTransport(pool), "issuer", "aja-identities", "aja-x", 600)
	if err != nil {
		t.Fatal(err)
	}
	if st.Token != "tok" {
		t.Fatalf("token %q", st.Token)
	}
	if _, ok := got["status"]; ok {
		t.Fatalf("request body has a status field: %v", got)
	}
	spec, _ := got["spec"].(map[string]any)
	if spec["expirationSeconds"] != float64(600) || len(got) != 3 {
		t.Fatalf("unexpected body %v", got)
	}
}
