package k8s

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// countingServer starts a TLS server that answers 200 and counts the
// connections it accepts, and returns it with a transport for its CA.
func countingServer(t *testing.T) (*httptest.Server, *atomic.Int32, *http.Transport) {
	t.Helper()
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	// Its own certificate, so each server has a CA of its own (httptest's
	// default certificate is the same for every server).
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tr := NewTransport(pool)
	t.Cleanup(tr.CloseIdleConnections)
	return srv, &conns, tr
}

// Repeated calls to one cluster reuse a connection: one TLS handshake, not
// one per call.
func TestRepeatedCallsReuseOneConnection(t *testing.T) {
	srv, conns, tr := countingServer(t)
	for i := 0; i < 6; i++ {
		if err := DeleteRole(context.Background(), srv.URL, tr, "tok", "ns", "r"); err != nil {
			t.Fatal(err)
		}
	}
	if n := conns.Load(); n != 1 {
		t.Fatalf("%d connections for 6 sequential calls, want 1", n)
	}
}

// A transport carries the CA of its own cluster: two clusters with different
// CAs have different transports, a transport never trusts the other
// cluster's CA, and the connections of one are never used for the other.
func TestTransportsOfTwoClustersAreNotShared(t *testing.T) {
	srvA, connsA, trA := countingServer(t)
	srvB, connsB, trB := countingServer(t)
	if trA == trB {
		t.Fatal("two clusters share a transport")
	}
	ctx := context.Background()
	if err := DeleteRole(ctx, srvA.URL, trA, "tok", "ns", "r"); err != nil {
		t.Fatal(err)
	}
	if err := DeleteRole(ctx, srvB.URL, trB, "tok", "ns", "r"); err != nil {
		t.Fatal(err)
	}
	// Each cluster's transport refuses the other cluster's certificate.
	if err := DeleteRole(ctx, srvB.URL, trA, "tok", "ns", "r"); err == nil {
		t.Fatal("the transport of cluster A accepted the certificate of cluster B")
	}
	if err := DeleteRole(ctx, srvA.URL, trB, "tok", "ns", "r"); err == nil {
		t.Fatal("the transport of cluster B accepted the certificate of cluster A")
	}
	if connsA.Load() < 1 || connsB.Load() < 1 {
		t.Fatalf("connections: A=%d B=%d", connsA.Load(), connsB.Load())
	}
}

// The bearer token is a per-request header: two calls on one transport with
// different tokens each carry their own.
func TestSharedTransportKeepsTheTokenPerRequest(t *testing.T) {
	var seen []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("Authorization"))
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tr := NewTransport(pool)
	defer tr.CloseIdleConnections()
	_ = DeleteRole(context.Background(), srv.URL, tr, "one", "ns", "r")
	_ = DeleteRole(context.Background(), srv.URL, tr, "two", "ns", "r")
	if len(seen) != 2 || seen[0] != "Bearer one" || seen[1] != "Bearer two" {
		t.Fatalf("authorization headers = %v", seen)
	}
}

// selfSigned returns a fresh self-signed certificate for 127.0.0.1.
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
