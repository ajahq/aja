package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// The real client IP behind trusted proxies: when the server runs
// behind a proxy (Caddy, ingress-nginx), the peer address is the proxy's
// and every person of the team shares it. The server then believes the
// X-Forwarded-For header of the trusted proxies only, and the per-IP
// limits are per person again.
//
// The tests drive the enrollment endpoint (the audit log carries the IP
// the server recorded) and the sign-in start (the rate limit is per
// client IP).

// clientIPServer starts a server that trusts the given proxies (nil: no proxy
// at all, the default).
func clientIPServer(t *testing.T, trustedProxies []string) *testEnv {
	t.Helper()
	return setupServerInDir(t, t.TempDir(), func(cfg map[string]any) {
		if trustedProxies != nil {
			cfg["trusted_proxies"] = trustedProxies
		}
	})
}

// clientIPOIDCServer starts a server with the OIDC block configured against
// the fake provider, trusting the given proxies.
func clientIPOIDCServer(t *testing.T, prov *fakeProvider, trustedProxies []string) *oidcEnv {
	t.Helper()
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "oidc-secret")
	if err := os.WriteFile(secretFile, []byte(oidcTestSecret), 0600); err != nil {
		t.Fatal(err)
	}
	env := setupServerInDir(t, dir, func(cfg map[string]any) {
		cfg["oidc"] = map[string]any{
			"issuer":             prov.issuer(),
			"client_id":          oidcTestClientID,
			"client_secret_file": secretFile,
			"subjects":           map[string]string{oidcTestSubject: oidcTestPerson},
		}
		if trustedProxies != nil {
			cfg["trusted_proxies"] = trustedProxies
		}
	})
	// The fake provider serves HTTPS with its own certificate: the client
	// that trusts it is the one the server uses for the provider's calls.
	env.srv.SetOIDCClient(prov.srv.Client())
	return &oidcEnv{env: env, h: env.srv.Routes(), prov: prov}
}

// clientIPEnroll posts an enrollment request as the given peer (the remote
// address of the request) with the given X-Forwarded-For header lines, and
// returns the IP the server recorded for it.
func clientIPEnroll(t *testing.T, env *testEnv, name, remoteAddr string, xff ...string) string {
	t.Helper()
	raw, err := json.Marshal(enrollBody(name, "net1-token-"+name))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/agents/enroll", bytes.NewReader(raw))
	req.RemoteAddr = remoteAddr
	for _, line := range xff {
		req.Header.Add("X-Forwarded-For", line)
	}
	rec := httptest.NewRecorder()
	env.srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("enroll %q: status %d, want 202 (%s)", name, rec.Code, rec.Body.String())
	}
	return clientIPAuditIP(t, env.auditFile)
}

// clientIPAuditIP returns the IP the server recorded in the audit log for the
// last enrollment request.
func clientIPAuditIP(t *testing.T, auditFile string) string {
	t.Helper()
	lines := auditLines(t, auditFile)
	for i := len(lines) - 1; i >= 0; i-- {
		var ev struct {
			Event string `json:"event"`
			IP    string `json:"ip"`
		}
		if err := json.Unmarshal([]byte(lines[i]), &ev); err != nil {
			t.Fatalf("audit line %q: %v", lines[i], err)
		}
		if ev.Event == "agent_enroll_requested" {
			return ev.IP
		}
	}
	t.Fatal("no agent_enroll_requested event in the audit log")
	return ""
}

// clientIPStartOIDC performs a sign-in start as the given peer with the given
// X-Forwarded-For header and returns the response.
func clientIPStartOIDC(t *testing.T, h http.Handler, remoteAddr, xff string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("GET", "/signin/oidc", nil)
	req.RemoteAddr = remoteAddr
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// TestClientIPNoTrustedProxiesIgnoresXFF: without trusted_proxies the server
// believes no proxy at all: the X-Forwarded-For header changes nothing and
// the peer is the client, exactly as before.
func TestClientIPNoTrustedProxiesIgnoresXFF(t *testing.T) {
	t.Parallel()
	env := clientIPServer(t, nil)

	got := clientIPEnroll(t, env, "n1-a", "10.0.0.5:4321", "1.2.3.4")
	if got != "10.0.0.5" {
		t.Errorf("IP = %q, want the peer %q", got, "10.0.0.5")
	}
	got = clientIPEnroll(t, env, "n1-b", "10.0.0.6:4321", "6.6.6.6, 1.2.3.4")
	if got != "10.0.0.6" {
		t.Errorf("IP = %q, want the peer %q", got, "10.0.0.6")
	}
}

// TestClientIPTrustedPeerUsesTheForwardedFor: the peer is a trusted proxy: the
// header is walked from right to left, the trusted addresses are skipped
// and the first address that is not a trusted proxy is the client's.
func TestClientIPTrustedPeerUsesTheForwardedFor(t *testing.T) {
	t.Parallel()
	env := clientIPServer(t, []string{"10.0.0.0/8"})

	got := clientIPEnroll(t, env, "n1-c", "10.0.0.5:4321", "1.2.3.4, 10.0.0.5")
	if got != "1.2.3.4" {
		t.Errorf("IP = %q, want %q", got, "1.2.3.4")
	}
}

// TestClientIPUntrustedPeerIgnoresXFF: the peer is not a trusted proxy: it is
// the client, and its header is never believed (a client could write any
// address in it).
func TestClientIPUntrustedPeerIgnoresXFF(t *testing.T) {
	t.Parallel()
	env := clientIPServer(t, []string{"10.0.0.0/8"})

	got := clientIPEnroll(t, env, "n1-d", "203.0.113.9:4321", "1.2.3.4")
	if got != "203.0.113.9" {
		t.Errorf("IP = %q, want the peer %q", got, "203.0.113.9")
	}
}

// TestClientIPSpoofedLeftmostEntryCannotWin: the client prepends its own
// address to the header: the leftmost entry is never believed, because it
// may be the client's own lie.
func TestClientIPSpoofedLeftmostEntryCannotWin(t *testing.T) {
	t.Parallel()
	env := clientIPServer(t, []string{"10.0.0.0/8"})

	got := clientIPEnroll(t, env, "n1-e", "10.0.0.5:4321", "6.6.6.6, 1.2.3.4")
	if got != "1.2.3.4" {
		t.Errorf("IP = %q, want %q", got, "1.2.3.4")
	}
}

// TestClientIPGarbageEntriesAreSkipped: an entry that is not an IP is skipped,
// and a header with nothing usable in it leaves the peer as the client.
func TestClientIPGarbageEntriesAreSkipped(t *testing.T) {
	t.Parallel()
	env := clientIPServer(t, []string{"10.0.0.0/8"})

	got := clientIPEnroll(t, env, "n1-f", "10.0.0.5:4321", "not-an-ip, 1.2.3.4")
	if got != "1.2.3.4" {
		t.Errorf("IP = %q, want %q", got, "1.2.3.4")
	}
	got = clientIPEnroll(t, env, "n1-g", "10.0.0.6:4321", "garbage")
	if got != "10.0.0.6" {
		t.Errorf("IP = %q, want the peer %q", got, "10.0.0.6")
	}
}

// TestClientIPOnlyTrustedEntriesFallBackToThePeer: when every address of the
// header is a trusted proxy, there is no client address in it: the peer is
// the client.
func TestClientIPOnlyTrustedEntriesFallBackToThePeer(t *testing.T) {
	t.Parallel()
	env := clientIPServer(t, []string{"10.0.0.0/8"})

	got := clientIPEnroll(t, env, "n1-k", "10.0.0.5:4321", "10.0.0.9, 10.0.0.5")
	if got != "10.0.0.5" {
		t.Errorf("IP = %q, want the peer %q", got, "10.0.0.5")
	}
}

// TestClientIPSeveralForwardedForLines: the header may come in several lines:
// they are joined, in order, and the walk starts at the right end.
func TestClientIPSeveralForwardedForLines(t *testing.T) {
	t.Parallel()
	env := clientIPServer(t, []string{"10.0.0.0/8"})

	// The client wrote the first line, the proxy appended the second one.
	got := clientIPEnroll(t, env, "n1-h", "10.0.0.5:4321", "6.6.6.6", "1.2.3.4")
	if got != "1.2.3.4" {
		t.Errorf("IP = %q, want %q", got, "1.2.3.4")
	}
}

// TestClientIPIPv6: an IPv6 client behind an IPv6 proxy is found the same way,
// and a single IPv6 address is a trusted proxy too.
func TestClientIPIPv6(t *testing.T) {
	t.Parallel()
	env := clientIPServer(t, []string{"2001:db8:1::/48"})

	got := clientIPEnroll(t, env, "n1-i", "[2001:db8:1::5]:4321", "2001:db8:2::9, 2001:db8:1::5")
	if got != "2001:db8:2::9" {
		t.Errorf("IP = %q, want %q", got, "2001:db8:2::9")
	}

	env2 := clientIPServer(t, []string{"2001:db8:1::5"})
	got = clientIPEnroll(t, env2, "n1-j", "[2001:db8:1::5]:4321", "2001:db8:2::9")
	if got != "2001:db8:2::9" {
		t.Errorf("IP = %q, want %q", got, "2001:db8:2::9")
	}
}

// TestClientIPOIDCStartRateLimitPerClientBehindTheProxy: two people behind the
// same trusted proxy have their own sign-in bucket: the limit of one does
// not refuse the other.
func TestClientIPOIDCStartRateLimitPerClientBehindTheProxy(t *testing.T) {
	t.Parallel()
	prov := newFakeProvider(t)
	env := clientIPOIDCServer(t, prov, []string{"10.0.0.0/8"})

	// The first person makes the ten starts the limit allows.
	for i := 0; i < 10; i++ {
		rec := clientIPStartOIDC(t, env.h, "10.0.0.5:4321", "203.0.113.1")
		if rec.Code != http.StatusFound {
			t.Fatalf("start %d: status %d, want 302 (%s)", i, rec.Code, rec.Body.String())
		}
	}
	// The eleventh start of the same person is refused.
	rec := clientIPStartOIDC(t, env.h, "10.0.0.5:4321", "203.0.113.1")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("11th start: status %d, want 429 (%s)", rec.Code, rec.Body.String())
	}
	if code := rec.Header().Get("X-Aja-Error"); code != "rate_limited" {
		t.Errorf("11th start: error code = %q, want %q", code, "rate_limited")
	}
	// The second person behind the same proxy has a bucket of her own.
	rec = clientIPStartOIDC(t, env.h, "10.0.0.5:4321", "203.0.113.2")
	if rec.Code != http.StatusFound {
		t.Fatalf("start of the second client: status %d, want 302 (%s)", rec.Code, rec.Body.String())
	}
}
