package mcp_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/server"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/ssh"
)

// Tests for the MCP tool: the agent always posts an X25519
// recipient_key with an aja_k8s_request (the server decides what to do
// with it), and aja_k8s_wait on an operator-mode cluster decrypts the
// sealed_token with the stored key pair (cannot_open_sealed_token on
// failure, no kubeconfig) and deletes x25519.key afterwards. The operator
// is simulated by the fake cluster API: it seals the issued token to the
// recipient_key the agent posted (read back from the AccessGrant spec).

// setupK8sMCPEnvWithMode builds the MCP server, the fake cluster API in the
// given mode ("direct" or "operator") and a signed-in approver.
func setupK8sMCPEnvWithMode(t *testing.T, mode string) *k8sMCPEnv {
	t.Helper()
	dir := t.TempDir()

	fake := newFakeK8sAPI()
	https := httptest.NewTLSServer(http.HandlerFunc(fake.handler))
	t.Cleanup(https.Close)
	caPath := filepath.Join(dir, "cluster-ca.crt")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: https.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "secrets", "targets", "issuer-token") // a token is a file of the targets directory
	_ = os.MkdirAll(filepath.Dir(tokenFile), 0700)
	if err := os.WriteFile(tokenFile, []byte("issuer-token-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}

	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeOpenSSHKey(caPriv, filepath.Join(dir, "ca_ed25519")); err != nil {
		t.Fatal(err)
	}
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromSigner(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	hostKeyLine := string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))

	token := "mcp-k8s-agent-token"
	cfg := map[string]any{
		"listen":        "127.0.0.1:0",
		"public_url":    "https://aja.example.com",
		"rp_id":         testRPID,
		"ca_key_file":   filepath.Join(dir, "ca_ed25519"),
		"passkeys_file": filepath.Join(dir, "passkeys.json"),
		"audit_file":    filepath.Join(dir, "audit.jsonl"),
		"state_file":    filepath.Join(dir, "state.json"),
		"agents": map[string]any{
			"assistant": map[string]any{"token_sha256": sha256Hex(token)},
		},
		"hosts": map[string]any{
			"web1": map[string]any{
				"address":   "192.0.2.10:22",
				"host_keys": []string{hostKeyLine},
				"logins":    []string{"deploy"},
			},
		},
		"clusters": map[string]any{
			k8sCluster: map[string]any{
				"api_server":         https.URL,
				"ca_file":            caPath,
				"token_file":         tokenFile,
				"identity_namespace": k8sIdentityNS,
				"mode":               mode,
				"namespaces": map[string]any{
					k8sTargetNS: map[string]any{
						"resources": map[string]any{
							"pods": []string{"get", "list", "delete", "watch", "patch"},
						},
					},
				},
			},
		},
		"policy": map[string]any{
			"max_ttl_seconds":         3600,
			"approval_window_seconds": 600,
			"k8s_max_ttl_seconds":     3600,
		},
	}
	addMCPConfig(t, cfg, dir, k8sCluster, k8sTargetNS)
	cfgRaw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "poc.json")
	if err := os.WriteFile(cfgPath, cfgRaw, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.New(c)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve(ln) }()
	// Stop everything the test started before the temp dir is removed.
	// Cleanups run last-in, first-out, so this (registered here, after the
	// t.TempDir() above) runs before the temp dir is taken away.
	//
	// s.Stop() closes the server's done channel, stopping the periodic K8s
	// cleanup goroutine (sweepOperatorGrants), which otherwise keeps
	// writing state.json / audit.jsonl into the temp dir while the poller
	// catches up after the test body returns.
	//
	// ln.Close() makes Serve return; the test client never leaves an
	// open request (all responses are read to completion), so this also
	// guarantees no request handler is still running.
	t.Cleanup(func() {
		s.Stop()
		ln.Close()
	})

	base := "http://" + ln.Addr().String()
	httpc := &http.Client{Timeout: 10 * time.Second}

	spki, priv, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	credID := "k8s-cred-opi"
	if err := registerPasskey(httpc, base, "https://aja.example.com", s.RegistrationToken(), credID, priv); err != nil {
		t.Fatal(err)
	}

	env := &k8sMCPEnv{
		base:   base,
		token:  token,
		fake:   fake,
		h:      s.Routes(),
		srv:    s,
		reg:    spki,
		priv:   priv,
		credID: credID,
	}
	return env
}

// mcpGrantRecipientKey decodes the AccessGrant create body (spec.grant is
// base64 of the stored v3 grant document, which carries the
// recipient_key the agent posted).
func mcpGrantRecipientKey(t *testing.T, body map[string]any) []byte {
	t.Helper()
	spec, _ := body["spec"].(map[string]any)
	if spec == nil {
		t.Fatalf("AccessGrant body has no spec: %v", body)
	}
	grantB64, _ := spec["grant"].(string)
	grantRaw, err := base64.StdEncoding.DecodeString(grantB64)
	if err != nil {
		t.Fatalf("spec.grant is not base64: %v", err)
	}
	var g struct {
		RecipientKey string `json:"recipient_key"`
	}
	if err := json.Unmarshal(grantRaw, &g); err != nil {
		t.Fatal(err)
	}
	pub, err := base64.StdEncoding.DecodeString(g.RecipientKey)
	if err != nil || len(pub) != 32 {
		t.Fatalf("grant recipient_key %q is not 32 bytes: %v", g.RecipientKey, err)
	}
	return pub
}

// TestMCPK8sKeyFileStored (MCP side):
// after an aja_k8s_request, the private key is stored under
// ~/.aja-poc/requests/<id>/x25519.key with mode 0600. The key file is
// 64 bytes: 32-byte secret + 32-byte public. The round trip test
// (TestMCPK8sSealedTokenRoundTrip) verifies that the public key was sent
// as recipient_key (the operator seals to it and the agent decrypts).
func TestMCPK8sKeyFileStored(t *testing.T) {
	env := setupK8sMCPEnvWithMode(t, "direct")
	sess, home := newK8sMCPSession(t, env)

	id := sess.requestK8s()
	env.decide(t, id, "deny") // keep the test short; only the create matters

	// The private key is stored in the request's directory as x25519.key
	// with mode 0600.
	keyFile := filepath.Join(home, ".aja-poc", "requests", id, "x25519.key")
	fi, err := os.Stat(keyFile)
	if err != nil {
		t.Fatalf("x25519.key missing after request creation: %v", err)
	}
	if m := fi.Mode().Perm(); m != 0600 {
		t.Fatalf("x25519.key mode = %o, want 0600", m)
	}
	buf, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(buf) != 64 {
		t.Fatalf("x25519.key = %d bytes, want 64 (32-byte secret + 32-byte public)", len(buf))
	}
}

// TestMCPK8sSealedTokenRoundTrip (MCP
// side) end to end: on an operator-mode cluster the fake operator seals the
// issued token to the recipient_key the agent posted, aja_k8s_wait opens
// the sealed_token with the stored key pair and writes the kubeconfig with
// the decrypted token; the key file is removed afterwards.
func TestMCPK8sSealedTokenRoundTrip(t *testing.T) {
	env := setupK8sMCPEnvWithMode(t, "operator")
	sess, home := newK8sMCPSession(t, env)

	id := sess.requestK8s()
	env.decide(t, id, "approve")

	// The operator seals the issued token to the key the agent posted (it
	// is carried in the AccessGrant spec).
	body := env.fake.bodyAt("/apis/aja.dev/v1alpha1/accessgrants/")
	if body == nil {
		t.Fatalf("no recorded AccessGrant create call; calls: %v", env.fake.callList())
	}
	pub := mcpGrantRecipientKey(t, body)
	var p [32]byte
	copy(p[:], pub)
	sealed, _ := box.SealAnonymous(nil, []byte("k8s-bearer-secret"), &p, nil)
	env.fake.agStatus = mcpAccessGrantStatus("Issued", base64.StdEncoding.EncodeToString(sealed))

	env.srv.SetK8sCleanupInterval(10 * time.Millisecond)
	env.srv.StartK8sCleanup()
	t.Cleanup(func() { env.srv.Stop() })
	// Give the sweep time to pick up the AccessGrant status.
	time.Sleep(100 * time.Millisecond)

	res := sess.callTool("aja_k8s_wait", map[string]any{"id": id, "timeout_seconds": 10, "cluster": k8sCluster})
	assertNoToken(t, res)
	text := resultText(t, res)
	if !strings.Contains(text, "state: approved") {
		t.Fatalf("wait result not approved: %q", text)
	}
	var kcPath string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "KUBECONFIG=") {
			kcPath = strings.TrimPrefix(line, "KUBECONFIG=")
		}
	}
	if kcPath == "" {
		t.Fatalf("no KUBECONFIG path in %q", text)
	}
	raw, err := os.ReadFile(kcPath)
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
	if len(doc.Users) != 1 || doc.Users[0].User.Token != "k8s-bearer-secret" {
		t.Fatalf("kubeconfig token = %+v, want the decrypted token", doc.Users)
	}
	if strings.Contains(string(raw), base64.StdEncoding.EncodeToString(sealed)) {
		t.Fatalf("kubeconfig contains the sealed token")
	}
	// The key file is removed once the kubeconfig is written.
	if _, err := os.Stat(filepath.Join(home, ".aja-poc", "requests", id, "x25519.key")); !os.IsNotExist(err) {
		t.Fatalf("x25519.key must be removed after the kubeconfig is written, stat err = %v", err)
	}
}

// TestMCPK8sSealedTokenWrongKey (MCP side): when
// the sealed token cannot be opened with the stored key pair the result is
// the error cannot_open_sealed_token and no kubeconfig is written.
func TestMCPK8sSealedTokenWrongKey(t *testing.T) {
	env := setupK8sMCPEnvWithMode(t, "operator")
	sess, home := newK8sMCPSession(t, env)

	id := sess.requestK8s()
	env.decide(t, id, "approve")

	// The operator seals the token to a key the agent does not have.
	_, otherPublic, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sealed, _ := box.SealAnonymous(nil, []byte("k8s-bearer-secret"), otherPublic, nil)
	env.fake.agStatus = mcpAccessGrantStatus("Issued", base64.StdEncoding.EncodeToString(sealed))

	env.srv.SetK8sCleanupInterval(10 * time.Millisecond)
	env.srv.StartK8sCleanup()
	t.Cleanup(func() { env.srv.Stop() })
	// Give the sweep time to pick up the AccessGrant status.
	time.Sleep(100 * time.Millisecond)

	res := sess.callTool("aja_k8s_wait", map[string]any{"id": id, "timeout_seconds": 10, "cluster": k8sCluster})
	text := resultText(t, res)
	if !strings.Contains(text, "cannot_open_sealed_token") {
		t.Fatalf("wait result = %q, want it to contain cannot_open_sealed_token", text)
	}
	if strings.Contains(text, "state: approved") {
		t.Fatalf("wait result must not report approved: %q", text)
	}
	dir := filepath.Join(home, ".aja-poc", "requests", id)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("request dir: %v", err)
	}
	for _, e := range entries {
		if e.Name() == "kubeconfig" {
			t.Fatalf("kubeconfig must not be written when the sealed token cannot be opened")
		}
	}
}

// Tests for the MCP tool: aja_k8s_wait answers "state: issuing" (with
// the retry hint) when the operator is approved but has not yet stored the
// sealed token, and it never writes the kubeconfig in that case.

// TestMCPK8sWaitIssuing (MCP side): on an
// operator-mode cluster where the operator has approved but not yet issued
// (no AccessGrant status), the wait times out while the request is in the
// "issuing" state and the tool answers "state: issuing" with the hint to
// call aja_k8s_wait again — like the pending answer. It never writes the
// kubeconfig (the state is not "approved").
func TestMCPK8sWaitIssuing(t *testing.T) {
	env := setupK8sMCPEnvWithMode(t, "operator")
	sess, home := newK8sMCPSession(t, env)

	id := sess.requestK8s()
	env.decide(t, id, "approve")

	// The operator has not issued: no AccessGrant status, so the sealed
	// token is never stored and the request stays "issuing". Do not start
	// the cleanup goroutine (nothing to sweep).
	res := sess.callTool("aja_k8s_wait", map[string]any{"id": id, "timeout_seconds": 2, "cluster": k8sCluster})
	assertNoToken(t, res)
	text := resultText(t, res)
	if !strings.Contains(text, "state: issuing") {
		t.Fatalf("wait result = %q, want it to contain 'state: issuing'", text)
	}
	if !strings.Contains(text, "call aja_k8s_wait again") {
		t.Fatalf("wait result = %q, want the retry hint", text)
	}
	if strings.Contains(text, "state: approved") {
		t.Fatalf("wait result must not report approved: %q", text)
	}
	if strings.Contains(text, "KUBECONFIG") {
		t.Fatalf("issuing result must not have KUBECONFIG: %q", text)
	}
	if _, err := os.Stat(filepath.Join(home, ".aja-poc", "requests", id, "kubeconfig")); !os.IsNotExist(err) {
		t.Fatalf("kubeconfig must not be written while issuing, stat err = %v", err)
	}
}
