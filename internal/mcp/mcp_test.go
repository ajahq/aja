package mcp_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/client"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/server"

	"golang.org/x/crypto/ssh"
)

const (
	testRPID = "aja.example.com"
)

// TestWriteCertFilesNilCertificate: WriteCertFiles must fail when the
// certificate is missing.
func TestWriteCertFilesNilCertificate(t *testing.T) {
	dir := t.TempDir()
	st := &client.Status{ID: "req_x", State: "approved"}
	if err := client.WriteCertFiles(dir, st); err == nil {
		t.Fatal("WriteCertFiles with nil certificate: want error, got nil")
	}

	cert := "ssh-ed25519-cert-v01@openssh.com x\n"
	kh := []string{"192.0.2.10 ssh-ed25519 AAAA"}
	st.Certificate = &cert
	st.KnownHosts = &kh
	if err := client.WriteCertFiles(dir, st); err != nil {
		t.Fatal(err)
	}
	certFile, err := os.ReadFile(filepath.Join(dir, "id_ed25519-cert.pub"))
	if err != nil {
		t.Fatal(err)
	}
	if string(certFile) != cert {
		t.Fatalf("cert file = %q, want %q", certFile, cert)
	}
	khFile, err := os.ReadFile(filepath.Join(dir, "known_hosts"))
	if err != nil {
		t.Fatal(err)
	}
	if string(khFile) != kh[0]+"\n" {
		t.Fatalf("known_hosts = %q, want %q", khFile, kh[0]+"\n")
	}
}

// TestMCPFullFlow drives the initialize handshake, tools/list, tools/call
// aja_ssh_request, approval with a soft passkey, tools/call aja_ssh_wait and
// ping over the SDK's in-memory transport, against an in-process server.
func TestMCPFullFlow(t *testing.T) {
	dir := t.TempDir()

	// CA key.
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeOpenSSHKey(caPriv, filepath.Join(dir, "ca_ed25519")); err != nil {
		t.Fatal(err)
	}

	// Host key.
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromSigner(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	hostKeyLine := string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))

	// In-process server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	token := "mcp-agent-token"
	cfg := map[string]any{
		"listen":        ln.Addr().String(),
		"public_url":    "http://" + ln.Addr().String(),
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
				"logins":    []string{"deploy", "readonly"},
			},
		},
		"policy": map[string]any{
			"max_ttl_seconds":         3600,
			"approval_window_seconds": 600,
			"k8s_max_ttl_seconds":     3600,
		},
	}
	addMCPConfig(t, cfg, dir, "", "")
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
	go func() { _ = s.Serve(ln) }()

	base := "http://" + ln.Addr().String()
	httpc := &http.Client{Timeout: 10 * time.Second}

	// Register a soft passkey so approve can succeed.
	spki, priv, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	if err := registerPasskey(httpc, base, "http://"+ln.Addr().String(), s.RegistrationToken(), "cred-mcp", priv); err != nil {
		t.Fatal(err)
	}

	// Redirect HOME and the token for the MCP server process.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("AJA_TOKEN", token)

	cli, err := client.New(base, token)
	if err != nil {
		t.Fatal(err)
	}

	// The MCP session: the client talks to the server over the SDK's
	// in-memory transport.
	sess := newMCPSession(t, cli, nil)

	// The initialize handshake the client made when it connected.
	init := sess.initialize()
	if init == nil {
		t.Fatal("no initialize result")
	}
	if init.ProtocolVersion != "2025-06-18" {
		t.Fatalf("protocolVersion = %v", init.ProtocolVersion)
	}
	if init.ServerInfo == nil || init.ServerInfo.Name != "aja" || init.ServerInfo.Version != "0.0.1" {
		t.Fatalf("serverInfo = %v", init.ServerInfo)
	}
	if init.Capabilities == nil || init.Capabilities.Tools == nil {
		t.Fatalf("capabilities = %v", init.Capabilities)
	}

	// tools/list
	tools := sess.listTools()
	if len(tools) != 4 { // the two SSH tools, aja_my_rules and aja_cancel_request
		t.Fatalf("tools = %v", tools)
	}
	names := map[string]bool{}
	for _, tt := range tools {
		names[tt.Name] = true
	}
	if !names["aja_ssh_request"] || !names["aja_ssh_wait"] || !names["aja_my_rules"] || !names["aja_cancel_request"] {
		t.Fatalf("tool names = %v", names)
	}
	// The tools agents see: the same names, descriptions and input schemas.
	for _, tt := range tools {
		switch tt.Name {
		case "aja_ssh_request":
			if tt.Description != "Request narrow, short-lived SSH access. Returns the request ID and the URL to approve." {
				t.Fatalf("aja_ssh_request description = %q", tt.Description)
			}
			want := map[string]any{
				"type": "object",
				"properties": map[string]any{
					"host":        map[string]any{"type": "string"},
					"login":       map[string]any{"type": "string"},
					"ttl_minutes": map[string]any{"type": "integer"},
					"command":     map[string]any{"type": "string"},
					"reason":      map[string]any{"type": "string"},
				},
				"required": []any{"host", "login", "ttl_minutes", "reason"},
			}
			if !reflect.DeepEqual(tt.InputSchema, want) {
				t.Fatalf("aja_ssh_request input schema = %#v, want %#v", tt.InputSchema, want)
			}
		case "aja_ssh_wait":
			if tt.Description != "Wait until the request is not pending. Returns the state. If the request is approved, it also returns the ssh command." {
				t.Fatalf("aja_ssh_wait description = %q", tt.Description)
			}
			want := map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":              map[string]any{"type": "string"},
					"timeout_seconds": map[string]any{"type": "integer"},
				},
				"required": []any{"id"},
			}
			if !reflect.DeepEqual(tt.InputSchema, want) {
				t.Fatalf("aja_ssh_wait input schema = %#v, want %#v", tt.InputSchema, want)
			}
		}
	}

	// tools/call aja_ssh_request
	res := sess.callTool("aja_ssh_request", map[string]any{
		"host": "web1", "login": "deploy", "ttl_minutes": 10,
		"command": "echo hi", "reason": "mcp test",
	})
	if res == nil {
		t.Fatal("no request result")
	}
	if res["isError"] == true {
		t.Fatalf("request should not be an error: %v", res)
	}
	text := resultText(t, res)
	var id string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "Request ") {
			id = strings.Fields(line)[1]
		}
	}
	if !strings.HasPrefix(id, "req_") {
		t.Fatalf("no request id in %q", text)
	}
	if !strings.Contains(text, "/r/"+id) {
		t.Fatalf("missing approve URL in %q", text)
	}
	if !strings.Contains(text, "Ask the user to approve, then call aja_ssh_wait.") {
		t.Fatalf("missing hint in %q", text)
	}

	// Approve with a soft passkey over the grant bytes.
	grantBytes, err := fetchGrant(httpc, base, id)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(grantBytes)
	origin, err := originOf(base)
	if err != nil {
		t.Fatal(err)
	}
	a := softkey.Assert(priv, spki, -8, "cred-mcp", digest[:], origin, testRPID, 0x05)
	if err := postAssertion(httpc, base, id, "/approve", map[string]string{
		"credential_id":      a.CredentialID,
		"client_data_json":   a.ClientDataJSON,
		"authenticator_data": a.AuthenticatorData,
		"signature":          a.Signature,
	}); err != nil {
		t.Fatal(err)
	}

	// tools/call aja_ssh_wait
	res = sess.callTool("aja_ssh_wait", map[string]any{"id": id})
	if res == nil {
		t.Fatal("no wait result")
	}
	if res["isError"] == true {
		t.Fatalf("wait should not be an error: %v", res)
	}
	waitText := resultText(t, res)
	if !strings.Contains(waitText, "approved") {
		t.Fatalf("wait result not approved: %q", waitText)
	}
	if !strings.Contains(waitText, "ssh -i ") || !strings.Contains(waitText, "CertificateFile=") {
		t.Fatalf("wait result missing ssh command: %q", waitText)
	}
	if !strings.Contains(waitText, "deploy@192.0.2.10") {
		t.Fatalf("wait result missing principal: %q", waitText)
	}
	if !strings.Contains(waitText, "valid_before:") {
		t.Fatalf("wait result missing valid_before: %q", waitText)
	}
	if strings.Contains(waitText, "PRIVATE KEY") {
		t.Fatal("wait result contains PRIVATE KEY")
	}
	if strings.Contains(waitText, "ssh-ed25519-cert-v01@openssh.com") {
		t.Fatal("wait result contains certificate file contents")
	}

	// ping
	sess.ping()
}

// TestMCPWaitApprovedWritesCertFiles: after an approved wait, the request's
// key directory must contain id_ed25519-cert.pub (exactly the server's
// certificate string) and known_hosts (the server's lines plus a trailing
// newline).
func TestMCPWaitApprovedWritesCertFiles(t *testing.T) {
	dir := t.TempDir()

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

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	token := "mcp-certheader-token"
	cfg := map[string]any{
		"listen":        ln.Addr().String(),
		"public_url":    "http://" + ln.Addr().String(),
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
				"logins":    []string{"deploy", "readonly"},
			},
		},
		"policy": map[string]any{
			"max_ttl_seconds":         3600,
			"approval_window_seconds": 600,
			"k8s_max_ttl_seconds":     3600,
		},
	}
	addMCPConfig(t, cfg, dir, "", "")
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
	go func() { _ = s.Serve(ln) }()

	base := "http://" + ln.Addr().String()
	httpc := &http.Client{Timeout: 10 * time.Second}

	spki, priv, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	if err := registerPasskey(httpc, base, "http://"+ln.Addr().String(), s.RegistrationToken(), "cred-certfiles_-", priv); err != nil {
		t.Fatal(err)
	}

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("AJA_TOKEN", token)

	cli, err := client.New(base, token)
	if err != nil {
		t.Fatal(err)
	}

	sess := newMCPSession(t, cli, nil)

	// Create a request via the tool.
	res := sess.callTool("aja_ssh_request", map[string]any{
		"host": "web1", "login": "deploy", "ttl_minutes": 10,
		"command": "echo hi", "reason": "certfiles test",
	})
	text := resultText(t, res)
	var id string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "Request ") {
			id = strings.Fields(line)[1]
		}
	}
	if !strings.HasPrefix(id, "req_") {
		t.Fatalf("no request id in %q", text)
	}

	// Approve.
	grantBytes, err := fetchGrant(httpc, base, id)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(grantBytes)
	origin, err := originOf(base)
	if err != nil {
		t.Fatal(err)
	}
	a := softkey.Assert(priv, spki, -8, "cred-certfiles_-", digest[:], origin, testRPID, 0x05)
	if err := postAssertion(httpc, base, id, "/approve", map[string]string{
		"credential_id":      a.CredentialID,
		"client_data_json":   a.ClientDataJSON,
		"authenticator_data": a.AuthenticatorData,
		"signature":          a.Signature,
	}); err != nil {
		t.Fatal(err)
	}

	// Wait for the approval.
	res = sess.callTool("aja_ssh_wait", map[string]any{"id": id})
	if res["isError"] == true {
		t.Fatalf("wait should not be an error: %v", res)
	}
	if !strings.Contains(resultText(t, res), "state: approved") {
		t.Fatalf("wait not approved: %q", resultText(t, res))
	}

	// Both files must exist in the request's key directory.
	reqDir := filepath.Join(home, ".aja-poc", "requests", id)
	certBytes, err := os.ReadFile(filepath.Join(reqDir, "id_ed25519-cert.pub"))
	if err != nil {
		t.Fatalf("cert file: %v", err)
	}
	khBytes, err := os.ReadFile(filepath.Join(reqDir, "known_hosts"))
	if err != nil {
		t.Fatalf("known_hosts file: %v", err)
	}

	// The cert file must be exactly the server's certificate string.
	st, err := cli.Poll(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if st.Certificate == nil {
		t.Fatal("no certificate in status")
	}
	if string(certBytes) != *st.Certificate {
		t.Fatalf("cert file = %q, want %q", certBytes, *st.Certificate)
	}
	// known_hosts must be the server's lines plus a trailing newline.
	if st.KnownHosts == nil {
		t.Fatal("no known_hosts in status")
	}
	wantKH := strings.Join(*st.KnownHosts, "\n") + "\n"
	if string(khBytes) != wantKH {
		t.Fatalf("known_hosts = %q, want %q", khBytes, wantKH)
	}
}

// TestMCPWaitTimeoutIsPending: a wait that times out (the request stays
// pending past the deadline) must be reported as state: pending, not as an
// error result.
func TestMCPWaitTimeoutIsPending(t *testing.T) {
	dir := t.TempDir()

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

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	token := "mcp-timeout-token"
	cfg := map[string]any{
		"listen":        ln.Addr().String(),
		"public_url":    "http://" + ln.Addr().String(),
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
				"logins":    []string{"deploy", "readonly"},
			},
		},
		"policy": map[string]any{
			"max_ttl_seconds":         3600,
			"approval_window_seconds": 600,
			"k8s_max_ttl_seconds":     3600,
		},
	}
	addMCPConfig(t, cfg, dir, "", "")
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
	go func() { _ = s.Serve(ln) }()

	base := "http://" + ln.Addr().String()

	t.Setenv("AJA_TOKEN", token)

	cli, err := client.New(base, token)
	if err != nil {
		t.Fatal(err)
	}

	sess := newMCPSession(t, cli, nil)

	// Create a request that nobody will approve.
	res := sess.callTool("aja_ssh_request", map[string]any{
		"host": "web1", "login": "deploy", "ttl_minutes": 10,
		"command": "echo hi", "reason": "timeout test",
	})
	text := resultText(t, res)
	var id string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "Request ") {
			id = strings.Fields(line)[1]
		}
	}
	if !strings.HasPrefix(id, "req_") {
		t.Fatalf("no request id in %q", text)
	}

	// Wait with a short timeout; the request stays pending.
	res = sess.callTool("aja_ssh_wait", map[string]any{"id": id, "timeout_seconds": 1})
	if res["isError"] == true {
		t.Fatalf("timeout wait must not be an error: %v", res)
	}
	waitText := resultText(t, res)
	if !strings.HasPrefix(waitText, "state: pending") {
		t.Fatalf("timeout wait text = %q, want prefix %q", waitText, "state: pending")
	}
}

// ---------------------------------------------------------------------------
// helpers

func resultText(t *testing.T, res map[string]any) string {
	t.Helper()
	content, _ := res["content"].([]any)
	if len(content) == 0 {
		t.Fatalf("no content in %v", res)
	}
	m, _ := content[0].(map[string]any)
	s, _ := m["text"].(string)
	return s
}

// registerPasskey registers the key as the first passkey: the begin step,
// then the attestation over the challenge it returned.
func registerPasskey(c *http.Client, base, origin, regToken, credID string, key any) error {
	post := func(path string, body map[string]any) (int, map[string]any, error) {
		raw, _ := json.Marshal(body)
		resp, err := c.Post(base+path, "application/json", strings.NewReader(string(raw)))
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		var out map[string]any
		_ = json.Unmarshal(b, &out)
		return resp.StatusCode, out, nil
	}
	code, begin, err := post("/api/register/begin", map[string]any{"token": regToken})
	if err != nil {
		return err
	}
	if code != 200 {
		return fmt.Errorf("register begin: HTTP %d %v", code, begin)
	}
	ch, _ := begin["challenge"].(string)
	r := softkey.RegisterChallenge(key, credID, ch, origin, testRPID)
	code, out, err := post("/api/register", map[string]any{
		"token": regToken, "name": "mcp-phone",
		"client_data_json": r.ClientDataJSON, "attestation_object": r.AttestationObject,
	})
	if err != nil {
		return err
	}
	if code != 200 {
		return fmt.Errorf("register: HTTP %d %v", code, out)
	}
	return nil
}

func fetchGrant(c *http.Client, base, id string) ([]byte, error) {
	resp, err := c.Get(base + "/api/requests/" + id + "/grant")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("grant: HTTP %d %s", resp.StatusCode, b)
	}
	return b, nil
}

func postAssertion(c *http.Client, base, id, path string, assertion map[string]string) error {
	body, _ := json.Marshal(assertion)
	resp, err := c.Post(base+"/api/requests/"+id+path, "application/json", strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return fmt.Errorf("assert: HTTP %d %s", resp.StatusCode, b)
	}
	return nil
}

func originOf(base string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	return u.Scheme + "://" + u.Host, nil
}

func writeOpenSSHKey(priv ed25519.PrivateKey, path string) error {
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return err
	}
	return os.WriteFile(path, pem.EncodeToMemory(block), 0600)
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
