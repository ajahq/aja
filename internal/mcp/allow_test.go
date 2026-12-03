// Tests for the "allow rule" wording of the MCP request
// tools: when an allow rule pre-approves a request, the tool says
// "Pre-approved by rule <name>" with the actual rule name (the server's
// 201 response carries allow_rule so the client knows it).

package mcp_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/client"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/k8sclient"
	"github.com/ajahq/aja/internal/server"

	"golang.org/x/crypto/ssh"
)

const mcpAllowPolicySSH = `group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-status" {
  decision = "allow"
  agents   = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["systemctl status *"]
  }
  max_ttl = "15m"
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts      = ["web1"]
    logins     = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

const mcpAllowPolicyK8s = `group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "lab-pods" {
  decision = "allow"
  agents   = ["assistant"]
  k8s {
    cluster    = "prod"
    namespaces = ["aja-lab"]
    resources  = ["pods"]
    verbs      = ["get", "list", "watch"]
  }
  max_ttl = "15m"
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts      = ["web1"]
    logins     = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}

rule "lab-all" {
  agents = ["*"]
  k8s {
    cluster    = "prod"
    namespaces = ["aja-lab"]
    resources  = ["pods"]
    verbs      = ["get", "list", "watch"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
}
`

// setupMCPAllowServer builds an in-process server (SSH host web1 plus, when
// withK8s, cluster prod) whose policy has the allow rules above.
func setupMCPAllowServer(t *testing.T, withK8s bool, policyText string) (string, string, string) {
	t.Helper()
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

	token := "mcp-allow-token"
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
	if withK8s {
		cfg["clusters"] = map[string]any{
			k8sCluster: map[string]any{
				"namespaces": map[string]any{
					k8sTargetNS: map[string]any{
						"resources": map[string]any{
							"pods": []string{"get", "list", "watch"},
						},
					},
				},
			},
		}
		fake := newFakeK8sAPI()
		fake.expiry = time.Now().Add(660 * time.Second).UTC()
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
		cfg["clusters"] = map[string]any{
			k8sCluster: map[string]any{
				"api_server":         https.URL,
				"ca_file":            caPath,
				"token_file":         tokenFile,
				"identity_namespace": k8sIdentityNS,
				"namespaces": map[string]any{
					k8sTargetNS: map[string]any{
						"resources": map[string]any{
							"pods": []string{"get", "list", "watch"},
						},
					},
				},
			},
		}
	}
	addMCPConfig(t, cfg, dir, "", "", policyText)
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

	return "http://" + ln.Addr().String(), token, cfg["state_file"].(string)
}

// TestMCPSSHAllowPreApproved: an SSH request that an allow rule
// pre-approves yields the exact wording "Pre-approved by rule web-status"
// from the MCP request tool.
func TestMCPSSHAllowPreApproved(t *testing.T) {
	base, token, _ := setupMCPAllowServer(t, false, mcpAllowPolicySSH)
	t.Setenv("AJA_TOKEN", token)
	t.Setenv("HOME", t.TempDir())

	cli, err := client.New(base, token)
	if err != nil {
		t.Fatal(err)
	}
	sess := newMCPSession(t, cli, nil)

	text := sess.callToolText("aja_ssh_request", map[string]any{
		"host": "web1", "login": "deploy", "ttl_minutes": 10,
		"command": "systemctl status nginx", "reason": "allow wording test",
	})
	if !strings.Contains(text, "Pre-approved by rule web-status") {
		t.Fatalf("request text = %q, want it to contain %q", text, "Pre-approved by rule web-status")
	}
}

// TestMCPK8sAllowPreApproved: a K8s request that an allow rule pre-approves
// yields "Pre-approved by rule lab-pods" from the MCP k8s request tool.
func TestMCPK8sAllowPreApproved(t *testing.T) {
	base, token, _ := setupMCPAllowServer(t, true, mcpAllowPolicyK8s)
	t.Setenv("AJA_TOKEN", token)
	t.Setenv("HOME", t.TempDir())

	cli, err := client.New(base, token)
	if err != nil {
		t.Fatal(err)
	}
	k8sCli, err := k8sclient.New(base, token)
	if err != nil {
		t.Fatal(err)
	}
	sess := newMCPSession(t, cli, k8sCli)

	text := sess.callToolText("aja_k8s_request", map[string]any{
		"cluster":     k8sCluster,
		"namespace":   k8sTargetNS,
		"rules":       []string{`pods:watch:web-7d9f`},
		"ttl_minutes": 10,
		"reason":      "allow wording test",
	})
	if !strings.Contains(text, "Pre-approved by rule lab-pods") {
		t.Fatalf("request text = %q, want %q", text, "Pre-approved by rule lab-pods")
	}
}
