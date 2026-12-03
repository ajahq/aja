package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Regression tests for four config validation problems found in a security
// audit:
//
//   - config.agent-token-sha256-not-unique-or-canonical
//     TestAgentTokenSHA256UniqueAndCanonical
//
//   - config.cluster-api-server-scheme-unvalidated-issuer-token-in-cleartext
//     TestClusterAPIServerScheme / TestClusterAPIServerInsecureJSON
//
// (Two more problems are void: the shared ntfy channel was removed in 0.3.24;
// TestNTFYSharedChannelKeysRefusedAtLoad covers its keys.)
//
// (The webhook secret_file / token_file 0600 check already exists in
// config.go validateWebhooks / checkSecretFile — and is covered by
// the existing server test TestWebhookSecretFileModes.)
//
// Every test fails on the pre-fix behaviour (the config loads) and passes
// after the fix (the config is refused at startup).

// ---------------------------------------------------------------------------
// Shared helpers.

// sha256hexOf returns the canonical lower-case hex SHA-256 of s.
func sha256hexOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// caKeyPath writes a fresh 0600 ed25519 CA private key (as written by
// ssh-keygen -t ed25519) under dir and returns its path.
func caKeyPath(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "ca_ed25519")
	if err := writeCAKeyFile(path); err != nil {
		t.Fatal(err)
	}
	return path
}

// baseConfig returns a minimal valid config map with all paths under dir.
// The test applies mutate (if any) and marshals the result.
func baseConfig(t *testing.T, dir, agentToken string, mutate func(cfg map[string]any)) map[string]any {
	t.Helper()
	cfg := map[string]any{
		"listen":             "127.0.0.1:0",
		"public_url":         "https://aja.example",
		"rp_id":              "aja.example",
		"ca_key_file":        caKeyPath(t, dir),
		"passkeys_file":      filepath.Join(dir, "passkeys.json"),
		"audit_file":         filepath.Join(dir, "audit.jsonl"),
		"state_file":         filepath.Join(dir, "state.json"),
		"policy_file":        filepath.Join(dir, "policy.aja"),
		"policy_history_dir": filepath.Join(dir, "policy-history"),
		"agents": map[string]any{
			"assistant": map[string]any{"token_sha256": sha256hexOf(agentToken)},
		},
		"hosts": map[string]any{
			"web1": map[string]any{
				"address":   "192.0.2.10:22",
				"host_keys": []string{ed25519HostKeyLine(t)},
				"logins":    []string{"deploy"},
			},
		},
		"policy": map[string]any{
			"max_ttl_seconds":         3600,
			"approval_window_seconds": 600,
		},
	}
	if mutate != nil {
		mutate(cfg)
	}
	return cfg
}

// loadConfig writes cfg to a file in dir and returns the result of Load.
func loadConfig(t *testing.T, dir string, cfg map[string]any) (*Config, error) {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "poc.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

// writeFileWithMode writes data to path with mode (used for the 0644 secret
// file checks).
func writeFileWithMode(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
}

// ---------------------------------------------------------------------------
// config.agent-token-sha256-not-unique-or-canonical

// TestAgentTokenSHA256UniqueAndCanonical: the startup validation must refuse
// two agents sharing one token digest (one bearer token must identify exactly
// one agent) and must accept only the canonical lower-case 64-character hex
// form the runtime computes (server.agentForToken looks the digest up as
// lower-case hex, so an upper-case digest would lock the agent out).
func TestAgentTokenSHA256UniqueAndCanonical(t *testing.T) {
	dir := t.TempDir()
	digest := sha256hexOf("shared-agent-token")

	// Two agents sharing one token_sha256.
	cfg := baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
		cfg["agents"] = map[string]any{
			"assistant": map[string]any{"token_sha256": digest},
			"ci-runner": map[string]any{"token_sha256": digest},
		}
	})
	if _, err := loadConfig(t, dir, cfg); err == nil {
		t.Fatal("duplicate token_sha256: expected a config error, got none")
	}

	// The same digest in upper-case hex (accepted before the fix; the
	// runtime lookup would never match it).
	cfg = baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
		cfg["agents"] = map[string]any{
			"assistant": map[string]any{"token_sha256": strings.ToUpper(digest)},
		}
	})
	if _, err := loadConfig(t, dir, cfg); err == nil {
		t.Fatal("upper-case token_sha256: expected a config error, got none")
	}

	// A digest that is not 32 bytes (64 hex chars) is not a SHA-256 digest.
	cfg = baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
		cfg["agents"] = map[string]any{
			"assistant": map[string]any{"token_sha256": "0123456789abcdef0123456789abcdef"},
		}
	})
	if _, err := loadConfig(t, dir, cfg); err == nil {
		t.Fatal("short token_sha256: expected a config error, got none")
	}

	// Control: one canonical lower-case digest per agent still loads.
	cfg = baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
		cfg["agents"] = map[string]any{
			"assistant": map[string]any{"token_sha256": sha256hexOf("assistant-token")},
			"ci-runner": map[string]any{"token_sha256": sha256hexOf("ci-runner-token")},
		}
	})
	if _, err := loadConfig(t, dir, cfg); err != nil {
		t.Fatalf("control (distinct canonical digests): %v", err)
	}
}

// ---------------------------------------------------------------------------
// config.cluster-api-server-scheme-unvalidated-issuer-token-in-cleartext

// clusterConfig returns a minimal config with one cluster named "prod" whose
// api_server is apiServer and whose ca_file / token_file are real 0600 files.
func clusterConfig(t *testing.T, dir, apiServer string, extra map[string]any) map[string]any {
	t.Helper()
	caPath := filepath.Join(dir, "cluster-ca.crt")
	if err := os.WriteFile(caPath, []byte("-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(dir, "issuer-token")
	if err := os.WriteFile(tokenPath, []byte("issuer-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cl := map[string]any{
		"api_server":         apiServer,
		"ca_file":            caPath,
		"token_file":         tokenPath,
		"identity_namespace": "aja-identity",
		"namespaces": map[string]any{
			"aja-lab": map[string]any{
				"resources": map[string]any{
					"pods": []string{"get"},
				},
			},
		},
	}
	for k, v := range extra {
		cl[k] = v
	}
	return baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
		cfg["clusters"] = map[string]any{"prod": cl}
	})
}

// TestClusterAPIServerScheme: clusters[*].api_server must be https unless the
// scheme (http, ftp, ...) is refused, and there is no insecure opt-in, so the Kubernetes
// issuer token is never sent in cleartext.
func TestClusterAPIServerScheme(t *testing.T) {
	dir := t.TempDir()

	// http:// without insecure: refused (before the fix: loaded).
	cfg := clusterConfig(t, dir, "http://192.0.2.20:6443", nil)
	if _, err := loadConfig(t, dir, cfg); err == nil {
		t.Fatal("http api_server without insecure: expected a config error, got none")
	}

	// A non-HTTP scheme: refused.
	cfg = clusterConfig(t, dir, "ftp://192.0.2.20:6443", nil)
	if _, err := loadConfig(t, dir, cfg); err == nil {
		t.Fatal("ftp api_server: expected a config error, got none")
	}

	// Control: https:// loads.
	cfg = clusterConfig(t, dir, "https://192.0.2.20:6443", nil)
	if _, err := loadConfig(t, dir, cfg); err != nil {
		t.Fatalf("https api_server: expected it to load, got %v", err)
	}

	// 0.4 removed the opt-in: http:// is refused even with insecure.
	cfg = clusterConfig(t, dir, "http://192.0.2.20:6443", map[string]any{"insecure": true})
	if _, err := loadConfig(t, dir, cfg); err == nil {
		t.Fatal("http api_server with insecure: expected a config error, got none")
	}
	// insecure is refused on an https cluster too: the flag does nothing, so
	// nobody should think it does.
	cfg = clusterConfig(t, dir, "https://192.0.2.20:6443", map[string]any{"insecure": true})
	if _, err := loadConfig(t, dir, cfg); err == nil {
		t.Fatal("insecure on an https cluster: expected a config error, got none")
	}
}

// TestClusterAPIServerInsecureJSON: the insecure flag is read from the config
// file (via Cluster.UnmarshalJSON), not just the struct field.
func TestClusterAPIServerInsecureJSON(t *testing.T) {
	var cl Cluster
	if err := cl.UnmarshalJSON([]byte(`{"insecure":true}`)); err != nil {
		t.Fatal(err)
	}
	if !cl.Insecure {
		t.Fatal("insecure: not read from the JSON config")
	}
	var cl2 Cluster
	if err := cl2.UnmarshalJSON([]byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if cl2.Insecure {
		t.Fatal("insecure: default must be false")
	}
}

// ---------------------------------------------------------------------------
// The shared ntfy channel was removed in 0.3.24: a config that sets
// ntfy.url or ntfy.token_file is refused at load, with a message that says
// what to do.

func TestNTFYSharedChannelKeysRefusedAtLoad(t *testing.T) {
	dir := t.TempDir()
	for name, ntfy := range map[string]map[string]any{
		"url":        {"url": "https://ntfy.example/aja"},
		"token_file": {"token_file": filepath.Join(dir, "tok")},
		"both":       {"url": "https://ntfy.example/aja", "token_file": filepath.Join(dir, "tok"), "allowed_hosts": []string{"ntfy.example"}},
	} {
		cfg := baseConfig(t, dir, "assistant-token", func(cfg map[string]any) { cfg["ntfy"] = ntfy })
		_, err := loadConfig(t, dir, cfg)
		if err == nil || !strings.Contains(err.Error(), "the shared ntfy channel was removed in 0.3.24") ||
			!strings.Contains(err.Error(), "remove ntfy.url and ntfy.token_file") {
			t.Errorf("%s: err = %v, want the 0.3.24 message", name, err)
		}
	}
	// Control: allowed_hosts alone loads.
	cfg := baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
		cfg["ntfy"] = map[string]any{"allowed_hosts": []string{"ntfy.example"}}
	})
	if _, err := loadConfig(t, dir, cfg); err != nil {
		t.Fatalf("allowed_hosts only: %v", err)
	}
}

// An agent name that does not match ^[a-z][a-z0-9-]{0,31}$ is a config error:
// /api/agents/<name> would answer 404 for it.
func TestAgentNameRuleInConfig(t *testing.T) {
	dir := t.TempDir()
	try := func(name string) error {
		cfg := baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
			cfg["agents"] = map[string]any{
				name: map[string]any{"token_sha256": sha256hexOf("assistant-token")},
			}
		})
		_, err := loadConfig(t, dir, cfg)
		return err
	}
	long := "a" + strings.Repeat("b", 32) // 33 characters
	err := try(long)
	if err == nil || !strings.Contains(err.Error(), "is not an agent name") {
		t.Fatalf("33-character name: err = %v, want an agent-name error", err)
	}
	for _, bad := range []string{"Upper", "1abc", "with_underscore", "with.dot"} {
		if try(bad) == nil {
			t.Errorf("name %q: expected a config error", bad)
		}
	}
	if err := try("a" + strings.Repeat("b", 31)); err != nil { // 32 characters
		t.Errorf("32-character name: %v", err)
	}
}
