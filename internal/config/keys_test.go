package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Load never writes a file: a check command on a fresh directory leaves it
// empty. EnsureKeys makes the keys, and only that.
func TestLoadCreatesNoFiles(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	cfg := `{"listen":"127.0.0.1:0","public_url":"https://aja.example.com","rp_id":"aja.example.com","policy":{"max_ttl_seconds":3600,"approval_window_seconds":600,"k8s_max_ttl_seconds":3600},"hosts":{"h":{"address":"192.0.2.1:22","host_keys":["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"],"logins":["u"]}},"agents":{"a":{"token_sha256":"0000000000000000000000000000000000000000000000000000000000000000"}},
"passkeys_file":"` + state + `/p.json","audit_file":"` + state + `/a.jsonl","state_file":"` + state + `/s.json","policy_file":"` + state + `/pol.aja","policy_history_dir":"` + state + `/h"}`
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := os.Stat(state); err == nil {
		t.Fatal("Load created the state directory")
	}
	if got := filepath.Join(state, "keys", "ssh_ca"); c.CAKeyFile != got {
		t.Fatalf("default CA path %q, want %q", c.CAKeyFile, got)
	}
	if err := c.EnsureKeys(time.Now(), "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(c.CAKeyFile); err != nil {
		t.Fatal(err)
	}
	if len(c.Generated) != 1 {
		t.Fatalf("generated: %v", c.Generated)
	}
}

// A key path that the configuration sets must exist: Load refuses it. A path
// that is absent makes the generated default.
func TestExplicitMissingKeyRefused(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	base := func(extra string) string {
		return `{"listen":"127.0.0.1:0","public_url":"https://aja.example.com","rp_id":"aja.example.com","policy":{"max_ttl_seconds":3600,"approval_window_seconds":600,"k8s_max_ttl_seconds":3600},"hosts":{"h":{"address":"192.0.2.1:22","host_keys":["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"],"logins":["u"]}},"agents":{"a":{"token_sha256":"0000000000000000000000000000000000000000000000000000000000000000"}},` + extra + `
"passkeys_file":"` + state + `/p.json","audit_file":"` + state + `/a.jsonl","state_file":"` + state + `/s.json","policy_file":"` + state + `/pol.aja","policy_history_dir":"` + state + `/h"}`
	}
	for _, p := range []string{SecretsDir + "/ca_key", filepath.Join(dir, "nope")} {
		path := filepath.Join(dir, "config.json")
		if err := os.WriteFile(path, []byte(base(`"ca_key_file":"`+p+`",`)), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(path)
		if err == nil || !strings.Contains(err.Error(), p) || !strings.Contains(err.Error(), "remove the setting to let aja generate a key") {
			t.Fatalf("explicit missing %q: err %v", p, err)
		}
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(base(``)), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil || !c.CAKeyFromState() {
		t.Fatalf("unset path: err %v", err)
	}
}
