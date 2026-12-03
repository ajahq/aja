package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// caRotationConfig writes a config file with the extra keys and loads it.
func caRotationConfig(t *testing.T, extra string) (*Config, error) {
	t.Helper()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	cfg := `{"listen":"127.0.0.1:0","public_url":"https://aja.example.com","rp_id":"aja.example.com","policy":{"max_ttl_seconds":3600,"approval_window_seconds":600,"k8s_max_ttl_seconds":3600},"hosts":{"h":{"address":"192.0.2.1:22","host_keys":["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"],"logins":["u"]}},"agents":{"a":{"token_sha256":"0000000000000000000000000000000000000000000000000000000000000000"}},` + extra + `
"passkeys_file":"` + state + `/p.json","audit_file":"` + state + `/a.jsonl","state_file":"` + state + `/s.json","policy_file":"` + state + `/pol.aja","policy_history_dir":"` + state + `/h"}`
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

// ca_rotation.min_staged is a positive duration; not set means 24 hours.
func TestCARotationMinStaged(t *testing.T) {
	c, err := caRotationConfig(t, ``)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.CAMinStaged(); got != 24*time.Hour {
		t.Fatalf("default min_staged = %v, want 24h", got)
	}
	c, err = caRotationConfig(t, `"ca_rotation":{"min_staged":"36h"},`)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.CAMinStaged(); got != 36*time.Hour {
		t.Fatalf("min_staged = %v, want 36h", got)
	}
	for _, bad := range []string{"soon", "0s", "-1h", "24", "59m", "1s"} {
		if _, err := caRotationConfig(t, `"ca_rotation":{"min_staged":"`+bad+`"},`); err == nil || !strings.Contains(err.Error(), "ca_rotation.min_staged") {
			t.Fatalf("min_staged %q: err %v", bad, err)
		}
	}
}

// ca_next_key_file follows the rule of every explicit key path: it must exist.
// With a generated CA it is refused: aja makes the next key itself.
func TestCANextKeyFileRules(t *testing.T) {
	_, err := caRotationConfig(t, `"ca_next_key_file":"/nonexistent-dir/next",`)
	if err == nil || !strings.Contains(err.Error(), "ca_next_key_file") || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("missing next key: err %v", err)
	}
	_, err = caRotationConfig(t, `"ca_next_key_file":"relative/next",`)
	if err == nil || !strings.Contains(err.Error(), "ca_next_key_file") {
		t.Fatalf("relative next key: err %v", err)
	}
	f := filepath.Join(t.TempDir(), "next")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = caRotationConfig(t, `"ca_next_key_file":"`+f+`",`)
	if err == nil || !strings.Contains(err.Error(), "generated CA") {
		t.Fatalf("next key with a generated CA: err %v", err)
	}
}
