package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every file path of the config is absolute after Load: a relative path is a
// config error that names the key (FuzzConfigLoad found passkeys_file = "0").
func TestLoadRefusesARelativePathInEachPathKey(t *testing.T) {
	keys := []string{"passkeys_file", "audit_file", "state_file", "ca_key_file", "policy_file", "policy_history_dir", "secrets_dir", "seed_dir"}
	for _, key := range keys {
		t.Run(key, func(t *testing.T) {
			dir := t.TempDir()
			var cfg map[string]any
			if err := json.Unmarshal([]byte(validConfigJSON(t, dir)), &cfg); err != nil {
				t.Fatal(err)
			}
			cfg[key] = "0"
			raw, _ := json.Marshal(cfg)
			path := filepath.Join(dir, "poc.json")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			if err == nil || !strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), "relative path") {
				t.Fatalf("Load with %s = \"0\": %v, want a relative-path error naming the key", key, err)
			}
		})
	}
	// The nested keys.
	nested := map[string]func(cfg map[string]any){
		"metrics.token_file": func(cfg map[string]any) { cfg["metrics"] = map[string]any{"enabled": true, "token_file": "0"} },
		"oidc.client_secret_file": func(cfg map[string]any) {
			cfg["oidc"] = map[string]any{"issuer": "https://i", "client_id": "c", "client_secret_file": "0"}
		},
		"webhooks[w].secret_file": func(cfg map[string]any) {
			cfg["webhooks"] = []any{map[string]any{"name": "w", "format": "json", "url_file": "/u", "secret_file": "0"}}
		},
		"clusters[c].token_file": func(cfg map[string]any) {
			cfg["clusters"] = map[string]any{"c": map[string]any{"api_server": "https://x", "ca_file": "/ca", "token_file": "0"}}
		},
		"aws.saml.signing_key_file": func(cfg map[string]any) {
			cfg["aws"] = map[string]any{"region": "eu-west-2", "saml": map[string]any{"signing_key_file": "0", "certificate_file": "/c"}}
		},
	}
	for key, mutate := range nested {
		t.Run(key, func(t *testing.T) {
			dir := t.TempDir()
			var cfg map[string]any
			if err := json.Unmarshal([]byte(validConfigJSON(t, dir)), &cfg); err != nil {
				t.Fatal(err)
			}
			mutate(cfg)
			raw, _ := json.Marshal(cfg)
			path := filepath.Join(dir, "poc.json")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			if err == nil {
				t.Fatalf("Load with %s relative succeeded", key)
			}
			if !strings.Contains(err.Error(), "relative path") && !strings.Contains(err.Error(), key[strings.LastIndex(key, ".")+1:]) {
				t.Fatalf("Load with %s relative: %v", key, err)
			}
		})
	}
}
