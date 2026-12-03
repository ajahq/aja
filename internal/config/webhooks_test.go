package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The optional approver_agents list of a webhook (the agents whose
// "requested" events the hook wants). The startup validation refuses a
// duplicate name and a malformed agent name, and accepts a configured agent
// and a well-formed name of an agent that may enrol later.

// hookWebhookConfig returns a config map with one webhook whose
// approver_agents are the given names. The webhook is a json hook with a
// secret file, as an approver agent would use it.
func hookWebhookConfig(t *testing.T, dir string, approverAgents []string) map[string]any {
	t.Helper()
	secret := filepath.Join(dir, "hook-secret")
	if err := os.WriteFile(secret, []byte("s3cr3t\n"), 0600); err != nil {
		t.Fatal(err)
	}
	hook := map[string]any{
		"name":        "approver",
		"url":         "https://hooks.example.com/aja",
		"format":      "json",
		"secret_file": secret,
	}
	if approverAgents != nil {
		hook["approver_agents"] = approverAgents
	}
	cfg := baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
		cfg["webhooks"] = []any{hook}
	})
	return cfg
}

// TestWebhookApproverAgentsDuplicate: a name may not be
// repeated in the approver_agents of a hook (the same agent twice would say
// the same thing twice).
func TestWebhookApproverAgentsDuplicate(t *testing.T) {
	dir := t.TempDir()
	cfg := hookWebhookConfig(t, dir, []string{"reviewer", "reviewer"})
	_, err := loadConfig(t, dir, cfg)
	if err == nil {
		t.Fatal("duplicate approver_agents: expected a config error, got none")
	}
	if !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("error %q does not mention the duplicate", err)
	}
	if !strings.Contains(err.Error(), "reviewer") {
		t.Fatalf("error %q does not name the agent", err)
	}
}

// TestWebhookApproverAgentsMalformedName: a name that is
// neither a configured agent nor a well-formed agent name is a config error
// (an agent name is 1-32 lowercase letters, digits or '-', starting with a
// letter).
func TestWebhookApproverAgentsMalformedName(t *testing.T) {
	cases := []struct {
		name  string
		agent string
	}{
		{"upper case", "Reviewer"},
		{"space", "bad name"},
		{"empty", ""},
		{"slash", "team/worker"},
		{"too long", strings.Repeat("a", 33)},
		{"digit first", "1reviewer"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := hookWebhookConfig(t, dir, []string{tc.agent})
			_, err := loadConfig(t, dir, cfg)
			if err == nil {
				t.Fatalf("malformed approver_agents %q: expected a config error, got none", tc.agent)
			}
			if !strings.Contains(err.Error(), "approver_agents") {
				t.Fatalf("error %q does not mention approver_agents", err)
			}
		})
	}
}

// TestWebhookApproverAgentsValid: a configured agent and a
// well-formed name of an agent that may enrol later are both accepted, and
// the list is read from the config.
func TestWebhookApproverAgentsValid(t *testing.T) {
	dir := t.TempDir()
	// "assistant" is a configured agent; "reviewer" is not configured yet
	// (it may enrol later).
	cfg := hookWebhookConfig(t, dir, []string{"assistant", "reviewer"})
	c, err := loadConfig(t, dir, cfg)
	if err != nil {
		t.Fatalf("valid approver_agents rejected: %v", err)
	}
	if len(c.Webhooks) != 1 {
		t.Fatalf("webhooks = %d, want 1", len(c.Webhooks))
	}
	got := c.Webhooks[0].ApproverAgents
	if len(got) != 2 || got[0] != "assistant" || got[1] != "reviewer" {
		t.Fatalf("approver_agents = %v, want [assistant reviewer]", got)
	}
}

// TestWebhookApproverAgentsAbsent: the list is optional; a
// hook without it gets every event, as before.
func TestWebhookApproverAgentsAbsent(t *testing.T) {
	dir := t.TempDir()
	cfg := hookWebhookConfig(t, dir, nil)
	c, err := loadConfig(t, dir, cfg)
	if err != nil {
		t.Fatalf("hook without approver_agents rejected: %v", err)
	}
	if len(c.Webhooks[0].ApproverAgents) != 0 {
		t.Fatalf("approver_agents = %v, want empty", c.Webhooks[0].ApproverAgents)
	}
}

// A json webhook whose secret file is empty (or whitespace only) is
// a config error: an empty HMAC key signs every delivery with a key anybody
// can reproduce. The error names the webhook, never the secret.

// secretFileWebhookConfig returns a config with one json webhook whose secret
// file holds the given contents.
func secretFileWebhookConfig(t *testing.T, dir, name, secret string) map[string]any {
	t.Helper()
	secretFile := filepath.Join(dir, "hook-secret")
	if err := os.WriteFile(secretFile, []byte(secret), 0600); err != nil {
		t.Fatal(err)
	}
	hook := map[string]any{
		"name":        name,
		"url":         "https://hooks.example.com/aja",
		"format":      "json",
		"secret_file": secretFile,
	}
	return baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
		cfg["webhooks"] = []any{hook}
	})
}

// TestWebhookSecretFileEmpty: a json webhook whose secret file
// is empty after trimming is a config error at startup, and the error names
// the webhook (never the secret).
func TestWebhookSecretFileEmpty(t *testing.T) {
	cases := []struct {
		name   string
		secret string
	}{
		{"empty file", ""},
		{"whitespace only", "  \n\t\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := secretFileWebhookConfig(t, dir, "approver", tc.secret)
			_, err := loadConfig(t, dir, cfg)
			if err == nil {
				t.Fatal("an empty secret file: expected a config error, got none")
			}
			if !strings.Contains(err.Error(), "approver") {
				t.Fatalf("error %q does not name the webhook", err)
			}
			if !strings.Contains(err.Error(), "secret_file") {
				t.Fatalf("error %q does not mention the secret file", err)
			}
		})
	}
}

// TestWebhookSecretFileNotEmpty: a json webhook whose secret
// file has content is accepted (the check only refuses an empty secret).
func TestWebhookSecretFileNotEmpty(t *testing.T) {
	dir := t.TempDir()
	cfg := secretFileWebhookConfig(t, dir, "approver", "s3cr3t\n")
	if _, err := loadConfig(t, dir, cfg); err != nil {
		t.Fatalf("a secret file with content: expected no config error, got %v", err)
	}
}
