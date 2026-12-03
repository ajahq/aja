// The site_webhook_allowed_hosts option: bare lower-case hosts only.

package config

import (
	"strings"
	"testing"
)

func TestSiteWebhookAllowedHostsValidation(t *testing.T) {
	for _, bad := range []string{"http://loki.lan", "loki.lan:3100", "Loki.Lan", "loki.lan/x", "", "a b", "user@loki.lan"} {
		dir := t.TempDir()
		cfg := baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
			cfg["site_webhook_allowed_hosts"] = []string{bad}
		})
		if _, err := loadConfig(t, dir, cfg); err == nil || !strings.Contains(err.Error(), "site_webhook_allowed_hosts") {
			t.Errorf("host %q: error = %v, want a site_webhook_allowed_hosts error", bad, err)
		}
	}
	dir := t.TempDir()
	cfg := baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
		cfg["site_webhook_allowed_hosts"] = []string{"loki.lan", "10.0.0.5", "fd00::1"}
	})
	c, err := loadConfig(t, dir, cfg)
	if err != nil {
		t.Fatalf("good hosts: %v", err)
	}
	for host, want := range map[string]bool{"loki.lan": true, "LOKI.LAN": true, "loki.lan.": true, "10.0.0.5": true, "other.lan": false, "": false} {
		if got := c.SiteWebhookHostAllowed(host); got != want {
			t.Errorf("SiteWebhookHostAllowed(%q) = %v, want %v", host, got, want)
		}
	}
	dir = t.TempDir()
	cfg = baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
		cfg["site_webhook_allowed_hosts"] = []string{"loki.lan", "loki.lan"}
	})
	if _, err := loadConfig(t, dir, cfg); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate host: error = %v", err)
	}
}
