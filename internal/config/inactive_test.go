// Tests for the agent inactivity policy field: policy.
// agent_inactive_days says how many days an agent may stay unused before
// the server suspends it. The field is absent from the config file by
// default (90 days), 0 turns the feature off and a negative value is a
// config error.

package config

import (
	"strings"
	"testing"
)

// TestAgentInactiveDays: absent means the default (90 days), an explicit 0 is
// kept (the feature is off, no agent is suspended for being unused), a
// configured number is read, and a negative value is refused at startup with
// the error naming the field.
func TestAgentInactiveDays(t *testing.T) {
	for _, tc := range []struct {
		name    string
		set     any // nil: the field is absent
		want    int
		wantErr string
	}{
		{"default", nil, DefaultAgentInactiveDays, ""},
		{"zero turns the feature off", 0, 0, ""},
		{"explicit value", 30, 30, ""},
		{"negative is a config error", -1, 0, "policy.agent_inactive_days must not be negative"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
				if tc.set != nil {
					cfg["policy"].(map[string]any)["agent_inactive_days"] = tc.set
				}
			})
			c, err := loadConfig(t, dir, cfg)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if c.Policy.AgentInactiveDays != tc.want {
				t.Errorf("agent_inactive_days = %d, want %d", c.Policy.AgentInactiveDays, tc.want)
			}
		})
	}
	if DefaultAgentInactiveDays != 90 {
		t.Errorf("default = %d, want 90", DefaultAgentInactiveDays)
	}
}

// The per-agent request limits (0.3.20): absent means the defaults, 0 turns a
// limit off, a negative value is a config error.
func TestRequestLimitsDefaultsAndOverrides(t *testing.T) {
	dir := t.TempDir()
	c, err := loadConfig(t, dir, baseConfig(t, dir, "assistant-token", nil))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	p := c.Policy
	if p.MaxOpenRequestsPerAgent != 20 || p.MaxRequestsPerMinutePerAgent != 30 || p.RequestBurstPerAgent != 10 {
		t.Errorf("defaults = %d, %d, %d, want 20, 30, 10", p.MaxOpenRequestsPerAgent, p.MaxRequestsPerMinutePerAgent, p.RequestBurstPerAgent)
	}
	dir = t.TempDir()
	c, err = loadConfig(t, dir, baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
		pl := cfg["policy"].(map[string]any)
		pl["max_open_requests_per_agent"] = 0
		pl["max_requests_per_minute_per_agent"] = 5
		pl["request_burst_per_agent"] = 2
	}))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	p = c.Policy
	if p.MaxOpenRequestsPerAgent != 0 || p.MaxRequestsPerMinutePerAgent != 5 || p.RequestBurstPerAgent != 2 {
		t.Errorf("explicit = %d, %d, %d, want 0, 5, 2", p.MaxOpenRequestsPerAgent, p.MaxRequestsPerMinutePerAgent, p.RequestBurstPerAgent)
	}
}

func TestRequestLimitsBadValuesAreConfigErrors(t *testing.T) {
	for field, want := range map[string]int{
		"max_open_requests_per_agent":       -1,
		"max_requests_per_minute_per_agent": -1,
		"request_burst_per_agent":           0,
	} {
		dir := t.TempDir()
		cfg := baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
			cfg["policy"].(map[string]any)[field] = want
		})
		_, err := loadConfig(t, dir, cfg)
		if err == nil || !strings.Contains(err.Error(), "policy."+field) {
			t.Errorf("%s = %d: error = %v, want one naming the field", field, want, err)
		}
	}
}
