package config

import "testing"

// TestLogFormat checks that log_format accepts "", "json" and "text" and
// refuses any other value.
func TestLogFormat(t *testing.T) {
	for _, tc := range []struct {
		value string
		ok    bool
	}{{"", true}, {"json", true}, {"text", true}, {"xml", false}, {"JSON", false}} {
		dir := t.TempDir()
		c, err := loadConfig(t, dir, baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
			if tc.value != "" {
				cfg["log_format"] = tc.value
			}
		}))
		if tc.ok && err != nil {
			t.Errorf("log_format %q: %v", tc.value, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("log_format %q was accepted", tc.value)
		}
		if tc.ok && c.LogFormat != tc.value {
			t.Errorf("log_format %q loaded as %q", tc.value, c.LogFormat)
		}
	}
}
