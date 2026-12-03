// Tests for the reports block (the weekly report push).

package config

import (
	"strings"
	"testing"
)

func TestReportsDefaultsOff(t *testing.T) {
	dir := t.TempDir()
	c, err := loadConfig(t, dir, baseConfig(t, dir, "assistant-token", nil))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if c.Reports.WeeklyPush {
		t.Error("reports.weekly_push is on by default, want off")
	}
	h, m, ok := c.Reports.ParseWeeklyAt()
	if !ok || h != 8 || m != 0 {
		t.Errorf("default weekly_at = %d:%d ok=%v, want 08:00", h, m, ok)
	}
}

func TestReportsWeeklyAt(t *testing.T) {
	dir := t.TempDir()
	cfg := baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
		cfg["reports"] = map[string]any{"weekly_push": true, "weekly_at": "18:30"}
	})
	c, err := loadConfig(t, dir, cfg)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	h, m, ok := c.Reports.ParseWeeklyAt()
	if !c.Reports.WeeklyPush || !ok || h != 18 || m != 30 {
		t.Errorf("reports = %+v (%d:%d ok=%v)", c.Reports, h, m, ok)
	}
}

func TestReportsBadWeeklyAtIsRefused(t *testing.T) {
	for _, bad := range []string{"8am", "25:00", "08:60", "8:00", "08:00:00", "monday"} {
		dir := t.TempDir()
		cfg := baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
			cfg["reports"] = map[string]any{"weekly_push": true, "weekly_at": bad}
		})
		_, err := loadConfig(t, dir, cfg)
		if err == nil || !strings.Contains(err.Error(), "reports.weekly_at") {
			t.Errorf("weekly_at %q: err = %v, want a reports.weekly_at error", bad, err)
		}
	}
}
