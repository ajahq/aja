package config

import (
	"strings"
	"testing"
)

func TestValidateLabels(t *testing.T) {
	good := [][]string{nil, {}, {"ci"}, {"a", "b-1", "z9"}, {"a" + strings.Repeat("b", 31)}}
	many := make([]string, 16)
	for i := range many {
		many[i] = "l" + strings.Repeat("a", i)
	}
	good = append(good, many)
	for _, l := range good {
		if err := ValidateLabels(l); err != nil {
			t.Errorf("%v: %v", l, err)
		}
	}
	bad := [][]string{{""}, {"CI"}, {"1a"}, {"a b"}, {"a_b"}, {"label:ci"}, {"a" + strings.Repeat("b", 32)}, {"ci", "ci"}, append(many, "extra")}
	for _, l := range bad {
		if err := ValidateLabels(l); err == nil {
			t.Errorf("%v accepted", l)
		}
	}
}

func TestNormalizeLabels(t *testing.T) {
	if got := NormalizeLabels(nil); got != nil {
		t.Errorf("nil: %v", got)
	}
	got := NormalizeLabels([]string{"b", "a", "b"})
	if strings.Join(got, ",") != "a,b" {
		t.Errorf("got %v", got)
	}
}

// A config agent's labels are validated at load, and kept.
func TestConfigAgentLabelsValidatedAtLoad(t *testing.T) {
	load := func(labels any) (*Config, error) {
		dir := t.TempDir()
		cfg := baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
			cfg["agents"].(map[string]any)["assistant"].(map[string]any)["labels"] = labels
		})
		return loadConfig(t, dir, cfg)
	}
	c, err := load([]string{"ci", "web"})
	if err != nil {
		t.Fatalf("good labels: %v", err)
	}
	if got := c.Agents["assistant"].Labels; len(got) != 2 || got[0] != "ci" {
		t.Fatalf("labels = %v", got)
	}
	for name, labels := range map[string]any{
		"upper":     []string{"CI"},
		"duplicate": []string{"ci", "ci"},
		"too many":  []string{"a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "b1", "b2", "b3", "b4", "b5", "b6", "b7", "b8"},
		"long":      []string{"a" + strings.Repeat("b", 32)},
	} {
		_, err := load(labels)
		if err == nil || !strings.Contains(err.Error(), "agents[assistant].labels") {
			t.Errorf("%s: err = %v, want an agents[assistant].labels error", name, err)
		}
	}
}

// Names of API routes cannot be agent names.
func TestConfigRefusesReservedAgentNames(t *testing.T) {
	for _, name := range []string{"labels-document", "decision-document"} {
		dir := t.TempDir()
		cfg := baseConfig(t, dir, "assistant-token", func(cfg map[string]any) {
			cfg["agents"].(map[string]any)[name] = map[string]any{"token_sha256": sha256hexOf("other-token")}
		})
		if _, err := loadConfig(t, dir, cfg); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Errorf("%s: err = %v, want a reserved-name error", name, err)
		}
	}
}
