package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// stateDirConfig writes a config for a state directory and returns its path.
func stateDirConfig(t *testing.T, dir string) string {
	t.Helper()
	cfg, _ := json.Marshal(map[string]any{
		"listen":        "127.0.0.1:0",
		"public_url":    "https://aja.example.com",
		"rp_id":         "aja.example.com",
		"passkeys_file": filepath.Join(dir, "passkeys.json"),
		"audit_file":    filepath.Join(dir, "audit.jsonl"),
		"state_file":    filepath.Join(dir, "state.json"),
		"policy":        map[string]any{"approval_window_seconds": 600},
	})
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func putFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// `aja state verify` exits 0 on a good state directory and non-zero on a bad
// one, prints what it found, lists the events of a newer audit log, and
// writes nothing.
func TestStateVerify(t *testing.T) {
	dir := t.TempDir()
	cfg := stateDirConfig(t, dir)
	const requested = `{"time":"2026-01-01T00:00:00Z","event":"requested","id":"a"}` + "\n"
	putFile(t, dir, "state.json", `{"requests":{}}`)
	putFile(t, dir, "passkeys.json", `[{"name":"p","person":"gracie","credential_id":"c","public_key_spki":"x","alg":-8}]`)
	for _, name := range []string{"people.aja", "targets.aja", "rules.aja"} {
		putFile(t, dir, name, "x")
	}
	putFile(t, dir, "audit.jsonl", requested)
	newerDir := t.TempDir()
	newer := filepath.Join(newerDir, "newer.jsonl")
	putFile(t, newerDir, "newer.jsonl", requested+`{"time":"2026-01-02T00:00:00Z","event":"standing_revoked","id":"s1"}`+"\n")

	out := captureConsole(t)
	if err := run([]string{"state", "verify", "--config", cfg, "--newer-audit", newer}); err != nil {
		t.Fatalf("verify of a good directory: %v\n%s", err, out)
	}
	for _, want := range []string{"passkeys per person: gracie:1", "last audit event: requested", "standing_revoked"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	putFile(t, dir, "state.json", "{not json")
	out = captureConsole(t)
	if err := run([]string{"state", "verify", "--config", cfg}); err == nil {
		t.Errorf("verify of a bad directory succeeded:\n%s", out)
	}
	if !strings.Contains(out.String(), "fail") {
		t.Errorf("output has no fail line:\n%s", out)
	}

	for _, args := range [][]string{{"state"}, {"state", "verify"}, {"state", "nosuch"}} {
		captureConsole(t)
		if err := run(args); err == nil {
			t.Errorf("aja %v succeeded", args)
		}
	}
	out = captureConsole(t)
	if err := run([]string{"state", "--help"}); err != nil || !strings.Contains(out.String(), "aja state verify") {
		t.Errorf("state --help: %v %q", err, out)
	}
}
