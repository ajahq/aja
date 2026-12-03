package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// serverConfigFile writes a minimal valid server configuration that listens
// on addr, and returns its path.
func serverConfigFile(t *testing.T, addr string) string {
	t.Helper()
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "ca_ed25519")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	hostPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "policy-history"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "policy.aja"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	tok := sha256.Sum256([]byte("token"))
	cfg := map[string]any{
		"listen":             addr,
		"public_url":         "https://aja.example",
		"rp_id":              "aja.example",
		"ca_key_file":        caPath,
		"passkeys_file":      filepath.Join(dir, "passkeys.json"),
		"audit_file":         filepath.Join(dir, "audit.jsonl"),
		"state_file":         filepath.Join(dir, "state.json"),
		"policy_file":        filepath.Join(dir, "policy.aja"),
		"policy_history_dir": filepath.Join(dir, "policy-history"),
		"bootstrap_person":   "gracie",
		"agents":             map[string]any{"assistant": map[string]any{"token_sha256": hex.EncodeToString(tok[:])}},
		"hosts": map[string]any{"web1": map[string]any{
			"address":   "192.0.2.10:22",
			"host_keys": []string{string(ssh.MarshalAuthorizedKey(hostPub))},
			"logins":    []string{"deploy"},
		}},
		"policy": map[string]any{"max_ttl_seconds": 3600, "approval_window_seconds": 600},
	}
	raw, _ := json.Marshal(cfg)
	path := filepath.Join(dir, "poc.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestServerStopsOnSIGTERM: SIGTERM stops the server in order: it stops
// listening, logs "stopped" and runServer returns nil (exit code 0).
func TestServerStopsOnSIGTERM(t *testing.T) {
	// A free port for the server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	cfgPath := serverConfigFile(t, addr)

	// The server logs to os.Stderr: read it through a pipe.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldStderr, oldConsole := os.Stderr, console
	os.Stderr, console = w, io.Discard
	defer func() { os.Stderr, console = oldStderr, oldConsole }()
	var logs bytes.Buffer
	logDone := make(chan struct{})
	go func() { _, _ = io.Copy(&logs, r); close(logDone) }()

	done := make(chan error, 1)
	go func() { done <- runServer([]string{"--config", cfgPath}) }()

	// Wait until the server answers.
	deadline := time.Now().Add(10 * time.Second)
	for {
		res, err := http.Get("http://" + addr + "/")
		if err == nil {
			res.Body.Close()
			break
		}
		select {
		case e := <-done:
			t.Fatalf("server exited early: %v", e)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("server did not start: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runServer after SIGTERM = %v, want nil", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the server did not stop after SIGTERM")
	}
	w.Close()
	<-logDone
	if !strings.Contains(logs.String(), `"msg":"stopped"`) {
		t.Errorf("no stopped line in the log:\n%s", logs.String())
	}
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		c.Close()
		t.Error("the server still accepts connections after it stopped")
	}
}
