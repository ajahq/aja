package server_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/server"
)

func meStatus(h http.Handler, token string) int {
	req := httptest.NewRequest("GET", "/api/me", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: token})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

func signoutStatus(h http.Handler, token string) int {
	req := httptest.NewRequest("POST", "/api/signout", nil)
	req.Header.Set("X-Aja", "1")
	req.Header.Set("Origin", testOrigin)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: token})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

func TestSessionsSurviveRestart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "sess-cred-_1")
	token := signinSoftPasskey(t, env, h, reg)
	if meStatus(h, token) != 200 {
		t.Fatal("not signed in")
	}
	env.srv.Stop()

	raw, err := os.ReadFile(filepath.Join(dir, "sessions.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), token) || strings.Contains(string(raw), "gracie") {
		t.Fatal("sessions.json holds a token or a name in the clear")
	}
	st, _ := os.Stat(filepath.Join(dir, "keys", "session.key"))
	if st == nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("session.key missing or not 0600: %v", st)
	}

	env2 := setupServerInDir(t, dir, nil)
	h2 := env2.srv.Routes()
	if got := meStatus(h2, token); got != 200 {
		t.Fatalf("session after restart: %d", got)
	}

	// Sign-out persists at once: after another restart it stays gone.
	if got := signoutStatus(h2, token); got != 200 {
		t.Fatalf("signout: %d", got)
	}
	env2.srv.Stop()
	env3 := setupServerInDir(t, dir, nil)
	if got := meStatus(env3.srv.Routes(), token); got != 401 {
		t.Fatalf("signed-out session after restart: %d", got)
	}
}

func TestSessionsExpiredNotRestored(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "sess-cred-_2")
	token := signinSoftPasskey(t, env, h, reg)
	env.srv.Stop()
	// A restart far in the future: the load drops the session.
	env2 := setupServerInDir(t, dir, nil)
	env2.srv.SetNow(func() time.Time { return time.Now().Add(365 * 24 * time.Hour) })
	if got := meStatus(env2.srv.Routes(), token); got != 401 {
		t.Fatalf("expired session: %d", got)
	}
}

func TestSessionsTamperedFileDropped(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "sess-cred-_3")
	token := signinSoftPasskey(t, env, h, reg)
	env.srv.Stop()
	p := filepath.Join(dir, "sessions.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-3] ^= 0xff
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	env2 := setupServerInDir(t, dir, nil) // must still start
	if got := meStatus(env2.srv.Routes(), token); got != 401 {
		t.Fatalf("session from a tampered file: %d", got)
	}
}

func TestGeneratedCAKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, func(cfg map[string]any) { delete(cfg, "ca_key_file") })
	h := env.srv.Routes()
	p := filepath.Join(dir, "keys", "ssh_ca")
	st, err := os.Stat(p)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("generated CA key: %v %v", err, st)
	}
	req := httptest.NewRequest("GET", "/ca.pub", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), "ssh-ed25519 ") {
		t.Fatalf("/ca.pub: %d %q", rec.Code, rec.Body.String())
	}
	audit, _ := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if !strings.Contains(string(audit), `"key_generated"`) || !strings.Contains(string(audit), `"ssh_ca"`) || strings.Contains(string(audit), "PRIVATE KEY") {
		t.Fatalf("audit: %s", audit)
	}
	env.srv.Stop()
	before, _ := os.ReadFile(p)
	env2 := setupServerInDir(t, dir, func(cfg map[string]any) { delete(cfg, "ca_key_file") })
	_ = env2
	after, _ := os.ReadFile(p)
	if string(before) != string(after) {
		t.Fatal("CA key regenerated on restart")
	}
}

// Every path that ends or changes a person's access in memory persists the
// sessions at once; each is covered here or by the tests named in the report.

// Removing a passkey ends its sessions, and a restart does not bring them back.
func TestSessionsPasskeyRemovalPersists(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	h := env.srv.Routes()
	a1 := registerSoftPasskey(t, env, h, "sess-cred-a1")
	a1Cookie := signinSoftPasskey(t, env, h, a1)
	spki2, priv2, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	code, out := scopedPost(t, h, "POST", "/api/passkeys", a1Cookie, withAtt(map[string]any{"name": "second"},
		attest(t, h, "add", a1Cookie, priv2, "sess-cred-a2")))
	if code != 200 {
		t.Fatalf("add passkey: %d %v", code, out)
	}
	env.srv.ApplyPasskeyAdditionsForTest()
	a2 := &softPasskey{spki: spki2, credID: "sess-cred-a2", priv: priv2}
	a2Cookie := signinSoftPasskeyHTTP(t, env, h, a2)
	if code, out = scopedReq(t, h, a1Cookie, "DELETE", "/api/passkeys/sess-cred-a2"); code != 200 {
		t.Fatalf("delete passkey: %d %v", code, out)
	}
	env.srv.Stop()
	env2 := setupServerInDir(t, dir, nil)
	h2 := env2.srv.Routes()
	if got := meStatus(h2, a2Cookie); got != 401 {
		t.Fatalf("session of the removed passkey after restart: %d", got)
	}
	// Removing a passkey ended every session of the person (0.4.6).
	if got := meStatus(h2, a1Cookie); got != 401 {
		t.Fatalf("session of the other passkey after restart: %d, want 401", got)
	}
}

// A person who vanishes from the passkeys file while aja is down has no
// session after the start.
func TestSessionsPersonGoneFromPasskeysFileDropped(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "sess-cred-_g")
	token := signinSoftPasskey(t, env, h, reg)
	env.srv.Stop()
	if err := os.Remove(filepath.Join(dir, "passkeys.json")); err != nil {
		t.Fatal(err)
	}
	env2 := setupServerInDir(t, dir, nil)
	if got := meStatus(env2.srv.Routes(), token); got != 401 {
		t.Fatalf("session of a vanished person: %d", got)
	}
}

// /ca.pub serves one public key line and nothing else, never private bytes.
func TestCAPubServesOnlyThePublicKeyLine(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, func(cfg map[string]any) { delete(cfg, "ca_key_file") })
	h := env.srv.Routes()
	priv, _ := os.ReadFile(filepath.Join(dir, "keys", "ssh_ca"))
	for _, path := range []string{"/ca.pub", "/ca.pub?x=1"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		body := rec.Body.String()
		if rec.Code != 200 || strings.Count(body, "\n") != 1 || !strings.HasPrefix(body, "ssh-ed25519 ") ||
			strings.Contains(body, "PRIVATE") || strings.Contains(body, string(priv)) {
			t.Fatalf("%s: %d %q", path, rec.Code, body)
		}
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(body))
		if err != nil || pk.Type() != "ssh-ed25519" {
			t.Fatalf("not a public key line: %v", err)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/ca.pub", nil))
	if rec.Code == 200 {
		t.Fatal("POST /ca.pub answered 200")
	}
}

func startFromDir(t *testing.T, dir string, mutate func(cfg map[string]any)) (*server.Server, error) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "poc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	mutate(cfg)
	raw, _ = json.Marshal(cfg)
	p := filepath.Join(dir, "poc2.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	s, err := server.New(c)
	if err == nil {
		t.Cleanup(s.Stop)
	}
	return s, err
}

// The compose upgrade: the config names /etc/aja-secrets/ca_key, the mount is
// gone, and the state holds the pin of the old CA. A key path that is set must
// exist: aja refuses to load the config and makes no key.
func TestPinRefusesMissingSecretMount(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	env.srv.Stop()
	raw, err := os.ReadFile(filepath.Join(dir, "poc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["ca_key_file"] = "/etc/aja-secrets/ca_key"
	raw, _ = json.Marshal(cfg)
	p := filepath.Join(dir, "poc2.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = config.Load(p)
	if err == nil || !strings.Contains(err.Error(), "/etc/aja-secrets/ca_key") || !strings.Contains(err.Error(), "remove the setting to let aja generate a key") {
		t.Fatalf("want a missing-path refusal, got %v", err)
	}
	if _, serr := os.Stat(filepath.Join(dir, "keys", "ssh_ca")); serr == nil {
		t.Fatal("a new CA key was made on an installation with a pin")
	}
}

// The secret regains a different key: refused with both fingerprints; repin
// accepts it on purpose.
func TestPinRefusesDifferentKeyAndRepinAccepts(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	env.srv.Stop()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	other := filepath.Join(dir, "other_ca")
	if err := writeOpenSSHKey(priv, other); err != nil {
		t.Fatal(err)
	}
	mut := func(cfg map[string]any) { cfg["ca_key_file"] = other }
	_, err := startFromDir(t, dir, mut)
	if err == nil || !strings.Contains(err.Error(), "SHA256:") || !strings.Contains(err.Error(), "aja keys repin") {
		t.Fatalf("want a fingerprint refusal, got %v", err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "poc.json"))
	var cfg map[string]any
	_ = json.Unmarshal(raw, &cfg)
	mut(cfg)
	raw, _ = json.Marshal(cfg)
	p := filepath.Join(dir, "poc3.json")
	_ = os.WriteFile(p, raw, 0o600)
	c, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.RepinKey(c, "ssh_ca"); err != nil {
		t.Fatalf("repin: %v", err)
	}
	if _, err := startFromDir(t, dir, mut); err != nil {
		t.Fatalf("start after repin: %v", err)
	}
	audit, _ := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if !strings.Contains(string(audit), `"key_repinned"`) || !strings.Contains(string(audit), `"ca_pinned"`) {
		t.Fatalf("audit lacks pin events: %s", audit)
	}
}

// An installation with state and no pin (made by 0.3.24) never gets a new CA.
func TestUnpinnedInstallWithStateNeverMintsCA(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	env.srv.Stop()
	sp := filepath.Join(dir, "state.json")
	raw, _ := os.ReadFile(sp)
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	delete(doc, "ca_fingerprint")
	raw, _ = json.Marshal(doc)
	_ = os.WriteFile(sp, raw, 0o600)
	_, err := startFromDir(t, dir, func(cfg map[string]any) { delete(cfg, "ca_key_file") })
	if err == nil || !strings.Contains(err.Error(), "will not make a new CA") {
		t.Fatalf("want a refusal, got %v", err)
	}
}

// A sessions.json sealed under another installation id does not open.
func TestSessionsBoundToInstallID(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "sess-cred-_4")
	token := signinSoftPasskey(t, env, h, reg)
	env.srv.Stop()
	sp := filepath.Join(dir, "state.json")
	raw, _ := os.ReadFile(sp)
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	doc["install_id"] = "00000000000000000000000000000000"
	raw, _ = json.Marshal(doc)
	_ = os.WriteFile(sp, raw, 0o600)
	env2 := setupServerInDir(t, dir, nil)
	if got := meStatus(env2.srv.Routes(), token); got != 401 {
		t.Fatalf("session from another installation: %d", got)
	}
	audit, _ := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if !strings.Contains(string(audit), `"sessions_dropped"`) {
		t.Fatal("no sessions_dropped audit event")
	}
}

// A restart with live sessions audits sessions_restored.
func TestSessionsRestoredAudited(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "sess-cred-_5")
	_ = signinSoftPasskey(t, env, h, reg)
	env.srv.Stop()
	_ = setupServerInDir(t, dir, nil)
	audit, _ := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if !strings.Contains(string(audit), `"sessions_restored"`) {
		t.Fatal("no sessions_restored audit event")
	}
}

// A session write with another instance's token in .lock-token stops the
// process (the fence runs before the write).
func TestSessionWriteIsFenced(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "sess-cred-_6")
	token := signinSoftPasskey(t, env, h, reg)
	var code atomic.Int32
	env.srv.SetExitFuncForTest(func(c int) { code.Store(int32(c)) })
	if err := os.WriteFile(filepath.Join(dir, ".lock-token"), []byte("00000000000000000000000000000000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	signoutStatus(h, token)
	if code.Load() != 1 {
		t.Fatalf("a session write after a takeover did not stop the process (exit %d)", code.Load())
	}
}

// A failed session write is fatal, like any state write.
func TestSessionWriteFailureIsFatal(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	env := setupServerInDir(t, dir, nil)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "sess-cred-_7")
	token := signinSoftPasskey(t, env, h, reg)
	var code atomic.Int32
	env.srv.SetExitFuncForTest(func(c int) { code.Store(int32(c)) })
	sp := filepath.Join(dir, "sessions.json")
	if err := os.Remove(sp); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(sp, 0o700); err != nil { // the rename onto a directory fails
		t.Fatal(err)
	}
	signoutStatus(h, token)
	if code.Load() != 1 {
		t.Fatalf("a failed session write did not stop the process (exit %d)", code.Load())
	}
}

// Keys are made only after the state lock is taken: while another instance
// holds it, a fresh start waits and makes no key.
func TestNoKeyIsMadeWhileAnotherInstanceHoldsTheLock(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	noCA := func(cfg map[string]any) { delete(cfg, "ca_key_file") }
	env := setupServerInDir(t, dir, noCA)
	env.srv.Stop()
	if err := os.RemoveAll(filepath.Join(dir, "keys")); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(dir, "state.json"))
	// Another process holds the lock (fcntl locks do not conflict inside
	// one process).
	cmd := exec.Command(os.Args[0], "-test.run=^TestStateLockHelperProcess$")
	cmd.Env = append(os.Environ(), "AJA_LOCK_DIR="+dir)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { stdin.Close(); cmd.Wait() }()
	line := make([]byte, 64)
	if n, _ := stdout.Read(line); !strings.HasPrefix(string(line[:n]), "locked") {
		t.Fatalf("helper said %q", line[:n])
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "poc.json"))
	var cfg map[string]any
	_ = json.Unmarshal(raw, &cfg)
	noCA(cfg)
	raw, _ = json.Marshal(cfg)
	p := filepath.Join(dir, "poc4.json")
	_ = os.WriteFile(p, raw, 0o600)
	c, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	_, err = server.NewWithLoggerContext(ctx, c, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if !errors.Is(err, server.ErrStoppedWaitingForLock) {
		t.Fatalf("want a wait for the lock, got %v", err)
	}
	if _, serr := os.Stat(filepath.Join(dir, "keys")); serr == nil {
		t.Fatal("keys were made without the state lock")
	}
}
