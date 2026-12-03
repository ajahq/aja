package server_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/server"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Tests for the SSH CA rotation (0.5.0): the phases, the minimum staged time,
// the passkey and nonce of each step, restarts in each phase, the pinned set,
// the configured-key path with the later config swap, cancel, and the
// completion after the retiring key's certificates have expired.

// caEnv is a server with an owner, a clock the test moves, and a way to
// restart it from the same directory.
type caEnv struct {
	t      *testing.T
	srv    *server.Server
	h      http.Handler
	owner  *softPasskey
	cookie string
	dir    string
	ps     *psEnv
	off    *atomic.Int64
	base   time.Time
}

func (c *caEnv) now() time.Time { return c.base.Add(time.Duration(c.off.Load())) }

// advance moves the clock. A web session ends after an hour with no request,
// so the owner signs in again after a long step.
func (c *caEnv) advance(d time.Duration) {
	c.off.Add(int64(d))
	if d >= 30*time.Minute {
		c.cookie = signinSoftPasskey(c.t, &testEnv{}, c.h, c.owner)
	}
}

func setupCAEnv(t *testing.T, mutate func(cfg map[string]any)) *caEnv {
	t.Helper()
	ps := &psEnv{}
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ps.mu.Lock()
		ps.notes = append(ps.notes, r.URL.Path+"|"+r.Header.Get("Title")+"|"+string(b))
		ps.mu.Unlock()
		w.WriteHeader(200)
	}))
	t.Cleanup(ntfy.Close)
	ps.agentAdminEnv = setupAgentAdminServerWith(t, func(cfg map[string]any) {
		cfg["ntfy"] = map[string]any{"allowed_hosts": []string{ntfyHostOf(t, ntfy.URL)}}
		if mutate != nil {
			mutate(cfg)
		}
	})
	ps.te = &testEnv{srv: ps.srv, regToken: ps.srv.RegistrationToken()}
	for _, p := range []string{"gracie", "alice", "bob"} {
		ps.srv.SetNotifyPrefForTest(p, ntfy.URL, p+"-topic", "")
	}
	c := &caEnv{
		t: t, srv: ps.srv, h: ps.h, owner: ps.owner, cookie: ps.ownerCookie,
		dir: filepath.Dir(ps.auditFile), ps: ps, off: &atomic.Int64{}, base: time.Now(),
	}
	c.srv.SetNow(c.now)
	return c
}

func noMut(map[string]any) {}

// restart stops the server and starts one from the same directory, with the
// config file changed by mutate. On a refusal it returns the error.
func (c *caEnv) restart(mutate func(cfg map[string]any)) error {
	c.t.Helper()
	c.srv.Stop()
	s2, err := startFromDir(c.t, c.dir, mutate)
	if err != nil {
		return err
	}
	s2.SetNow(c.now)
	c.srv = s2
	c.h = s2.Routes()
	c.cookie = signinSoftPasskey(c.t, &testEnv{}, c.h, c.owner)
	return nil
}

func (c *caEnv) mustRestart(mutate func(cfg map[string]any)) {
	c.t.Helper()
	if err := c.restart(mutate); err != nil {
		c.t.Fatalf("restart: %v", err)
	}
}

func (c *caEnv) req(method, path string, body any) (int, map[string]any, []byte) {
	c.t.Helper()
	return enrollSessionReq(c.t, c.h, c.cookie, method, path, body)
}

// step runs one owner step: the document, the passkey, the post.
func (c *caEnv) step(action string) (int, map[string]any) {
	c.t.Helper()
	code, out, doc := c.req("GET", "/api/ca/decision-document?action="+action, nil)
	if code != 200 {
		return code, out
	}
	code, out, _ = c.req("POST", "/api/ca/"+action, signDoc(c.t, c.owner, doc))
	return code, out
}

func (c *caEnv) must(action string) {
	c.t.Helper()
	if code, out := c.step(action); code != 200 {
		c.t.Fatalf("%s = %d %v", action, code, out)
	}
}

func (c *caEnv) status() map[string]any {
	c.t.Helper()
	code, out, raw := c.req("GET", "/api/ca", nil)
	if code != 200 {
		c.t.Fatalf("GET /api/ca = %d %s", code, raw)
	}
	return out
}

// pub returns the fingerprints of the lines of /ca.pub, in order.
func (c *caEnv) pub() []string {
	c.t.Helper()
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, httptest.NewRequest("GET", "/ca.pub", nil))
	if rec.Code != 200 {
		c.t.Fatalf("GET /ca.pub = %d", rec.Code)
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(rec.Body.String()), "\n") {
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			c.t.Fatalf("/ca.pub line %q: %v", line, err)
		}
		out = append(out, ssh.FingerprintSHA256(pk))
	}
	return out
}

func (c *caEnv) wantPub(want ...string) {
	c.t.Helper()
	got := c.pub()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		c.t.Fatalf("/ca.pub = %v, want %v", got, want)
	}
}

func (c *caEnv) wantPhase(want string) map[string]any {
	c.t.Helper()
	st := c.status()
	if st["phase"] != want {
		c.t.Fatalf("phase = %v, want %s (%v)", st["phase"], want, st)
	}
	return st
}

// wantSigner checks which CA key signs a certificate now.
func (c *caEnv) wantSigner(want string) {
	c.t.Helper()
	got, err := c.srv.CertSignerFingerprintForTest()
	if err != nil || got != want {
		c.t.Fatalf("a certificate is signed by %q (%v), want %s", got, err, want)
	}
}

func (c *caEnv) audit(name string) []map[string]any {
	c.t.Helper()
	return c.ps.auditNamed(c.t, name)
}

func (c *caEnv) wantAudit(name, fp, old string) {
	c.t.Helper()
	evs := c.audit(name)
	if len(evs) != 1 || evs[0]["fingerprint"] != fp || evs[0]["old_fingerprint"] != old {
		c.t.Fatalf("audit %s = %v, want fingerprint %s old_fingerprint %s", name, evs, fp, old)
	}
}

func caKeyFileFP(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sg, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.FingerprintSHA256(sg.PublicKey())
}

func writeCAKey(t *testing.T, path string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeOpenSSHKey(priv, path); err != nil {
		t.Fatal(err)
	}
}

// caGenerated: aja makes the keys. The minimum staged time is 10 minutes.
func caGenerated(cfg map[string]any) {
	delete(cfg, "ca_key_file")
	cfg["ca_rotation"] = map[string]any{"min_staged": "1h"}
}

// caConfigured: the deployer's keys. ca_next_key_file is set to a new key.
func caConfigured(t *testing.T) func(cfg map[string]any) {
	return func(cfg map[string]any) {
		dir := filepath.Dir(cfg["state_file"].(string))
		writeCAKey(t, filepath.Join(dir, "ca_next"))
		cfg["ca_next_key_file"] = filepath.Join(dir, "ca_next")
		cfg["ca_rotation"] = map[string]any{"min_staged": "1h"}
	}
}

// The whole cycle with generated keys, with a restart in each phase.
func TestCARotationGeneratedCycle(t *testing.T) {
	c := setupCAEnv(t, caGenerated)
	st := c.wantPhase("steady")
	if st["source"] != "generated" {
		t.Fatalf("source = %v", st["source"])
	}
	cur := st["current"].(string)
	c.wantPub(cur)
	c.wantSigner(cur)

	// Stage: a next key, both keys in /ca.pub (current first), still signed by
	// the current key.
	c.must("stage")
	st = c.wantPhase("staged")
	next := st["next"].(string)
	if next == "" || next == cur {
		t.Fatalf("next = %q, current %q", next, cur)
	}
	c.wantPub(cur, next)
	c.wantSigner(cur)
	nextFile := filepath.Join(c.dir, "keys", "ssh_ca_next")
	if fi, err := os.Stat(nextFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("next key file: %v %v", fi, err)
	}
	if caKeyFileFP(t, nextFile) != next {
		t.Fatal("the next key file does not hold the staged key")
	}
	c.wantAudit("ca_rotation_staged", next, cur)
	if evs := c.audit("ca_rotation_staged"); evs[0]["person"] != "gracie" {
		t.Fatalf("staged event person = %v", evs[0]["person"])
	}
	c.ps.waitNote(t, "gracie", "aja: SSH CA rotation staged")
	stagedAt := st["staged_at"]

	// A restart while staged keeps both keys and the staged time.
	c.mustRestart(noMut)
	st = c.wantPhase("staged")
	if st["staged_at"] != stagedAt || st["next"] != next {
		t.Fatalf("staged state after restart: %v", st)
	}
	c.wantPub(cur, next)
	c.wantSigner(cur)

	// The sweep never completes a rotation that has not switched.
	c.srv.SweepCARotationForTest()
	c.wantPhase("staged")
	c.wantPub(cur, next)

	// Too early: the switch waits for the minimum staged time.
	code, out := c.step("switch")
	if code != 409 || out["error"] != "too_early" || out["ready_at"] != stagedAt.(float64)+3600 {
		t.Fatalf("early switch = %d %v", code, out)
	}
	code, out, _ = c.req("POST", "/api/ca/switch", signDoc(t, c.owner, []byte(`{}`)))
	if code != 409 {
		t.Fatalf("early switch post = %d %v", code, out)
	}
	c.wantPhase("staged")

	c.advance(time.Hour)
	c.must("switch")
	st = c.wantPhase("switched")
	if st["current"] != next || st["retiring"] != cur {
		t.Fatalf("switched state: %v", st)
	}
	if st["retire_at"].(float64)-st["switched_at"].(float64) != 2*3600 {
		t.Fatalf("retire_at - switched_at = %v, want the 1 h TTL ceiling plus the 1 h margin", st["retire_at"].(float64)-st["switched_at"].(float64))
	}
	c.wantPub(next, cur)
	c.wantSigner(next)
	c.wantAudit("ca_rotation_switched", next, cur)
	c.ps.waitNote(t, "gracie", "aja: SSH CA switched")

	// Once switched, a second switch or a cancel is refused.
	for _, action := range []string{"switch", "cancel"} {
		if code, out := c.step(action); code != 409 || out["error"] != "not_staged" {
			t.Fatalf("%s while switched = %d %v", action, code, out)
		}
	}
	c.wantPhase("switched")

	// A restart while switched signs with the new key and lists the old one.
	c.mustRestart(noMut)
	c.wantPhase("switched")
	c.wantPub(next, cur)
	c.wantSigner(next)

	// The old key stays until its certificates have expired.
	c.advance(time.Hour + 59*time.Minute)
	c.srv.SweepCARotationForTest()
	c.wantPhase("switched")
	c.wantPub(next, cur)
	c.advance(2 * time.Minute)
	c.srv.SweepCARotationForTest()
	c.wantPhase("steady")
	c.wantPub(next)
	c.wantSigner(next)
	c.wantAudit("ca_rotation_completed", next, cur)
	c.ps.waitNote(t, "gracie", "aja: SSH CA rotation completed")
	if _, err := os.Stat(nextFile); err == nil {
		t.Fatal("ssh_ca_next is still there after the completion")
	}
	if caKeyFileFP(t, filepath.Join(c.dir, "keys", "ssh_ca")) != next {
		t.Fatal("ssh_ca does not hold the new key after the completion")
	}

	// And the completed state survives a restart.
	c.mustRestart(noMut)
	c.wantPhase("steady")
	c.wantPub(next)
	c.wantSigner(next)
}

// Each step needs an owner, a passkey assertion and the one-shot nonce.
func TestCARotationNeedsOwnerPasskeyAndNonce(t *testing.T) {
	c := setupCAEnv(t, caGenerated)
	cur := c.status()["current"].(string)

	// Not an owner: no document, no step.
	for _, who := range []struct {
		cookie string
		key    *softPasskey
	}{{c.ps.adminCookie, c.ps.admin}, {c.ps.memberCookie, c.ps.member}} {
		if code, _, _ := enrollSessionReq(t, c.h, who.cookie, "GET", "/api/ca/decision-document?action=stage", nil); code != 403 {
			t.Fatalf("document for a non-owner = %d, want 403", code)
		}
		if code, _, _ := enrollSessionReq(t, c.h, who.cookie, "POST", "/api/ca/stage", signDoc(t, who.key, []byte(`{}`))); code != 403 {
			t.Fatalf("stage by a non-owner = %d, want 403", code)
		}
	}
	// Signed out.
	if code, _, _ := enrollSessionReq(t, c.h, "", "POST", "/api/ca/stage", map[string]any{}); code != 401 {
		t.Fatalf("stage signed out = %d, want 401", code)
	}
	// No passkey.
	if code, _, _ := c.req("POST", "/api/ca/stage", map[string]any{}); code != 403 {
		t.Fatalf("stage with no assertion = %d, want 403", code)
	}
	// A document that was replaced by a newer one has a dead nonce.
	_, _, doc1 := c.req("GET", "/api/ca/decision-document?action=stage", nil)
	_, _, doc2 := c.req("GET", "/api/ca/decision-document?action=stage", nil)
	if string(doc1) == string(doc2) {
		t.Fatal("two documents carry the same nonce")
	}
	if code, _, _ := c.req("POST", "/api/ca/stage", signDoc(t, c.owner, doc1)); code != 403 {
		t.Fatalf("stage with a stale nonce = %d, want 403", code)
	}
	c.wantPhase("steady")
	// An assertion over a document of another action does not work.
	_, _, stageDoc := c.req("GET", "/api/ca/decision-document?action=stage", nil)
	otherDoc := []byte(strings.Replace(string(stageDoc), "ca_stage", "ca_switch", 1))
	if code, _, _ := c.req("POST", "/api/ca/stage", signDoc(t, c.owner, otherDoc)); code != 403 {
		t.Fatalf("stage with a document of another action = %d, want 403", code)
	}
	c.wantPhase("steady")

	// The right assertion works once. The same assertion again, after the
	// phase went back, is refused: its nonce is spent.
	_, _, doc := c.req("GET", "/api/ca/decision-document?action=stage", nil)
	body := signDoc(t, c.owner, doc)
	if code, out, _ := c.req("POST", "/api/ca/stage", body); code != 200 {
		t.Fatalf("stage = %d %v", code, out)
	}
	c.must("cancel")
	c.wantPhase("steady")
	if code, _, _ := c.req("POST", "/api/ca/stage", body); code == 200 {
		t.Fatal("a spent assertion staged a rotation again")
	}
	c.wantPhase("steady")
	c.wantPub(cur)
}

// The default minimum staged time is 24 hours.
func TestCARotationDefaultMinimumIs24Hours(t *testing.T) {
	c := setupCAEnv(t, func(cfg map[string]any) { delete(cfg, "ca_key_file") })
	c.must("stage")
	st := c.wantPhase("staged")
	if st["min_staged_seconds"] != float64(86400) || st["switch_after"].(float64)-st["staged_at"].(float64) != 86400 {
		t.Fatalf("default minimum: %v", st)
	}
	c.advance(time.Hour)
	code, out := c.step("switch")
	if code != 409 || out["error"] != "too_early" {
		t.Fatalf("switch after 1 h = %d %v", code, out)
	}
	c.wantPhase("staged")
}

// Cancel drops the staged key: /ca.pub is one key again, and a generated next
// key file is deleted.
func TestCARotationCancelDeletesGeneratedKey(t *testing.T) {
	c := setupCAEnv(t, caGenerated)
	cur := c.status()["current"].(string)
	nextFile := filepath.Join(c.dir, "keys", "ssh_ca_next")
	c.must("stage")
	first := c.status()["next"].(string)
	if _, err := os.Stat(nextFile); err != nil {
		t.Fatal(err)
	}
	c.must("cancel")
	c.wantPhase("steady")
	c.wantPub(cur)
	c.wantSigner(cur)
	if _, err := os.Stat(nextFile); err == nil {
		t.Fatal("the cancelled next key file was not deleted")
	}
	c.wantAudit("ca_rotation_cancelled", first, cur)
	c.ps.waitNote(t, "gracie", "aja: SSH CA rotation cancelled")
	if code, out := c.step("switch"); code != 409 || out["error"] != "not_staged" {
		t.Fatalf("switch after cancel = %d %v", code, out)
	}
	if code, out := c.step("cancel"); code != 409 || out["error"] != "not_staged" {
		t.Fatalf("cancel with nothing staged = %d %v", code, out)
	}
	// A new staging makes a new key.
	c.must("stage")
	if again := c.status()["next"].(string); again == first {
		t.Fatal("staging again reused the cancelled key")
	}
	if code, out := c.step("stage"); code != 409 || out["error"] != "not_steady" {
		t.Fatalf("stage while staged = %d %v", code, out)
	}
}

// A next key file that no state knows (a stage that did not finish) is not
// trusted: the start ignores it and the next staging replaces it.
func TestCARotationLeftoverNextKeyIsReplaced(t *testing.T) {
	c := setupCAEnv(t, caGenerated)
	cur := c.status()["current"].(string)
	nextFile := filepath.Join(c.dir, "keys", "ssh_ca_next")
	writeCAKey(t, nextFile)
	leftover := caKeyFileFP(t, nextFile)
	c.mustRestart(noMut)
	c.wantPhase("steady")
	c.wantPub(cur)
	c.must("stage")
	next := c.status()["next"].(string)
	if next == leftover || caKeyFileFP(t, nextFile) != next {
		t.Fatalf("staging kept the leftover key (next %s, leftover %s)", next, leftover)
	}
	c.wantPub(cur, next)
}

// A staged rotation whose next key file is gone is refused at start.
func TestCARotationStagedWithoutNextKeyRefused(t *testing.T) {
	c := setupCAEnv(t, caGenerated)
	c.must("stage")
	c.srv.Stop()
	if err := os.Remove(filepath.Join(c.dir, "keys", "ssh_ca_next")); err != nil {
		t.Fatal(err)
	}
	err := c.restart(noMut)
	if err == nil || !strings.Contains(err.Error(), "staged") || !strings.Contains(err.Error(), "aja keys repin") {
		t.Fatalf("start without the next key: %v", err)
	}
}

// aja keys repin is a new root of trust: it drops a rotation.
func TestCARotationRepinDropsIt(t *testing.T) {
	c := setupCAEnv(t, caGenerated)
	cur := c.status()["current"].(string)
	c.must("stage")
	c.srv.Stop()
	cfg, err := config.Load(filepath.Join(c.dir, "poc.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.RepinKey(cfg, "ssh_ca"); err != nil {
		t.Fatal(err)
	}
	c.mustRestart(noMut)
	c.wantPhase("steady")
	c.wantPub(cur)
}

// The configured-key path: the deployer's next key, the pinned set at each
// phase, the later config swap, and the completion that waits for it.
func TestCARotationConfiguredKeysAndConfigSwap(t *testing.T) {
	c := setupCAEnv(t, caConfigured(t))
	oldPath := filepath.Join(c.dir, "ca_ed25519")
	nextPath := filepath.Join(c.dir, "ca_next")
	otherPath := filepath.Join(c.dir, "ca_other")
	writeCAKey(t, otherPath)
	st := c.wantPhase("steady")
	cur := st["current"].(string)
	next := caKeyFileFP(t, nextPath)
	if st["source"] != "configured" || st["next_key_configured"] != true || cur != caKeyFileFP(t, oldPath) {
		t.Fatalf("steady state: %v", st)
	}
	c.wantPub(cur)

	c.must("stage")
	st = c.wantPhase("staged")
	if st["next"] != next {
		t.Fatalf("staged next = %v, want the key of ca_next_key_file %s", st["next"], next)
	}
	c.wantPub(cur, next)
	c.wantSigner(cur)

	// Staged: the pinned set is the current key and the staged key.
	stagedCases := []struct {
		name string
		mut  func(map[string]any)
	}{
		{"next key file removed from the config", func(cfg map[string]any) { delete(cfg, "ca_next_key_file") }},
		{"another key as the next key", func(cfg map[string]any) { cfg["ca_next_key_file"] = otherPath }},
		{"the next key as ca_key_file", func(cfg map[string]any) {
			cfg["ca_key_file"] = nextPath
			delete(cfg, "ca_next_key_file")
		}},
		{"another key as ca_key_file", func(cfg map[string]any) { cfg["ca_key_file"] = otherPath }},
	}
	for _, tc := range stagedCases {
		err := c.restart(tc.mut)
		if err == nil || !strings.Contains(err.Error(), "SHA256:") {
			t.Fatalf("staged, %s: start err = %v, want a refusal with the fingerprints", tc.name, err)
		}
	}
	c.mustRestart(noMut)
	c.wantPub(cur, next)

	c.advance(time.Hour)
	c.must("switch")
	c.wantPhase("switched")
	c.wantPub(next, cur)
	c.wantSigner(next)

	// Switched, the config not swapped yet: the new key still comes from
	// ca_next_key_file.
	c.mustRestart(noMut)
	c.wantPhase("switched")
	c.wantSigner(next)

	// Switched: only the new key and the retiring key are in the pinned set.
	switchedCases := []struct {
		name string
		mut  func(map[string]any)
	}{
		{"another key as ca_key_file", func(cfg map[string]any) { cfg["ca_key_file"] = otherPath }},
		{"another key as ca_next_key_file", func(cfg map[string]any) { cfg["ca_next_key_file"] = otherPath }},
	}
	for _, tc := range switchedCases {
		err := c.restart(tc.mut)
		if err == nil || !strings.Contains(err.Error(), "SHA256:") {
			t.Fatalf("switched, %s: start err = %v, want a refusal with the fingerprints", tc.name, err)
		}
	}
	c.mustRestart(noMut)

	// The retiring time passes, but the config still names the old key as
	// ca_key_file: the rotation does not complete, and says why.
	c.advance(2*time.Hour + time.Minute)
	c.srv.SweepCARotationForTest()
	st = c.wantPhase("switched")
	if st["config_swap_needed"] != true {
		t.Fatalf("config_swap_needed = %v", st["config_swap_needed"])
	}
	c.wantPub(next, cur)

	// The deployer swaps the config: ca_key_file is the new key, and
	// ca_next_key_file is gone. The rotation completes.
	swapped := func(cfg map[string]any) {
		cfg["ca_key_file"] = nextPath
		delete(cfg, "ca_next_key_file")
	}
	c.mustRestart(swapped)
	st = c.wantPhase("switched")
	if st["config_swap_needed"] != false {
		t.Fatalf("config_swap_needed after the swap = %v", st["config_swap_needed"])
	}
	c.wantSigner(next)
	c.srv.SweepCARotationForTest()
	c.wantPhase("steady")
	c.wantPub(next)
	c.wantAudit("ca_rotation_completed", next, cur)
	if _, err := os.Stat(oldPath); err != nil {
		t.Fatal("aja deleted the deployer's old key file")
	}

	// Steady again: the old config is refused, with the pin named. When the
	// new key is still in ca_next_key_file the message says what to do.
	err := c.restart(func(cfg map[string]any) { delete(cfg, "ca_next_key_file") })
	if err == nil || !strings.Contains(err.Error(), "pinned") || !strings.Contains(err.Error(), cur) {
		t.Fatalf("old config after the completion: %v", err)
	}
	err = c.restart(noMut)
	if err == nil || !strings.Contains(err.Error(), "Set ca_key_file to the new key file") {
		t.Fatalf("old ca_key_file with the new key in ca_next_key_file: %v", err)
	}
	c.mustRestart(swapped)
	c.wantPhase("steady")
	c.wantPub(next)
	c.wantSigner(next)
}

// A configured CA cannot stage without ca_next_key_file, or with the key that
// signs now.
func TestCARotationConfiguredNeedsADifferentNextKey(t *testing.T) {
	c := setupCAEnv(t, nil)
	st := c.status()
	if st["source"] != "configured" || st["next_key_configured"] != false {
		t.Fatalf("status: %v", st)
	}
	if code, out := c.step("stage"); code != 409 || out["error"] != "no_next_key" {
		t.Fatalf("stage without ca_next_key_file = %d %v", code, out)
	}
	same := func(cfg map[string]any) {
		raw, err := os.ReadFile(cfg["ca_key_file"].(string))
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(filepath.Dir(cfg["ca_key_file"].(string)), "ca_same")
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg["ca_next_key_file"] = p
	}
	c.mustRestart(same)
	if code, out := c.step("stage"); code != 409 || out["error"] != "next_key_is_current" {
		t.Fatalf("stage with the current key as the next key = %d %v", code, out)
	}
	c.wantPhase("steady")
}

// GET /api/ca is for owners and admins; it shows fingerprints and times only.
func TestCARotationStatusAccess(t *testing.T) {
	c := setupCAEnv(t, caGenerated)
	cur := c.status()["current"].(string)
	code, out, raw := enrollSessionReq(t, c.h, c.ps.adminCookie, "GET", "/api/ca", nil)
	if code != 200 || out["can_change"] != false || out["current"] != cur {
		t.Fatalf("admin GET /api/ca = %d %s", code, raw)
	}
	if strings.Contains(string(raw), "PRIVATE") {
		t.Fatal("the status shows key material")
	}
	if code, _, _ := enrollSessionReq(t, c.h, c.ps.memberCookie, "GET", "/api/ca", nil); code != 403 {
		t.Fatalf("member GET /api/ca = %d, want 403", code)
	}
	if code, _, _ := enrollSessionReq(t, c.h, "", "GET", "/api/ca", nil); code != 401 {
		t.Fatalf("signed-out GET /api/ca = %d, want 401", code)
	}
	if st := c.status(); st["can_change"] != true {
		t.Fatalf("owner can_change = %v", st["can_change"])
	}
	// /ca.pub is public and has public keys only.
	c.must("stage")
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, httptest.NewRequest("GET", "/ca.pub", nil))
	for _, line := range strings.Split(strings.TrimSpace(rec.Body.String()), "\n") {
		if !strings.HasPrefix(line, "ssh-ed25519 ") || strings.Contains(rec.Body.String(), "PRIVATE") {
			t.Fatalf("/ca.pub line %q", line)
		}
	}
}

// The old key stays listed until the last certificate it signed has expired,
// even when the TTL ceiling was lowered before the switch.
func TestCARotationRetireFollowsLongestOldCertificate(t *testing.T) {
	c := setupCAEnv(t, caGenerated)
	cur := c.status()["current"].(string)
	// Longer than the 1 h ceiling now in force: a certificate signed under an
	// earlier, higher ceiling.
	longest := c.now().Add(5 * time.Hour)
	c.srv.NoteCertExpiryForTest(c.now().Add(time.Hour))
	c.srv.NoteCertExpiryForTest(longest)
	c.srv.NoteCertExpiryForTest(c.now().Add(2 * time.Hour))
	c.must("stage")
	c.mustRestart(noMut) // the record is in the state file
	next := c.status()["next"].(string)
	c.advance(time.Hour)
	c.must("switch")
	st := c.wantPhase("switched")
	want := float64(longest.Unix() + 3600)
	if st["retire_at"] != want {
		t.Fatalf("retire_at = %v, want %v (longest old certificate plus the margin)", st["retire_at"], want)
	}
	// A certificate signed by the new key does not move the old key's time.
	c.srv.NoteCertExpiryForTest(c.now().Add(9 * time.Hour))
	c.advance(4 * time.Hour)
	c.srv.SweepCARotationForTest()
	c.wantPub(next, cur)
	c.advance(time.Hour + 11*time.Minute)
	c.srv.SweepCARotationForTest()
	c.wantPub(next)
}

// Allow-rule requests sign while an owner stages and switches. Run under
// -race: the signing key and the record of the latest expiry are read and
// written under s.mu only.
func TestCARotationAllowRequestsRaceNothing(t *testing.T) {
	// A race shows in some runs only, so the test runs the same cycle on five
	// fresh servers.
	for round := 0; round < 5; round++ {
		allowRaceRound(t)
	}
}

// allowRaceRound starts a server, sends 20 allow requests at once and stages
// and switches the CA while they run.
func allowRaceRound(t *testing.T) {
	t.Helper()
	env := setupRevokeServerWithPolicy(t, t.TempDir(), "direct", revokeAllowPolicyText)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			code, out := env.allowRequest(t)
			if code != 201 || out["state"] != "approved" {
				t.Errorf("allow request: %d %v", code, out)
			}
		}()
	}
	close(start)
	time.Sleep(time.Millisecond)
	if err := env.srv.StageAndSwitchForTest("gracie"); err != nil {
		t.Fatalf("stage and switch: %v", err)
	}
	wg.Wait()
}

// The CA step document is not served without the X-Aja header: a cross-site
// GET must not replace the owner's pending nonce.
func TestCARotationDocumentNeedsXAja(t *testing.T) {
	c := setupCAEnv(t, caGenerated)
	req := httptest.NewRequest("GET", "/api/ca/decision-document?action=stage", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: c.cookie})
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("document without X-Aja = %d, want 403", rec.Code)
	}
	if code, _, _ := c.req("GET", "/api/ca/decision-document?action=stage", nil); code != 200 {
		t.Fatalf("document with X-Aja = %d, want 200", code)
	}
}

// repin must not roll a switched rotation back to the retiring key; and a
// switched generated CA with no ssh_ca says what is true.
func TestCARotationRepinRefusedWhileSwitchedAndMissingRetiringKey(t *testing.T) {
	c := setupCAEnv(t, caGenerated)
	c.must("stage")
	c.advance(time.Hour)
	c.must("switch")
	next := c.status()["current"].(string)
	c.srv.Stop()
	cfg, err := config.Load(filepath.Join(c.dir, "poc.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.RepinKey(cfg, "ssh_ca"); err == nil || !strings.Contains(err.Error(), "retiring key") {
		t.Fatalf("repin in the switched phase: %v", err)
	}
	// Nothing changed: the rotation still starts, switched.
	c.mustRestart(noMut)
	c.wantPhase("switched")
	c.wantSigner(next)
	c.srv.Stop()
	if err := os.Remove(filepath.Join(c.dir, "keys", "ssh_ca")); err != nil {
		t.Fatal(err)
	}
	err = c.restart(noMut)
	if err == nil || !strings.Contains(err.Error(), "retiring key") || !strings.Contains(err.Error(), "ssh_ca_next") {
		t.Fatalf("start without the retiring key file: %v", err)
	}
}

// A configured next key gets the same file check at start as at staging: a
// link is refused.
func TestCARotationConfiguredNextKeyLinkRefusedAtStart(t *testing.T) {
	c := setupCAEnv(t, caConfigured(t))
	link := filepath.Join(c.dir, "ca_next_link")
	if err := os.Symlink(filepath.Join(c.dir, "ca_next"), link); err != nil {
		t.Fatal(err)
	}
	c.srv.Stop()
	raw, err := os.ReadFile(filepath.Join(c.dir, "poc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["ca_next_key_file"] = link
	raw, _ = json.Marshal(cfg)
	p := filepath.Join(c.dir, "poc_link.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = config.Load(p)
	if err == nil || !strings.Contains(err.Error(), "ca_next_key_file") || !strings.Contains(err.Error(), "link") {
		t.Fatalf("start with a linked next key: %v", err)
	}
}

// verifyCA runs `aja state verify` on the state directory with the config
// changed by mutate. The server is stopped first and started again after, so
// the state file is whole and the next step of the test goes on.
func (c *caEnv) verifyCA(mutate, keep func(cfg map[string]any)) *server.VerifyReport {
	c.t.Helper()
	c.srv.Stop()
	raw, err := os.ReadFile(filepath.Join(c.dir, "poc.json"))
	if err != nil {
		c.t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		c.t.Fatal(err)
	}
	mutate(cfg)
	raw, _ = json.Marshal(cfg)
	p := filepath.Join(c.dir, "poc-verify.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		c.t.Fatal(err)
	}
	lc, err := config.Load(p)
	if err != nil {
		c.t.Fatalf("Load: %v", err)
	}
	rep := server.VerifyState(lc, "")
	c.mustRestart(keep)
	return rep
}

func (c *caEnv) wantVerify(mutate func(cfg map[string]any), fail bool, what string) {
	c.t.Helper()
	rep := c.verifyCA(mutate, noMut)
	if rep.Failed() != fail {
		var b strings.Builder
		for _, l := range rep.Lines {
			b.WriteString(l.Level + ": " + l.Msg + "\n")
		}
		c.t.Fatalf("%s: verify failed = %v, want %v\n%s", what, rep.Failed(), fail, b.String())
	}
}

// `aja state verify` accepts what the server would start with in each phase of
// a rotation, and refuses what the server would refuse: a restored state in
// the steady, staged and switched phase, with generated keys.
func TestVerifyStateInEachRotationPhaseGenerated(t *testing.T) {
	c := setupCAEnv(t, caGenerated)
	c.wantVerify(noMut, false, "steady")
	c.must("stage")
	c.wantVerify(noMut, false, "staged")
	c.advance(time.Hour)
	c.must("switch")
	c.wantVerify(noMut, false, "switched")
}

// The same with the deployer's key files, including the config swap.
func TestVerifyStateInEachRotationPhaseConfigured(t *testing.T) {
	c := setupCAEnv(t, caConfigured(t))
	nextPath := filepath.Join(c.dir, "ca_next")
	otherPath := filepath.Join(c.dir, "ca_other")
	writeCAKey(t, otherPath)
	swapped := func(cfg map[string]any) {
		cfg["ca_key_file"] = nextPath
		delete(cfg, "ca_next_key_file")
	}
	anotherKey := func(cfg map[string]any) { cfg["ca_key_file"] = otherPath }

	c.wantVerify(noMut, false, "steady")
	c.wantVerify(anotherKey, true, "steady, another key")

	c.must("stage")
	c.wantVerify(noMut, false, "staged")
	c.wantVerify(func(cfg map[string]any) { delete(cfg, "ca_next_key_file") }, true, "staged, next key file removed")
	c.wantVerify(swapped, true, "staged, config swapped too early")

	c.advance(time.Hour)
	c.must("switch")
	// Switched: the pin is the new key. The old config (new key in
	// ca_next_key_file) and the swapped config are both what the server starts
	// with. Another key is refused.
	c.wantVerify(noMut, false, "switched, config not swapped")
	c.wantVerify(swapped, false, "switched, config swapped")
	c.wantVerify(anotherKey, true, "switched, another key")

	// Complete the rotation and verify the steady state with the swapped config.
	c.advance(2*time.Hour + time.Minute)
	c.mustRestart(swapped)
	c.srv.SweepCARotationForTest()
	c.wantPhase("steady")
	rep := c.verifyCA(swapped, swapped)
	if rep.Failed() {
		t.Fatalf("steady after the rotation, swapped config: %+v", rep.Lines)
	}
}

// TestCertificateFileIsOneLine: the certificate line the server returns
// (what the CLI writes to id_ed25519-cert.pub) is exactly one line ending
// in a single "\n", so ssh-keygen -L accepts it.
func TestCertificateFileIsOneLine(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-certfile-_-")

	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	grantBytes, _ := getGrant(t, env, h, id)
	assertion := buildAssertion(t, reg, "cred-certfile-_-", grantBytes)
	if code, out := postAssertion(t, env, h, id, "/approve", assertion); code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}

	st := env.get(t, h, id)
	cert, ok := st["certificate"].(string)
	if !ok || cert == "" {
		t.Fatalf("no certificate: %v", st)
	}
	if strings.Count(cert, "\n") != 1 {
		t.Fatalf("certificate has %d newlines, want exactly 1: %q", strings.Count(cert, "\n"), cert)
	}
	if !strings.HasSuffix(cert, "\n") || strings.HasSuffix(cert, "\n\n") {
		t.Fatalf("certificate must end with exactly one \\n: %q", cert)
	}

	// The line must be a parseable authorized key (like ssh-keygen -L would
	// require).
	if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(cert)); err != nil {
		t.Fatalf("certificate does not parse: %v", err)
	}
}
