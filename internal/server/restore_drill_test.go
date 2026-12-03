package server_test

// The restore drill. aja keeps all its state as files in one directory.
// The docs say: back up the volume, restore it, and check what the restore
// brought back. This test does that for real: it builds state, takes a backup
// while the server runs (a copy of the files in a random order while writes
// continue, and the tar command of the Helm backup CronJob), changes things
// after the backup, wipes the state, restores the backup and starts a new
// server. It then checks what the operator must know:
//
//   - the server starts, and the pinned keys are checked;
//   - the audit log is a prefix of the log that was lost (nothing invented),
//     and a torn last line is skipped and does not eat the next event;
//   - a request that was being issued is failed, not issued again;
//   - what a person did after the backup is undone: the standing approval,
//     the passkey and the agent are back, and the policy is the old one
//     (a restore brings back revoked things: this is why the docs have a
//     checklist);
//   - the lost events are not in the restored log, so only an older copy of
//     the log (the volume before the restore, or WORM storage) lists them:
//     `aja state verify --newer-audit` does.

import (
	"bytes"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/server"
)

// rdNonState are the entries of the directory that are not state: the config,
// the CA key (configured outside the state volume), the test's passkey seed
// and the policy file that the first start migrates.
var rdNonState = map[string]bool{"poc.json": true, "ca_ed25519": true, "gracie-key.bin": true, "policy.aja": true}

// rdServer stops a server once.
type rdServer struct {
	s    *server.Server
	once sync.Once
}

func (r *rdServer) Stop() { r.once.Do(r.s.Stop) }

// rdStateFiles lists the files of the state in dir (relative paths).
func rdStateFiles(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // a temp file that was renamed while we walk
		}
		rel, _ := filepath.Rel(dir, p)
		if rel == "." {
			return nil
		}
		if rdNonState[strings.Split(rel, string(filepath.Separator))[0]] {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() {
			out = append(out, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// rdCopyFiles copies the files of src to dst in the given order. A file that
// is gone when its turn comes (a temp file that was renamed) is skipped; a
// file that grows while it is copied is copied as far as it got.
func rdCopyFiles(t *testing.T, src, dst string, rels []string) {
	t.Helper()
	for _, rel := range rels {
		in, err := os.Open(filepath.Join(src, rel))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dst, rel)), 0o700); err != nil {
			t.Fatal(err)
		}
		out, err := os.OpenFile(filepath.Join(dst, rel), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(out, in); err != nil {
			t.Fatal(err)
		}
		in.Close()
		if err := out.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// rdWriters makes requests in the background (each one writes state.json and
// the audit log) until stop is called. It returns once a few have been made.
func rdWriters(t *testing.T, e *policyCrashEnv) (stop func() int) {
	t.Helper()
	var n atomic.Int64
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-done:
				return
			default:
			}
			code, out := createRequest(t, e.env, e.h, map[string]any{"command": fmt.Sprintf("ls -l /w%d", i), "reason": "drill writer"})
			if code != 201 {
				t.Errorf("background request: %d %v", code, out)
				return
			}
			n.Add(1)
			time.Sleep(2 * time.Millisecond)
		}
	}()
	for n.Load() < 3 {
		time.Sleep(time.Millisecond)
	}
	return func() int {
		close(done)
		wg.Wait()
		return int(n.Load())
	}
}

// rdTar runs the tar command of the backup CronJob (chart template
// backup-cronjob.yaml) on dir. GNU tar answers 1 for "file changed as we
// read it", which the busybox tar of the chart does not.
func rdTar(t *testing.T, dir, archive string) {
	t.Helper()
	cmd := exec.Command("sh", "-ec", `umask 077; tar -C "$1" -czf "$2" .`, "sh", dir, archive)
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if err != nil && !(errors.As(err, &ee) && ee.ExitCode() == 1) {
		t.Fatalf("tar: %v\n%s", err, out)
	}
}

// rdWipe removes the state from dir: the volume is lost. The config and the
// CA key are not on the volume.
func rdWipe(t *testing.T, dir string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if rdNonState[e.Name()] {
			continue
		}
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			t.Fatal(err)
		}
	}
}

// rdEvents parses an audit file: the events by name, the number of lines
// that do not parse, and the time of the last event.
func rdEvents(t *testing.T, path string) (names map[string]int, bad int, last time.Time) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	names = map[string]int{}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev struct {
			Event string    `json:"event"`
			Time  time.Time `json:"time"`
		}
		if json.Unmarshal([]byte(line), &ev) != nil {
			bad++
			continue
		}
		names[ev.Event]++
		last = ev.Time
	}
	return names, bad, last
}

// rdAgentStatus is the status of an agent call with the token of "assistant".
func rdAgentStatus(e *policyCrashEnv) int {
	req := httptest.NewRequest("GET", "/api/agent/pending", nil)
	req.Header.Set("Authorization", "Bearer "+e.env.token)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec.Code
}

// rdReport joins the lines of a verify report.
func rdReport(rep *server.VerifyReport) string {
	var b strings.Builder
	for _, l := range rep.Lines {
		b.WriteString(l.Level + " " + l.Msg + "\n")
	}
	return b.String()
}

const rdThirdRule = `
rule "third-rule" {
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

func TestRestoreDrill(t *testing.T) {
	for _, mode := range []string{"copy", "tar", "copy-torn-audit"} {
		t.Run(mode, func(t *testing.T) {
			if strings.HasPrefix(mode, "tar") {
				if _, err := exec.LookPath("tar"); err != nil {
					t.Skip("no tar")
				}
			}
			rdDrill(t, mode)
		})
	}
}

func rdDrill(t *testing.T, mode string) {
	e := policyCrashSetup(t)
	dir := e.dir
	first := &rdServer{s: e.env.srv}
	t.Cleanup(first.Stop)
	oldCookie := e.cookie

	// ---- real state ----
	reg := gracieKey(t, e.env)
	reg2 := addSecondGraciePasskey(t, e.env, e.h) // a second passkey for the owner
	e.mustApply(t, testPolicyStandingTwoRules, "two rules")
	e.standingApprove(t)
	pend := e.pendingRequest(t)
	code, out := createRequest(t, e.env, e.h, map[string]any{"command": "uptime"})
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	issuing, _ := out["id"].(string)
	gb, _ := getGrant(t, e.env, e.h, issuing)
	if code, out := postAssertion(t, e.env, e.h, issuing, "/approve", buildAssertion(t, reg, reg.credID, gb)); code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}
	site := &siteEnv{h: e.h, owner: reg, ownerC: e.cookie}
	if code, out := site.poolCreate(t, "ci", []string{"ci"}, nil); code != 200 {
		t.Fatalf("pool create: %d %v", code, out)
	}
	if n := e.standings(t); n != 1 {
		t.Fatalf("standings = %d, want 1", n)
	}

	// ---- the backup, while the server runs and writes ----
	seed := time.Now().UnixNano()
	t.Logf("copy order seed: %d", seed)
	backup := t.TempDir()
	archive := filepath.Join(t.TempDir(), "aja-state.tar.gz")
	stopWriters := rdWriters(t, e)
	if strings.HasPrefix(mode, "tar") {
		rdTar(t, dir, archive)
	} else {
		rels := rdStateFiles(t, dir)
		rand.New(rand.NewSource(seed)).Shuffle(len(rels), func(i, j int) { rels[i], rels[j] = rels[j], rels[i] })
		rdCopyFiles(t, dir, backup, rels)
	}
	t.Logf("%d requests made while the backup ran", stopWriters())

	// ---- changes after the backup ----
	var standing []map[string]any
	_, _, raw := enrollSessionReq(t, e.h, e.cookie, "GET", "/api/standing", nil)
	if err := json.Unmarshal(raw, &standing); err != nil || len(standing) != 1 {
		t.Fatalf("standing list: %v %s", err, raw)
	}
	if code, out, _ := enrollSessionReq(t, e.h, e.cookie, "POST", "/api/standing/"+standing[0]["id"].(string)+"/revoke", map[string]any{}); code != 200 {
		t.Fatalf("revoke standing: %d %v", code, out)
	}
	if code, out, _ := enrollSessionReq(t, e.h, e.cookie, "POST", "/api/agents/assistant/suspend", map[string]any{"reason": "drill"}); code != 200 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	e.mustApply(t, testPolicyStandingTwoRules+rdThirdRule, "third rule")
	if code, out := deletePasskey(t, e.h, gracieCookie(t, e.env, e.h), reg2.credID); code != 200 {
		t.Fatalf("remove passkey: %d %v", code, out)
	}
	if rdAgentStatus(e) != 401 {
		t.Fatalf("the agent is not suspended before the restore")
	}

	// ---- the volume is lost ----
	first.Stop()
	liveAudit := filepath.Join(t.TempDir(), "audit-before-restore.jsonl")
	liveBytes, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(liveAudit, liveBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	liveNames, _, liveLast := rdEvents(t, liveAudit)
	rdWipe(t, dir)

	// ---- restore ----
	if strings.HasPrefix(mode, "tar") {
		if out, err := exec.Command("tar", "-C", dir, "-xzf", archive).CombinedOutput(); err != nil {
			t.Fatalf("tar -x: %v\n%s", err, out)
		}
	} else {
		rdCopyFiles(t, backup, dir, rdStateFiles(t, backup))
	}
	auditPath := filepath.Join(dir, "audit.jsonl")
	if mode == "copy-torn-audit" {
		// A copy that stopped in the middle of the last line.
		b, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatal(err)
		}
		b = bytes.TrimRight(b, "\n")
		if err := os.WriteFile(auditPath, b[:len(b)-12], 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A snapshot taken between the stored decision and the signing: the
	// request is approved and has no certificate (as in crash2_test.go).
	statePath := filepath.Join(dir, "state.json")
	sraw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	// The edit keeps every other value as it is (the standing approvals
	// compare their scope as text, so a re-encoded document would not match).
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(sraw, &doc); err != nil {
		t.Fatalf("the backup state.json does not parse: %v", err)
	}
	var reqs map[string]json.RawMessage
	if err := json.Unmarshal(doc["requests"], &reqs); err != nil {
		t.Fatal(err)
	}
	var stored map[string]json.RawMessage
	if err := json.Unmarshal(reqs[issuing], &stored); err != nil {
		t.Fatal(err)
	}
	stored["state"] = json.RawMessage(`"approved"`)
	delete(stored, "certificate")
	reqs[issuing], _ = json.Marshal(stored)
	doc["requests"], _ = json.Marshal(reqs)
	sraw, _ = json.Marshal(doc)
	if err := os.WriteFile(statePath, sraw, 0o600); err != nil {
		t.Fatal(err)
	}

	// The restored log is the start of the log that was lost.
	restoredBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(liveBytes, restoredBytes) {
		t.Fatalf("the restored audit log is not the start of the old one")
	}
	restoredNames, _, restoredLast := rdEvents(t, auditPath)
	for _, ev := range []string{"passkey_removed", "standing_revoked", "agent_suspended"} {
		if liveNames[ev] != 1 || restoredNames[ev] != 0 {
			t.Errorf("%s: %d events in the old log, %d in the restored log; want 1 and 0", ev, liveNames[ev], restoredNames[ev])
		}
	}
	if liveNames["policy_applied"] != restoredNames["policy_applied"]+1 {
		t.Errorf("policy_applied: %d old, %d restored; want one less", liveNames["policy_applied"], restoredNames["policy_applied"])
	}
	// Detection: the restored log ends before the old one.
	if !restoredLast.Before(liveLast) {
		t.Errorf("the restored log ends at %v, not before the old log at %v", restoredLast, liveLast)
	}

	// ---- aja state verify, before the start ----
	cfg, err := config.Load(filepath.Join(dir, "poc.json"))
	if err != nil {
		t.Fatal(err)
	}
	rep := server.VerifyState(cfg, liveAudit)
	text := rdReport(rep)
	if rep.Failed() {
		t.Errorf("verify fails on a good restore:\n%s", text)
	}
	for _, want := range []string{"SSH CA key matches the pin", "sessions.json is present", "passkey_removed", "standing_revoked", "agent_suspended", "policy_applied", "last audit event"} {
		if !strings.Contains(text, want) {
			t.Errorf("verify report lacks %q:\n%s", want, text)
		}
	}
	if mode == "copy-torn-audit" && !strings.Contains(text, "no newline") {
		t.Errorf("verify does not warn about the torn last line:\n%s", text)
	}

	// ---- start on the restored state, sessions.json kept ----
	a := e.mustRestart(t)
	srvA := &rdServer{s: a.env.srv}
	t.Cleanup(srvA.Stop)

	// The restore undid what happened after the backup.
	if n := a.standings(t); n != 1 {
		t.Errorf("standing approvals after the restore = %d, want 1 (the revoked one is back)", n)
	}
	if code, out := createRequest(t, a.env, a.h, nil); code != 201 || out["state"] != "approved" {
		_, _, list := enrollSessionReq(t, a.h, a.cookie, "GET", "/api/standing", nil)
		t.Errorf("a request the revoked standing approval covers = %d %v, want approved\nstanding list: %s", code, out, list)
	}
	if rdAgentStatus(a) != 200 {
		t.Errorf("the agent suspended after the backup is still suspended")
	}
	signinSoftPasskeyWithCredential(t, a.env, a.h, reg2, reg2.credID) // the removed passkey is back
	if v, text := a.policy(t); v != 2 || strings.Contains(text, "third-rule") || !strings.Contains(text, "other-rule") {
		t.Errorf("policy after the restore: version %d, third rule %v; want version 2 without it", v, strings.Contains(text, "third-rule"))
	}
	if code, _, _ := enrollSessionReq(t, a.h, oldCookie, "GET", "/api/standing", nil); code != 200 {
		t.Errorf("a session of the restored sessions.json = %d, want 200: the docs say to delete the file", code)
	}
	// The pool and its key are there.
	var pooled struct {
		Pools []any `json:"pools"`
	}
	b, _ := os.ReadFile(statePath)
	_ = json.Unmarshal(b, &pooled)
	if keys, _ := filepath.Glob(filepath.Join(dir, "pool-keys", "*")); len(pooled.Pools) != 1 || len(keys) == 0 {
		t.Errorf("pools in the state file: %d, pool key files: %d", len(pooled.Pools), len(keys))
	}

	// The request that was being issued is failed, once, and not issued again.
	if rec := a.env.srv.RequestForTest(issuing); rec == nil || rec.StateForTest() != "failed" {
		t.Errorf("the request that was issuing is not failed")
	}
	if rec := a.env.srv.RequestForTest(pend); rec == nil || rec.StateForTest() != "pending" {
		t.Errorf("the request that was waiting is not pending")
	}
	names, bad, _ := rdEvents(t, auditPath)
	if names["issue_failed"] != 1 {
		t.Errorf("issue_failed events = %d, want 1", names["issue_failed"])
	}
	if bad > 1 || (mode == "copy-torn-audit" && bad != 1) {
		t.Errorf("%d audit lines do not parse; want at most one (the torn line), and exactly one in the torn mode", bad)
	}

	// ---- the sessions file is deleted, as the docs say ----
	srvA.Stop()
	if err := os.Remove(filepath.Join(dir, "sessions.json")); err != nil {
		t.Fatal(err)
	}
	b2 := a.mustRestart(t)
	srvB := &rdServer{s: b2.env.srv}
	t.Cleanup(srvB.Stop)
	if code, _, _ := enrollSessionReq(t, b2.h, oldCookie, "GET", "/api/standing", nil); code != 401 {
		t.Errorf("a session after the delete of sessions.json = %d, want 401", code)
	}
	if n, _, _ := rdEvents(t, auditPath); n["issue_failed"] != 1 {
		t.Errorf("issue_failed events after a second start = %d, want 1", n["issue_failed"])
	}

	// ---- the wrong CA key: the pin refuses it, and verify says so ----
	srvB.Stop()
	caPath := filepath.Join(dir, "ca_ed25519")
	caBytes, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	_, other, err := ed25519.GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeOpenSSHKey(other, caPath); err != nil {
		t.Fatal(err)
	}
	if _, err := b2.restart(t); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Errorf("start with another CA key: %v, want an error that names the pin", err)
	}
	rep = server.VerifyState(cfg, "")
	if !rep.Failed() || !strings.Contains(rdReport(rep), "pinned") {
		t.Errorf("verify with another CA key:\n%s", rdReport(rep))
	}
	if err := os.WriteFile(caPath, caBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if rep = server.VerifyState(cfg, ""); rep.Failed() {
		t.Errorf("verify with the right CA key again:\n%s", rdReport(rep))
	}
}

// TestVerifyStateFindsProblems: `aja state verify` fails on what stops the
// server or makes it wrong, warns about what the server copes with, and
// writes nothing.
func TestVerifyStateFindsProblems(t *testing.T) {
	for _, tc := range []struct {
		name     string
		damage   func(t *testing.T, dir, id string)
		wantFail bool
		want     string
	}{
		{"clean", func(*testing.T, string, string) {}, false, "state_file parses"},
		{"state file is garbage", func(t *testing.T, dir, _ string) {
			mustWrite(t, filepath.Join(dir, "state.json"), "{not json")
		}, true, "state_file"},
		{"state file is gone", func(t *testing.T, dir, _ string) {
			if err := os.Remove(filepath.Join(dir, "state.json")); err != nil {
				t.Fatal(err)
			}
		}, true, "does not exist"},
		{"passkeys file is garbage", func(t *testing.T, dir, _ string) {
			mustWrite(t, filepath.Join(dir, "passkeys.json"), "[{")
		}, true, "passkeys_file"},
		{"a policy text is missing", func(t *testing.T, dir, _ string) {
			if err := os.Remove(filepath.Join(dir, "people.aja")); err != nil {
				t.Fatal(err)
			}
		}, true, "policy texts"},
		{"another CA key", func(t *testing.T, dir, _ string) {
			_, k, err := ed25519.GenerateKey(cryptorand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			if err := writeOpenSSHKey(k, filepath.Join(dir, "ca_ed25519")); err != nil {
				t.Fatal(err)
			}
		}, true, "pinned"},
		{"a request stored as issuing", func(t *testing.T, dir, id string) {
			var doc map[string]any
			raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			doc["requests"].(map[string]any)[id].(map[string]any)["state"] = "issuing"
			raw, _ = json.Marshal(doc)
			mustWrite(t, filepath.Join(dir, "state.json"), string(raw))
		}, false, "stored as issuing"},
		{"a torn last audit line", func(t *testing.T, dir, _ string) {
			f, err := os.OpenFile(filepath.Join(dir, "audit.jsonl"), os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err := f.WriteString(`{"time":"2026-01-01T00:0`); err != nil {
				t.Fatal(err)
			}
		}, false, "no newline"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			env := setupServerInDir(t, dir, nil)
			code, out := createRequest(t, env, env.srv.Routes(), nil)
			if code != 201 {
				t.Fatalf("create: %d %v", code, out)
			}
			id, _ := out["id"].(string)
			cfg, err := config.Load(filepath.Join(dir, "poc.json"))
			if err != nil {
				t.Fatal(err)
			}
			tc.damage(t, dir, id)
			before := rdSnapshot(t, dir)
			rep := server.VerifyState(cfg, "")
			text := rdReport(rep)
			if rep.Failed() != tc.wantFail {
				t.Errorf("failed = %v, want %v:\n%s", rep.Failed(), tc.wantFail, text)
			}
			if !strings.Contains(text, tc.want) {
				t.Errorf("report lacks %q:\n%s", tc.want, text)
			}
			if after := rdSnapshot(t, dir); after != before {
				t.Errorf("verify changed the state directory")
			}
		})
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// rdSnapshot is the names, sizes and times of the files under dir, as one
// string. It does not read them: a running server's loops do not change them
// while the test looks.
func rdSnapshot(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	_ = filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err == nil {
			fmt.Fprintf(&b, "%s %d %d\n", p, fi.Size(), fi.ModTime().UnixNano())
		}
		return nil
	})
	return b.String()
}

// TestAuditTornLastLineDoesNotEatTheNextEvent is the bug the restore drill
// found. A copy of the audit log made while aja writes (a backup), or a crash
// in the middle of a write, ends the file in a fragment with no newline. The
// next event was appended to the fragment, and the reader skipped both, so the
// first event after a restore was lost. Now the start ends the fragment with a
// newline: the fragment is one skipped line and the next event is whole.
func TestAuditTornLastLineDoesNotEatTheNextEvent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	good := `{"time":"2026-01-01T00:00:00Z","event":"one"}` + "\n"
	mustWrite(t, path, good+`{"time":"2026-01-01T00:00:01Z","eve`)
	a, err := server.NewAudit(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Append(server.AuditEvent{Event: "two"}); err != nil {
		t.Fatal(err)
	}
	names, bad, _ := rdEvents(t, path)
	if names["one"] != 1 || names["two"] != 1 || bad != 1 {
		t.Errorf("events %v, unparsable lines %d; want one, two and one fragment", names, bad)
	}
	// A file that ends in a newline is left as it is.
	b, _ := os.ReadFile(path)
	a2, err := server.NewAudit(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = a2
	if b2, _ := os.ReadFile(path); !bytes.Equal(b, b2) {
		t.Errorf("a whole file was changed at open")
	}
}
