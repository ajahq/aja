package server_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/server"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Charter and policy-apply state tests: a charter lives only under the
// policy version it was made for, a failed write is never answered as a
// success (nor a success as a failure), an undecided charter lapses.

// smcNewPolicy is a second policy version with the rule the charter tests use.
const smcNewPolicy = `group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
    full_shell = true
  }
  max_ttl   = "30m"
  approvers = ["ops"]
  approvals = 1
}
`

// smcRestart starts a server on the directory of env (a restart) and returns
// an env that shares everything else with it.
func smcRestart(t *testing.T, env *testEnv) (*testEnv, http.Handler) {
	t.Helper()
	dir := filepath.Dir(env.policyPath)
	s := mustServer(t, filepath.Join(dir, "poc.json"))
	e2 := *env
	e2.srv = s
	return &e2, s.Routes()
}

// smcBreakState makes every write of the state file fail (the file path is
// taken by a directory) until the returned function is called.
func smcBreakState(t *testing.T, env *testEnv) func() {
	t.Helper()
	path := env.srv.StateFile()
	saved, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if saved != nil {
			if err := os.WriteFile(path, saved, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// smcCharter returns the charter with the id from GET /api/charters.
func smcCharter(t *testing.T, h http.Handler, cookie, id string) map[string]any {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/charters", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var list []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	for _, ch := range list {
		if ch["id"] == id {
			return ch
		}
	}
	t.Fatalf("charter %s not in the list: %s", id, rec.Body.String())
	return nil
}

// smcNewCharter creates a charter as the architect agent.
func smcNewCharter(t *testing.T, env *testEnv, h http.Handler, reason string) string {
	t.Helper()
	code, out := env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules": []string{"web-access"}, "max_workers": 5, "hours": 2, "reason": reason,
	})
	if code != 201 {
		t.Fatalf("create charter: %d %v", code, out)
	}
	return out["id"].(string)
}

// smcDecide posts a charter decision (approve or deny) with the right
// challenge and returns the status and body.
func smcDecide(t *testing.T, env *testEnv, h http.Handler, id, decision, cookie string) (int, map[string]any) {
	t.Helper()
	b := getCharterDocument(t, env, h, id)
	digest := sha256.Sum256(b)
	challenge := grant.CharterChallenge(digest[:])
	if decision == "deny" {
		challenge = grant.DenyChallenge(digest[:])
	}
	reg := env.bootstrapPasskey
	return postCharterDecision(t, h, "/api/charters/"+id+"/"+decision, reg, reg.credID, challenge, cookie)
}

// smcWorkerGet calls GET /api/charters with a worker token and returns the
// status.
func smcWorkerGet(h http.Handler, token string) int {
	req := httptest.NewRequest("GET", "/api/charters", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// TestRevivedCharterRefused: an apply revokes the charters in memory, but
// when the state write that follows fails the state file still holds them as
// active. After a restart they come back under the new policy version; no
// charter use site may honour them: the worker token is refused, the
// supervisor cannot add a worker, a pending charter cannot be approved, and
// every one of them is reported revoked.
func TestRevivedCharterRefused(t *testing.T) {
	env := setupCharterServer(t)
	h := env.srv.Routes()
	cookie := signinSoftPasskey(t, env, h, env.bootstrapPasskey)

	active := smcNewCharter(t, env, h, "active one")
	if code, out := smcDecide(t, env, h, active, "approve", cookie); code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}
	code, out := env.post(t, h, "POST", "/api/charters/"+active+"/workers", env.token, map[string]any{"name": "w1"})
	if code != 201 {
		t.Fatalf("create worker: %d %v", code, out)
	}
	workerToken := out["token"].(string)
	if c := smcWorkerGet(h, workerToken); c != 200 {
		t.Fatalf("worker token before the apply: %d, want 200", c)
	}
	pending := smcNewCharter(t, env, h, "pending one")

	// The apply succeeds, its state write fails.
	server.SetApplyStepHookForTest(t, func(step string) error {
		if step == "state" {
			return fmt.Errorf("injected: state write failed")
		}
		return nil
	})
	if err := env.srv.ApplyProposalForTest("p2", smcNewPolicy, []string{"gracie"}); err != nil {
		t.Fatalf("apply: %v", err)
	}
	server.SetApplyStepHookForTest(t, nil)
	if !env.srv.StateDirtyForTest() {
		t.Fatal("a failed state write after an apply is not remembered for a retry")
	}
	if c := smcWorkerGet(h, workerToken); c != 401 {
		t.Fatalf("worker token after the apply: %d, want 401", c)
	}

	env2, h2 := smcRestart(t, env)
	cookie2 := signinSoftPasskey(t, env2, h2, env.bootstrapPasskey)
	if c := smcWorkerGet(h2, workerToken); c != 401 {
		t.Errorf("worker token of a revived charter after the restart: %d, want 401", c)
	}
	code, out = env2.post(t, h2, "POST", "/api/charters/"+active+"/workers", env2.token, map[string]any{"name": "w2"})
	if code != 409 {
		t.Errorf("new worker on a revived charter: %d %v, want 409", code, out)
	}
	if code, out := smcDecide(t, env2, h2, pending, "approve", cookie2); code != 409 {
		t.Errorf("approving a revived pending charter: %d %v, want 409", code, out)
	}
	for _, id := range []string{active, pending} {
		if st := smcCharter(t, h2, cookie2, id)["state"]; st != "revoked" {
			t.Errorf("revived charter %s reported %v, want revoked", id, st)
		}
	}

	// The sweep stores what the policy change meant.
	env2.srv.SweepChartersForTest()
	env3, h3 := smcRestart(t, env2)
	cookie3 := signinSoftPasskey(t, env3, h3, env.bootstrapPasskey)
	for _, id := range []string{active, pending} {
		ch := smcCharter(t, h3, cookie3, id)
		if ch["state"] != "revoked" || ch["revoked_by"] != "policy_changed" {
			t.Errorf("charter %s after the sweep and a restart: %v", id, ch)
		}
	}
}

// TestApplyStateWriteRetried: the apply is complete when its state write
// fails (the policy is in force, the answer is a success) and the sweep
// writes the state again, so the revoked charters reach the state file
// without a further policy change.
func TestApplyStateWriteRetried(t *testing.T) {
	t.Parallel()
	env := setupCharterServer(t)
	h := env.srv.Routes()
	cookie := signinSoftPasskey(t, env, h, env.bootstrapPasskey)
	id := smcNewCharter(t, env, h, "to be revoked")
	if code, out := smcDecide(t, env, h, id, "approve", cookie); code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}

	restore := smcBreakState(t, env)
	if err := env.srv.ApplyProposalForTest("p2", smcNewPolicy, []string{"gracie"}); err != nil {
		t.Fatalf("apply with a failing state write: %v, want success (the policy is in force)", err)
	}
	env.srv.SweepChartersForTest()
	if !env.srv.StateDirtyForTest() {
		t.Fatal("the sweep cleared the dirty flag while the write still fails")
	}
	restore()
	env.srv.SweepChartersForTest()
	if env.srv.StateDirtyForTest() {
		t.Fatal("the sweep did not write the state once the disk worked")
	}
	raw, err := os.ReadFile(env.srv.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"revoked"`) {
		t.Fatalf("the state file does not hold the revoked charter:\n%s", raw)
	}
}

// TestCharterDecisionRollsBackOnFailedWrite: approve, deny and revoke
// answer 500 only when nothing changed: the charter in memory goes back to
// what the state file holds.
func TestCharterDecisionRollsBackOnFailedWrite(t *testing.T) {
	t.Parallel()
	env := setupCharterServer(t)
	h := env.srv.Routes()
	cookie := signinSoftPasskey(t, env, h, env.bootstrapPasskey)
	id := smcNewCharter(t, env, h, "decided")

	restore := smcBreakState(t, env)
	if code, out := smcDecide(t, env, h, id, "approve", cookie); code != 500 {
		t.Fatalf("approve with a failing write: %d %v, want 500", code, out)
	}
	ch := smcCharter(t, h, cookie, id)
	if ch["state"] != "pending" || ch["approved_by"] != nil {
		t.Fatalf("after the failed approve the charter is %v, want pending and unapproved", ch)
	}
	if code, out := smcDecide(t, env, h, id, "deny", cookie); code != 500 {
		t.Fatalf("deny with a failing write: %d %v, want 500", code, out)
	}
	if ch := smcCharter(t, h, cookie, id); ch["state"] != "pending" || ch["denied_by"] != nil {
		t.Fatalf("after the failed deny the charter is %v, want pending", ch)
	}
	restore()
	if code, out := smcDecide(t, env, h, id, "approve", cookie); code != 200 {
		t.Fatalf("approve after the disk came back: %d %v", code, out)
	}
	code, out := env.post(t, h, "POST", "/api/charters/"+id+"/workers", env.token, map[string]any{"name": "w1"})
	if code != 201 {
		t.Fatalf("worker: %d %v", code, out)
	}
	workerToken := out["token"].(string)

	restore = smcBreakState(t, env)
	code, out = postJSONWithCookie(t, h, "POST", "/api/charters/"+id+"/revoke", cookie, map[string]any{})
	if code != 500 {
		t.Fatalf("revoke with a failing write: %d %v, want 500", code, out)
	}
	if ch := smcCharter(t, h, cookie, id); ch["state"] != "active" {
		t.Fatalf("after the failed revoke the charter is %v, want active", ch)
	}
	if c := smcWorkerGet(h, workerToken); c != 200 {
		t.Fatalf("worker token after the failed revoke: %d, want 200 (nothing was revoked)", c)
	}
	restore()
	code, out = postJSONWithCookie(t, h, "POST", "/api/charters/"+id+"/revoke", cookie, map[string]any{})
	if code != 200 {
		t.Fatalf("revoke after the disk came back: %d %v", code, out)
	}
	if c := smcWorkerGet(h, workerToken); c != 401 {
		t.Fatalf("worker token after the revoke: %d, want 401", c)
	}
}

// TestCharterLapsed: a charter nobody decided within the approval window
// is reported lapsed from the server (no client-side clock), cannot be
// approved, and the sweep stores the state.
func TestCharterLapsed(t *testing.T) {
	t.Parallel()
	env := setupCharterServer(t)
	h := env.srv.Routes()
	cookie := signinSoftPasskey(t, env, h, env.bootstrapPasskey)
	id := smcNewCharter(t, env, h, "never decided")
	if st := smcCharter(t, h, cookie, id)["state"]; st != "pending" {
		t.Fatalf("fresh charter: %v, want pending", st)
	}

	env.srv.SetSessionIdleForTest(100 * 365 * 24 * time.Hour)
	env.srv.SetNow(func() time.Time { return time.Now().Add(3601 * time.Second) })
	defer env.srv.SetNow(func() time.Time { return time.Now() })
	if st := smcCharter(t, h, cookie, id)["state"]; st != "lapsed" {
		t.Fatalf("charter past the window: %v, want lapsed", st)
	}
	if code, out := smcDecide(t, env, h, id, "approve", cookie); code != 409 {
		t.Fatalf("approve a lapsed charter: %d %v, want 409", code, out)
	}
	env.srv.SweepChartersForTest()
	raw, err := os.ReadFile(env.srv.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"state":"lapsed"`) {
		t.Fatalf("the sweep did not store the lapsed state:\n%s", raw)
	}
}

// TestCharterDeniedBy: a deny is recorded as denied_by, not approved_by;
// a state file of the old shape (the denier in approved_by) still reads as a
// denial; a state this version does not know loads as revoked.
func TestCharterDeniedBy(t *testing.T) {
	t.Parallel()
	env := setupCharterServer(t)
	h := env.srv.Routes()
	cookie := signinSoftPasskey(t, env, h, env.bootstrapPasskey)
	denied := smcNewCharter(t, env, h, "to be denied")
	other := smcNewCharter(t, env, h, "odd state")
	if code, out := smcDecide(t, env, h, denied, "deny", cookie); code != 200 {
		t.Fatalf("deny: %d %v", code, out)
	}
	ch := smcCharter(t, h, cookie, denied)
	if ch["state"] != "denied" || ch["approved_by"] != nil {
		t.Fatalf("denied charter: %v, want denied with no approved_by", ch)
	}
	by, _ := ch["denied_by"].(map[string]any)
	if by["person"] != "gracie" {
		t.Fatalf("denied_by = %v, want gracie", ch["denied_by"])
	}

	// Rewrite the state file: the old shape for the denied charter, an
	// unknown state for the other.
	raw, err := os.ReadFile(env.srv.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, c := range doc["charters"].([]any) {
		cm := c.(map[string]any)
		switch cm["id"] {
		case denied:
			cm["approved_by"] = cm["denied_by"]
			delete(cm, "denied_by")
		case other:
			cm["state"] = "bogus"
		}
	}
	out, _ := json.Marshal(doc)
	if err := os.WriteFile(env.srv.StateFile(), out, 0o600); err != nil {
		t.Fatal(err)
	}
	env2, h2 := smcRestart(t, env)
	cookie2 := signinSoftPasskey(t, env2, h2, env.bootstrapPasskey)
	ch = smcCharter(t, h2, cookie2, denied)
	by, _ = ch["denied_by"].(map[string]any)
	if ch["state"] != "denied" || by["person"] != "gracie" || ch["approved_by"] != nil {
		t.Errorf("old-shape denied charter: %v, want denied_by gracie and no approved_by", ch)
	}
	if st := smcCharter(t, h2, cookie2, other)["state"]; st != "revoked" {
		t.Errorf("charter with an unknown state loaded as %v, want revoked", st)
	}
}

// TestCharterDecisionGaps: what a charter decision or creation rests on
// is checked again after the signature check: a removed passkey and a
// suspended supervisor stop it.
func TestCharterDecisionGaps(t *testing.T) {
	env := setupCharterServer(t)
	h := env.srv.Routes()
	cookie := signinSoftPasskey(t, env, h, env.bootstrapPasskey)
	id := smcNewCharter(t, env, h, "gap")

	server.SetDecisionGapHookForTest(t, func(kind string) {
		if kind == "charter" {
			env.srv.SuspendAgentForTest("architect", "test", "gracie")
		}
	})
	// The suspension revokes the pending charter; the approve is refused.
	if code, out := smcDecide(t, env, h, id, "approve", cookie); code != 409 {
		t.Fatalf("approve for a supervisor suspended meanwhile: %d %v, want 409", code, out)
	}
	if st := smcCharter(t, h, cookie, id)["state"]; st != "revoked" {
		t.Errorf("charter after the refused approve: %v, want revoked", st)
	}

	env2 := setupCharterServer(t)
	h2 := env2.srv.Routes()
	cookie2 := signinSoftPasskey(t, env2, h2, env2.bootstrapPasskey)
	id2 := smcNewCharter(t, env2, h2, "gap two")
	server.SetDecisionGapHookForTest(t, func(kind string) {
		if kind == "charter" {
			env2.srv.RemovePasskeyForTest(env2.bootstrapPasskey.credID)
		}
	})
	if code, out := smcDecide(t, env2, h2, id2, "approve", cookie2); code != 403 || out["error"] != "unknown_credential" {
		t.Fatalf("approve with a passkey removed meanwhile: %d %v, want 403 unknown_credential", code, out)
	}

	env3 := setupCharterServer(t)
	h3 := env3.srv.Routes()
	cookie3 := signinSoftPasskey(t, env3, h3, env3.bootstrapPasskey)
	server.SetDecisionGapHookForTest(t, func(kind string) {
		if kind == "charter_create" {
			env3.srv.SuspendAgentForTest("architect", "test", "gracie")
		}
	})
	code, out := env3.post(t, h3, "POST", "/api/charters", env3.token, map[string]any{
		"rules": []string{"web-access"}, "max_workers": 5, "hours": 2, "reason": "suspended meanwhile",
	})
	if code != 403 {
		t.Fatalf("create by a supervisor suspended meanwhile: %d %v, want 403", code, out)
	}
	req := httptest.NewRequest("GET", "/api/charters", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie3})
	rec := httptest.NewRecorder()
	h3.ServeHTTP(rec, req)
	if strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Errorf("a charter was stored for the suspended supervisor: %s", rec.Body.String())
	}
}

// The same for a charter decision.
func TestCharterDecisionRechecks(t *testing.T) {
	env := setupCharterServer(t)
	h := env.srv.Routes()
	cookie := signinSoftPasskey(t, env, h, env.bootstrapPasskey)
	id := smcNewCharter(t, env, h, "recheck")
	server.SetDecisionGapHookForTest(t, func(kind string) {
		if kind == "charter" {
			env.srv.ReplacePasskeyKeyForTest(env.bootstrapPasskey.credID, "AAAA")
		}
	})
	if code, out := smcDecide(t, env, h, id, "approve", cookie); code != http.StatusForbidden || out["error"] != "unknown_credential" {
		t.Fatalf("replaced key: %d %v, want 403 unknown_credential", code, out)
	}

	env2 := setupCharterServer(t)
	h2 := env2.srv.Routes()
	cookie2 := signinSoftPasskey(t, env2, h2, env2.bootstrapPasskey)
	id2 := smcNewCharter(t, env2, h2, "recheck two")
	server.SetDecisionGapHookForTest(t, func(kind string) {
		if kind == "charter" {
			env2.srv.DropSessionsForTest()
		}
	})
	if code, out := smcDecide(t, env2, h2, id2, "approve", cookie2); code != http.StatusUnauthorized {
		t.Fatalf("ended session: %d %v, want 401", code, out)
	}
}
