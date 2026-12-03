package server_test

import (
	"encoding/json"
	"fmt"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/policy"
	"github.com/ajahq/aja/internal/server"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Applying a policy survives a crash at any point. applyProposal
// writes the version file NNNNNN.aja, the policy file, history.json, then
// memory and the state file; these tests stop an apply at each of those
// points (a test hook that panics, or files written the way the apply
// writes them) and start the server again on the same directory. After
// any crash the version label, history.json and the enforced text agree,
// a request the apply cancelled stays cancelled, and a standing approval
// the apply revoked grants nothing.

// policyCrashEnv is a two-person server with the standing policy (solo-rule,
// standing approvals allowed), its directory and gracie's session.
type policyCrashEnv struct {
	env    *testEnv
	h      http.Handler
	cookie string
	dir    string
}

// policyCrashOwned gives a policy text of the standing fixtures an owner (gracie)
// and turns the two-person rule off: a new approve rule makes access easier
// and needs an owner, and gracie is the one person who signs here.
func policyCrashOwned(text string) string {
	if strings.Contains(text, "roles {") {
		return text
	}
	return strings.Replace(text, "settings {", "roles {\n  owners = [\"gracie\"]\n}\n\nsettings {\n  two_person       = false", 1)
}

// policyCrashSetup builds the server; the policy in force is testPolicyStanding
// at version 1 with no history.
func policyCrashSetup(t *testing.T) *policyCrashEnv {
	t.Helper()
	old := policyFor
	policyFor = func(t *testing.T) string { return policyCrashOwned(testPolicyStanding) }
	t.Cleanup(func() { policyFor = old })
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	return &policyCrashEnv{
		env:    env,
		h:      h,
		cookie: signinSoftPasskey(t, env, h, gracieKey(t, env)),
		dir:    filepath.Dir(env.policyPath),
	}
}

// restart starts a server again on the same directory (a restart after a
// crash) and returns it, or the error New returned.
func (e *policyCrashEnv) restart(t *testing.T) (*policyCrashEnv, error) {
	t.Helper()
	c, err := config.Load(filepath.Join(e.dir, "poc.json"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.New(c)
	if err != nil {
		return nil, err
	}
	env := &testEnv{
		srv:        s,
		regToken:   s.RegistrationToken(),
		token:      e.env.token,
		agentPub:   e.env.agentPub,
		agentPriv:  e.env.agentPriv,
		policyPath: e.env.policyPath,
		auditFile:  e.env.auditFile,
	}
	h := s.Routes()
	return &policyCrashEnv{
		env:    env,
		h:      h,
		cookie: signinSoftPasskey(t, env, h, gracieKey(t, env)),
		dir:    e.dir,
	}, nil
}

// mustRestart is restart for the cases where the server must come back.
func (e *policyCrashEnv) mustRestart(t *testing.T) *policyCrashEnv {
	t.Helper()
	ne, err := e.restart(t)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	return ne
}

// policy returns the version and the text of the policy in force.
func (e *policyCrashEnv) policy(t *testing.T) (int, string) {
	t.Helper()
	var pol struct {
		Version int    `json:"version"`
		Text    string `json:"text"`
	}
	if err := json.Unmarshal(getPolicyJSON(t, e.h, e.cookie), &pol); err != nil {
		t.Fatal(err)
	}
	return pol.Version, pol.Text
}

// history returns GET /api/policy/history.
func (e *policyCrashEnv) history(t *testing.T) []map[string]any {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/policy/history", nil)
	req.Header.Set("Cookie", "aja_session="+e.cookie)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/policy/history: %d %s", rec.Code, rec.Body.String())
	}
	var out []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// standings returns the number of standing approvals GET /api/standing
// lists.
func (e *policyCrashEnv) standings(t *testing.T) int {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/standing", nil)
	req.Header.Set("Cookie", "aja_session="+e.cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/standing: %d %s", rec.Code, rec.Body.String())
	}
	var list []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	return len(list)
}

// standingApprove creates a request for "echo hello" and approves it with a
// standing approval of one hour: later identical requests are approved at
// once.
func (e *policyCrashEnv) standingApprove(t *testing.T) {
	t.Helper()
	code, out := createRequest(t, e.env, e.h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	_, gb := getGrantJSON(t, e.env, e.h, id)
	if code, out := approveWithStanding(t, e.env, e.h, id, gb, 3600); code != 200 {
		t.Fatalf("standing approve: %d %v", code, out)
	}
}

// pendingRequest creates a request the standing does not cover (another
// command) and returns its id; it is pending.
func (e *policyCrashEnv) pendingRequest(t *testing.T) string {
	t.Helper()
	code, out := createRequest(t, e.env, e.h, map[string]any{"login": "readonly", "command": "ls -l"})
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("state = %v, want pending", out["state"])
	}
	id, _ := out["id"].(string)
	return id
}

// matchingRequestState creates a request identical to the standing-approved
// one and returns its state: "approved" when a standing approval covers it,
// "pending" otherwise.
func (e *policyCrashEnv) matchingRequestState(t *testing.T) string {
	t.Helper()
	code, out := createRequest(t, e.env, e.h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	st, _ := out["state"].(string)
	return st
}

// propose creates a proposal with the given text from the version in force
// and returns its id.
func (e *policyCrashEnv) propose(t *testing.T, text, summary string) string {
	t.Helper()
	version, _ := e.policy(t)
	text = rulesOfLegacy(t, e.h, e.cookie, policyCrashOwned(text))
	body := fmt.Sprintf(`{"text":%s,"base_version":%d,"summary":%q}`, jsonQuote(text), version, summary)
	req := httptest.NewRequest("POST", "/api/policy/proposals", strings.NewReader(body))
	req.Header.Set("Cookie", "aja_session="+e.cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 201 {
		t.Fatalf("create proposal: %d %s", rec.Code, rec.Body.String())
	}
	var pr struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pr); err != nil {
		t.Fatal(err)
	}
	return pr.ID
}

// apply proposes text and approves it (gracie's signature is enough under
// the standing policy); it returns the approval response.
func (e *policyCrashEnv) apply(t *testing.T, text, summary string) (int, map[string]any) {
	t.Helper()
	id := e.propose(t, text, summary)
	return approveProposal(t, e.env, e.h, e.cookie, id)
}

// mustApply is apply for the applies that must succeed.
func (e *policyCrashEnv) mustApply(t *testing.T, text, summary string) {
	t.Helper()
	if code, out := e.apply(t, text, summary); code != 200 || out["state"] != "applied" {
		t.Fatalf("apply %q: %d %v", summary, code, out)
	}
}

// policyCrashSentinel is the panic value of a simulated crash.
type policyCrashSentinel struct{ step string }

// crashAt makes the next apply crash (panic) right before the given write
// step; the handler holds the lock when it dies, so the crashed server is
// not used again: the test restarts on the directory.
func (e *policyCrashEnv) crashAt(t *testing.T, step string) {
	t.Helper()
	server.SetApplyStepHookForTest(t, func(s string) error {
		if s == step {
			panic(policyCrashSentinel{step})
		}
		return nil
	})
}

// mustCrash runs fn, which must die with the simulated crash.
func mustCrash(t *testing.T, fn func()) {
	t.Helper()
	defer func() {
		r := recover()
		if _, ok := r.(policyCrashSentinel); !ok {
			t.Fatalf("the apply did not crash at the hook: %v", r)
		}
	}()
	fn()
}

// versionFile reads NNNNNN.aja of version from the history dir.
func (e *policyCrashEnv) versionFile(t *testing.T, version int) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.dir, "policy-history", fmt.Sprintf("%06d.aja", version)))
	if err != nil {
		t.Fatalf("version file %d: %v", version, err)
	}
	return string(b)
}

// policyFile reads the policy file.
func (e *policyCrashEnv) policyFile(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(e.env.rulesPath())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// checkConsistent checks the invariant on a server that came back: the
// version it reports is the version of the latest history entry, and the
// text it serves is the policy file and the version file of that version.
// wantRule names a rule only the expected text has (a proposal's text is
// canonicalised when it is created, so it is compared by content).
func (e *policyCrashEnv) checkConsistent(t *testing.T, wantVersion int, wantRule string) {
	t.Helper()
	version, text := e.policy(t)
	if version != wantVersion {
		t.Errorf("version = %d, want %d", version, wantVersion)
	}
	if !strings.Contains(text, "rule "+strconv.Quote(wantRule)) {
		t.Errorf("served text (version %d) has no rule %q", version, wantRule)
	}
	if pf := e.policyFile(t); pf != text {
		t.Errorf("policy file differs from the served text")
	}
	hist := e.history(t)
	if version > 1 || len(hist) > 0 {
		if n := len(hist); n == 0 || hist[n-1]["version"] != float64(version) {
			t.Errorf("history = %v, want its last entry at version %d", hist, version)
		}
		if vf := e.versionFile(t, version); vf != text {
			t.Errorf("version file %06d.aja differs from the served text", version)
		}
	}
}

// requestCancelled checks that the stored request is cancelled with the
// reason policy_changed (the agent's GET does not carry the reason).
func (e *policyCrashEnv) requestCancelled(t *testing.T, rid string) {
	t.Helper()
	rec := e.env.srv.RequestForTest(rid)
	if rec == nil {
		t.Errorf("request %s is gone after the restart", rid)
		return
	}
	reason := rec.CancelReasonForTest()
	if rec.StateForTest() != "cancelled" || reason == nil || *reason != "policy_changed" {
		t.Errorf("request after the restart = %s/%v, want cancelled/policy_changed", rec.StateForTest(), reason)
	}
}

// TestPolicyCrashRevokedStandingStaysRevokedAfterRestart: an
// applied proposal revokes the standing approvals and cancels the pending
// requests; after a restart from the files on disk the standing is gone and
// the request is still cancelled (the apply writes the state file).
func TestPolicyCrashRevokedStandingStaysRevokedAfterRestart(t *testing.T) {
	e := policyCrashSetup(t)
	e.standingApprove(t)
	rid := e.pendingRequest(t)
	if n := e.standings(t); n != 1 {
		t.Fatalf("standings before the apply = %d, want 1", n)
	}

	e.mustApply(t, testPolicyStandingDeny, "deny")
	if n := e.standings(t); n != 0 {
		t.Fatalf("standings after the apply = %d, want 0", n)
	}

	e = e.mustRestart(t)
	e.checkConsistent(t, 2, "deny-cmd")
	if n := e.standings(t); n != 0 {
		t.Errorf("standings after the restart = %d, want 0: the revocation was not written to the state file", n)
	}
	// The pending request is not under the deny rule: it stays pending, and
	// stays so after the restart.
	if rec := e.env.srv.RequestForTest(rid); rec == nil || rec.StateForTest() != "pending" {
		t.Errorf("request after the restart is not pending")
	}
	// A new request the standing covered is refused outright: the deny rule
	// wins at submission.
	if code, out := createRequest(t, e.env, e.h, nil); code != 403 {
		t.Errorf("request under the deny rule: %d %v, want 403", code, out)
	}
}

// TestPolicyCrashCrashAtEachStep: the apply crashes before each write step
// (after the steps before it), the server restarts on the directory, and
// the version, history and text agree. The apply is the second one when
// prior is 1, so history.json is there before the crash.
func TestPolicyCrashCrashAtEachStep(t *testing.T) {
	// A second policy text the first apply moves to, so a crash in the
	// second apply has a history entry to compare with.
	textB := testPolicyStandingTwoRules
	textC := testPolicyStandingDeny
	for _, tc := range []struct {
		step    string
		prior   int
		applied bool // the crashed apply is in force after the restart
	}{
		{"policy_file", 0, false},
		{"history", 0, true},
		{"state", 0, true},
		{"policy_file", 1, false},
		{"history", 1, true},
		{"state", 1, true},
	} {
		t.Run(fmt.Sprintf("%s/prior=%d", tc.step, tc.prior), func(t *testing.T) {
			e := policyCrashSetup(t)
			oldRule := "solo-rule"
			if tc.prior == 1 {
				e.mustApply(t, textB, "two rules")
				oldRule = "other-rule"
			}
			e.standingApprove(t)
			rid := e.pendingRequest(t)
			oldVersion, _ := e.policy(t)

			e.crashAt(t, tc.step)
			mustCrash(t, func() { e.apply(t, textC, "deny") })
			server.SetApplyStepHookForTest(t, nil)

			e = e.mustRestart(t)
			if tc.applied {
				e.checkConsistent(t, oldVersion+1, "deny-cmd")
				// The pending request was cancelled by the apply; the
				// crash came before or after the state write, and either
				// way the restart does not bring it back as pending.
				e.requestCancelled(t, rid)
				// The standing was revoked: it grants nothing under the
				// new version (the deny rule refuses the request anyway;
				// the standing's version no longer matches either).
				if code, out := createRequest(t, e.env, e.h, nil); code != 403 {
					t.Errorf("request under the deny rule: %d %v, want 403", code, out)
				}
				if tc.step == "history" {
					hist := e.history(t)
					if last := hist[len(hist)-1]; last["summary"] != "recovered after restart" {
						t.Errorf("last history entry = %v, want summary \"recovered after restart\"", last)
					}
				}
			} else {
				// Nothing was applied: the old version, text and pending
				// request are as before, and the standing still approves.
				e.checkConsistent(t, oldVersion, oldRule)
				if _, text := e.policy(t); strings.Contains(text, "deny-cmd") {
					t.Errorf("the crashed apply's text is in force")
				}
				st := e.env.get(t, e.h, rid)
				if st["state"] != "pending" {
					t.Errorf("request after the restart = %v, want pending", st["state"])
				}
				if n := e.standings(t); n != 1 {
					t.Errorf("standings after the restart = %d, want 1", n)
				}
				if st := e.matchingRequestState(t); st != "approved" {
					t.Errorf("matching request = %s, want approved by the standing", st)
				}
				// The stray version file of the crashed apply does not get
				// in the way of the next one.
				e.mustApply(t, textC, "deny")
				e.checkConsistent(t, oldVersion+1, "deny-cmd")
			}
		})
	}
}

// TestPolicyCrashRecoversAfterCrashBeforeHistoryWrite: the files
// as applyProposal leaves them when it dies after the policy file write and
// before the history.json write (written by hand here, so this test runs
// against any build): the server starts with version N+1, the new text and
// a "recovered after restart" history entry, both without a history.json
// (N = 1) and with one (N = 2).
func TestPolicyCrashRecoversAfterCrashBeforeHistoryWrite(t *testing.T) {
	for _, prior := range []int{0, 1} {
		t.Run(fmt.Sprintf("prior=%d", prior), func(t *testing.T) {
			e := policyCrashSetup(t)
			if prior == 1 {
				e.mustApply(t, testPolicyStandingTwoRules, "two rules")
			}
			rid := e.pendingRequest(t)
			n, _ := e.policy(t)
			if err := e.env.srv.WriteStateForTest(); err != nil {
				t.Fatal(err)
			}

			// The crash: version file N+1 and the policy file hold the new
			// text; history.json and the state file are from before.
			newText := testPolicyStandingDeny
			histDir := filepath.Join(e.dir, "policy-history")
			if err := os.WriteFile(filepath.Join(histDir, fmt.Sprintf("%06d.aja", n+1)), []byte(server.RulesTextForTest(newText)), 0600); err != nil {
				t.Fatal(err)
			}
			// The apply writes the version file of every text.
			e.writeVersionFilesOfOthers(t, n+1, policy.TextRules)
			if err := os.WriteFile(e.env.rulesPath(), []byte(server.RulesTextForTest(newText)), 0600); err != nil {
				t.Fatal(err)
			}

			e = e.mustRestart(t)
			e.checkConsistent(t, n+1, "deny-cmd")
			hist := e.history(t)
			if len(hist) != prior+1 {
				t.Fatalf("history = %v, want %d entries", hist, prior+1)
			}
			last := hist[len(hist)-1]
			if last["version"] != float64(n+1) || last["summary"] != "recovered after restart" {
				t.Errorf("last history entry = %v, want version %d, summary \"recovered after restart\"", last, n+1)
			}
			// The recovered version is in the audit log (found in review),
			// exactly once, also after a second restart.
			countRecovered := func() int {
				c := 0
				for _, ev := range readAuditEvents(t, e.env) {
					if ev["event"] == "policy_applied" && ev["id"] == "recovered" && ev["agent"] == fmt.Sprintf("v%d", n+1) {
						c++
					}
				}
				return c
			}
			if c := countRecovered(); c != 1 {
				t.Errorf("recovered policy_applied events = %d, want 1", c)
			}
			// history.json was rewritten: a second restart recovers nothing
			// more.
			e = e.mustRestart(t)
			if c := countRecovered(); c != 1 {
				t.Errorf("recovered policy_applied events after a second restart = %d, want 1", c)
			}
			e.checkConsistent(t, n+1, "deny-cmd")
			if hist := e.history(t); len(hist) != prior+1 {
				t.Errorf("history after the second restart = %v, want %d entries", hist, prior+1)
			}
			// The request made under version N is cancelled: its policy
			// version is not the one in force.
			e.requestCancelled(t, rid)
		})
	}
}

// TestPolicyCrashRefusesAPolicyFileOfNoVersion: a policy file
// whose text is neither the latest history version nor version N+1 (it was
// changed outside an apply) stops the server with an error that names the
// policy file and the version file. The same goes for what the old write
// order left after a crash: history.json at N+1 and the policy file still
// at N (the server must not report N+1 while enforcing N).
func TestPolicyCrashRefusesAPolicyFileOfNoVersion(t *testing.T) {
	t.Run("changed outside an apply", func(t *testing.T) {
		e := policyCrashSetup(t)
		e.mustApply(t, testPolicyStandingTwoRules, "two rules")
		if err := os.WriteFile(e.env.rulesPath(), []byte(server.RulesTextForTest(testPolicyStandingDeny)), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := e.restart(t)
		if err == nil {
			t.Fatal("the server started with a policy file that matches no version")
		}
		versionFile := filepath.Join(e.dir, "policy-history", "000002.aja")
		if !strings.Contains(err.Error(), e.env.rulesPath()) || !strings.Contains(err.Error(), versionFile) {
			t.Errorf("error = %q, want it to name %s and %s", err, e.env.rulesPath(), versionFile)
		}
	})
	t.Run("history ahead of the policy file", func(t *testing.T) {
		e := policyCrashSetup(t)
		e.mustApply(t, testPolicyStandingTwoRules, "two rules")
		// Version 3 is in history.json and the version file; the policy
		// file was not written.
		histDir := filepath.Join(e.dir, "policy-history")
		if err := os.WriteFile(filepath.Join(histDir, "000003.aja"), []byte(server.RulesTextForTest(testPolicyStandingDeny)), 0600); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(histDir, "history.json"))
		if err != nil {
			t.Fatal(err)
		}
		var hist []map[string]any
		if err := json.Unmarshal(raw, &hist); err != nil {
			t.Fatal(err)
		}
		// The version files of the other two texts exist for version 3 (an apply
		// writes all three before it writes a text file).
		for _, name := range []string{"people", "targets"} {
			cur, err := os.ReadFile(filepath.Join(e.dir, name+".aja"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(e.dir, name+"-history", "000003.aja"), cur, 0600); err != nil {
				t.Fatal(err)
			}
		}
		hist = append(hist, map[string]any{"version": 3, "applied_at": 1, "applied_by": []string{}, "proposal_id": "p", "summary": "lost"})
		raw, err = json.Marshal(hist)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(histDir, "history.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		_, err = e.restart(t)
		if err == nil {
			t.Fatal("the server started reporting version 3 with the text of version 2")
		}
		if !strings.Contains(err.Error(), e.env.rulesPath()) || !strings.Contains(err.Error(), filepath.Join(histDir, "000003.aja")) {
			t.Errorf("error = %q, want it to name the policy file and 000003.aja", err)
		}
	})
}

// TestPolicyCrashHistoryWriteFailureRestoresThePolicyFile: when history.json
// cannot be written after the policy file was, the apply fails, the old
// policy file is restored and nothing changes: the version, the pending
// request and the standing approval; a restart agrees.
func TestPolicyCrashHistoryWriteFailureRestoresThePolicyFile(t *testing.T) {
	e := policyCrashSetup(t)
	e.standingApprove(t)
	rid := e.pendingRequest(t)
	before := e.policyFile(t)

	server.SetApplyStepHookForTest(t, func(step string) error {
		if step == "history" {
			return fmt.Errorf("injected: history.json write failed")
		}
		return nil
	})
	code, out := e.apply(t, testPolicyStandingDeny, "deny")
	if code != http.StatusInternalServerError || out["error"] != "internal" {
		t.Fatalf("approve with a failing history write: %d %v, want 500 internal", code, out)
	}
	server.SetApplyStepHookForTest(t, nil)

	if after := e.policyFile(t); after != before {
		t.Fatalf("the policy file was not restored after the failed history write")
	}
	e.checkConsistent(t, 1, "solo-rule")
	if _, text := e.policy(t); strings.Contains(text, "deny-cmd") {
		t.Errorf("the failed apply's text is in force")
	}
	if st := e.env.get(t, e.h, rid); st["state"] != "pending" {
		t.Errorf("request after the failed apply = %v, want pending", st["state"])
	}
	if n := e.standings(t); n != 1 {
		t.Errorf("standings after the failed apply = %d, want 1", n)
	}

	e = e.mustRestart(t)
	e.checkConsistent(t, 1, "solo-rule")
	if st := e.matchingRequestState(t); st != "approved" {
		t.Errorf("matching request after the restart = %s, want approved by the standing", st)
	}
	// The stray 000002.aja is overwritten by the next apply.
	e.mustApply(t, testPolicyStandingDeny, "deny")
	e.checkConsistent(t, 2, "deny-cmd")
}

// TestPolicyCrashStateWriteFailureKeepsThePolicyApplied: when the state file
// cannot be written after the policy was applied, the apply is complete: it
// answers 200, the policy is in force and audited, and a restart serves it
// with its version; the request it cancelled stays cancelled.
func TestPolicyCrashStateWriteFailureKeepsThePolicyApplied(t *testing.T) {
	e := policyCrashSetup(t)
	rid := e.pendingRequest(t)
	server.SetApplyStepHookForTest(t, func(step string) error {
		if step == "state" {
			return fmt.Errorf("injected: state write failed")
		}
		return nil
	})
	code, out := e.apply(t, testPolicyStandingDeny, "deny")
	if code != http.StatusOK || out["state"] != "applied" {
		t.Fatalf("approve with a failing state write: %d %v, want 200 applied", code, out)
	}
	server.SetApplyStepHookForTest(t, nil)
	e.checkConsistent(t, 2, "deny-cmd")
	if !hasAuditEvent(t, readAuditEvents(t, e.env), "policy_applied", func(ev map[string]any) bool {
		return ev["agent"] == "v2"
	}) {
		t.Errorf("no policy_applied audit event for v2")
	}

	e = e.mustRestart(t)
	e.checkConsistent(t, 2, "deny-cmd")
	e.requestCancelled(t, rid)
}

// TestPolicyCrashNoPlainWritesOfPolicyFiles: policy.go writes
// the policy file, the version files and history.json atomically; no
// os.WriteFile is left in it.
func TestPolicyCrashNoPlainWritesOfPolicyFiles(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile("policy.go")
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(src), "\n") {
		if strings.Contains(line, "os.WriteFile") {
			t.Errorf("policy.go:%d: os.WriteFile: %s", i+1, strings.TrimSpace(line))
		}
	}
}

// modelFile reads the file of one text (people.aja, targets.aja, rules.aja).
func (e *policyCrashEnv) modelFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.dir, name+".aja"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// writeVersionFilesOfOthers writes the version file of one version for the
// texts other than changed, from the files in force, the way an apply writes
// them before it replaces the text file.
func (e *policyCrashEnv) writeVersionFilesOfOthers(t *testing.T, version int, changed string) {
	t.Helper()
	for _, name := range []string{policy.TextPeople, policy.TextTargets} {
		if name == changed {
			continue
		}
		dir := filepath.Join(e.dir, name+"-history")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%06d.aja", version)), []byte(e.modelFile(t, name)), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestPolicyCrashEditedPeopleOrTargetsFileRefusesTheStart (M2): the integrity check
// covers the three texts. A people.aja or targets.aja that does not equal its
// version file (a hand edit, or a backup of one text) stops the start and the
// error names the text file and the version file.
func TestPolicyCrashEditedPeopleOrTargetsFileRefusesTheStart(t *testing.T) {
	for _, name := range []string{policy.TextPeople, policy.TextTargets} {
		t.Run(name, func(t *testing.T) {
			e := policyCrashSetup(t)
			e.mustApply(t, testPolicyStandingTwoRules, "two rules")
			// The server wrote the version file of version 2 for every text.
			path := filepath.Join(e.dir, name+".aja")
			vf := filepath.Join(e.dir, name+"-history", "000002.aja")
			if _, err := os.Stat(vf); err != nil {
				t.Fatalf("version file of %s missing: %v", name, err)
			}
			if _, err := e.restart(t); err != nil {
				t.Fatalf("an untouched model must start: %v", err)
			}
			if err := os.WriteFile(path, []byte(e.modelFile(t, name)+"\n# edited by hand\n"), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := e.restart(t)
			if err == nil {
				t.Fatalf("the server started with an edited %s.aja", name)
			}
			if !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), vf) {
				t.Errorf("error = %q, want it to name %s and %s", err, path, vf)
			}
		})
	}
}

// TestPolicyCrashRecoversAfterPeopleFileWrittenBeforeHistory: an apply of the
// People text that died after it replaced people.aja and before history.json
// (version files of all three texts written) starts as version N+1, with the
// new People text and a "recovered after restart" entry.
func TestPolicyCrashRecoversAfterPeopleFileWrittenBeforeHistory(t *testing.T) {
	e := policyCrashSetup(t)
	e.mustApply(t, testPolicyStandingTwoRules, "two rules")
	n, _ := e.policy(t)
	if err := e.env.srv.WriteStateForTest(); err != nil {
		t.Fatal(err)
	}
	people := e.modelFile(t, policy.TextPeople)
	if !strings.Contains(people, "team ") {
		t.Fatalf("no team in people.aja:\n%s", people)
	}
	// The texts must stay valid: use the first team block only.
	i := strings.Index(people, "team ")
	j := strings.Index(people[i:], "{\n") + i + 2
	newPeople := people[:j] + "  description = \"changed by the crashed apply\"\n" + people[j:]
	// The crash: version files of version N+1 for the three texts, and the
	// people file replaced; history.json and the state file are from before.
	histDir := filepath.Join(e.dir, "policy-history")
	if err := os.WriteFile(filepath.Join(histDir, fmt.Sprintf("%06d.aja", n+1)), []byte(e.modelFile(t, policy.TextRules)), 0600); err != nil {
		t.Fatal(err)
	}
	e.writeVersionFilesOfOthers(t, n+1, policy.TextPeople)
	if err := os.WriteFile(filepath.Join(e.dir, "people-history", fmt.Sprintf("%06d.aja", n+1)), []byte(newPeople), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.dir, "people.aja"), []byte(newPeople), 0600); err != nil {
		t.Fatal(err)
	}
	e = e.mustRestart(t)
	if v, _ := e.policy(t); v != n+1 {
		t.Fatalf("version = %d, want %d", v, n+1)
	}
	if got, _ := getText(t, e.h, e.cookie, policy.TextPeople); !strings.Contains(got, "changed by the crashed apply") {
		t.Errorf("the people text in force is not the recovered one:\n%s", got)
	}
	hist := e.history(t)
	if last := hist[len(hist)-1]; last["version"] != float64(n+1) || last["summary"] != "recovered after restart" {
		t.Errorf("last history entry = %v", last)
	}
}
