package server_test

// Tests for applying a policy is all-or-nothing and the history
// directory is created at startup.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/policy"
	"github.com/ajahq/aja/internal/server"
)

// getPolicyJSON fetches GET /api/policy with the session cookie and returns
// the raw body.
func getPolicyJSON(t *testing.T, h http.Handler, cookie string) []byte {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/policy", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/policy: %d %s", rec.Code, rec.Body.String())
	}
	return rec.Body.Bytes()
}

// TestPolicyHistoryDirCreatedAtStartup: a config whose policy_history_dir
// points at a not-yet-existing subdirectory of the temp dir; New succeeds
// and the directory exists with mode 0700.
func TestPolicyHistoryDirCreatedAtStartup(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	dir := filepath.Dir(env.policyPath)
	newHist := filepath.Join(dir, "does-not-exist-yet")

	cfgPath := filepath.Join(dir, "poc.json")
	cfgRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["policy_history_dir"] = newHist
	cfgRaw, err = json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath2 := filepath.Join(dir, "poc2.json")
	if err := os.WriteFile(cfgPath2, cfgRaw, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(cfgPath2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.New(c); err != nil {
		t.Fatalf("New: %v", err)
	}
	fi, err := os.Stat(newHist)
	if err != nil {
		t.Fatalf("history dir not created: %v", err)
	}
	if fi.Mode().Perm() != 0700 {
		t.Fatalf("history dir mode = %v, want 0700", fi.Mode().Perm())
	}
}

// TestPolicyApplySuccess: propose and approve a change; afterwards the
// policy file holds the new text, history.json has the new entry,
// 000002.aja exists, the in-memory version is 2 and evaluation uses the new
// rules.
func TestPolicyApplySuccess(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	id := createProposal(t, env, h, cookie, "apply-success")
	code, out := approveProposal(t, env, h, cookie, id)
	if code != 200 || out["state"] != "applied" {
		t.Fatalf("approve: %d %v", code, out)
	}

	// The in-memory version is 2 and the served text carries the change.
	var pol struct {
		Version int    `json:"version"`
		Text    string `json:"text"`
	}
	if err := json.Unmarshal(getPolicyJSON(t, h, cookie), &pol); err != nil {
		t.Fatal(err)
	}
	if pol.Version != 2 {
		t.Fatalf("version = %d, want 2", pol.Version)
	}
	if !strings.Contains(pol.Text, "apply-success") {
		t.Fatalf("served policy text does not contain the new description")
	}

	// The policy file holds the new text (byte-identical to the served one).
	pf, err := os.ReadFile(env.rulesPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(pf) != pol.Text {
		t.Fatalf("policy file does not hold the new text")
	}

	// history.json has the new entry and 000002.aja exists.
	histDir := filepath.Join(filepath.Dir(env.policyPath), "policy-history")
	hf, err := os.ReadFile(filepath.Join(histDir, "history.json"))
	if err != nil {
		t.Fatal(err)
	}
	var hist []map[string]any
	if err := json.Unmarshal(hf, &hist); err != nil {
		t.Fatal(err)
	}
	if len(hist) != 1 || hist[0]["version"] != float64(2) || hist[0]["summary"] != "apply-success" {
		t.Fatalf("history = %v", hist)
	}
	if _, err := os.Stat(filepath.Join(histDir, "000002.aja")); err != nil {
		t.Fatalf("000002.aja missing: %v", err)
	}

	// Evaluation uses the new rules: a new request is evaluated under
	// policy version 2.
	code, out = createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create request under new policy: %d %v", code, out)
	}
	rid, _ := out["id"].(string)
	gb, _ := getGrant(t, env, h, rid)
	var g struct {
		PolicyVersion int `json:"policy_version"`
	}
	if err := json.Unmarshal(gb, &g); err != nil {
		t.Fatal(err)
	}
	if g.PolicyVersion != 2 {
		t.Fatalf("request evaluated under policy version %d, want 2", g.PolicyVersion)
	}
}

// TestPolicyApplyHistoryWriteFails: with a read-only history dir the
// approval returns 500, the policy file is byte-identical to before, the
// version is unchanged, the pending request is not cancelled and the
// proposal is stale (a second approval returns 409 stale).
func TestPolicyApplyHistoryWriteFails(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("running as root; read-only dirs are not enforced")
	}
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	histDir := filepath.Join(filepath.Dir(env.policyPath), "policy-history")
	if err := os.Chmod(histDir, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(histDir, 0700) })

	// The pending request created before the approval.
	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	rid, _ := out["id"].(string)

	before, err := os.ReadFile(env.rulesPath())
	if err != nil {
		t.Fatal(err)
	}

	id := createProposal(t, env, h, cookie, "will-fail")
	code, out = approveProposal(t, env, h, cookie, id)
	if code != 500 {
		t.Fatalf("approve with read-only history dir: %d %v, want 500", code, out)
	}
	if out["error"] != "internal" {
		t.Fatalf("error = %v, want internal", out["error"])
	}

	// The policy file is byte-identical to before.
	after, err := os.ReadFile(env.rulesPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("policy file changed after failed apply")
	}

	// The version is unchanged and the pending request is still pending.
	var pol struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(getPolicyJSON(t, h, cookie), &pol); err != nil {
		t.Fatal(err)
	}
	if pol.Version != 1 {
		t.Fatalf("version = %d, want 1", pol.Version)
	}
	st := env.get(t, h, rid)
	if st["state"] != "pending" {
		t.Fatalf("request state = %v, want pending", st["state"])
	}

	// The proposal is now stale: a second approval returns 409 stale.
	code, out = approveProposal(t, env, h, cookie, id)
	if code != 409 {
		t.Fatalf("second approval: %d %v, want 409", code, out)
	}
	if out["error"] != "stale" {
		t.Fatalf("error = %v, want stale", out["error"])
	}
}

// TestPolicyApplyCompileFails: applyProposal with text that parses but does
// not compile under the ceilings (a rule with a login the config does not
// allow) returns an error and changes nothing: the policy file, history and
// the in-memory policy state are unchanged.
func TestPolicyApplyCompileFails(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	// Ensure the history file exists (fresh server: history is empty).
	if _, err := os.Stat(filepath.Join(filepath.Dir(env.policyPath), "policy-history", "history.json")); os.IsNotExist(err) {
		if err := os.WriteFile(filepath.Join(filepath.Dir(env.policyPath), "policy-history", "history.json"), []byte("[]\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	before, err := os.ReadFile(env.rulesPath())
	if err != nil {
		t.Fatal(err)
	}
	histBefore, err := os.ReadFile(filepath.Join(filepath.Dir(env.policyPath), "policy-history", "history.json"))
	if err != nil {
		t.Fatal(err)
	}
	var beforePol struct {
		Version int    `json:"version"`
		Text    string `json:"text"`
		SHA256  string `json:"sha256"`
	}
	if err := json.Unmarshal(getPolicyJSON(t, h, cookie), &beforePol); err != nil {
		t.Fatal(err)
	}

	// A rule with a login the config does not allow (web1 has deploy and
	// readonly only): it parses but does not compile under the ceilings.
	text := `group "ops" {
  members = ["gracie", "alice"]
}

group "security" {
  members = ["bob"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "bad-login" {
  ssh {
    hosts  = ["web1"]
    logins = ["not-a-login"]
  }
  max_ttl = "1h"
  approvers = ["ops"]
}
`
	parsed, perr := policy.Parse([]byte(text))
	if perr != nil {
		t.Fatalf("text should parse: %v", perr)
	}
	// The ceilings are the ones the server uses: host web1 with the
	// configured logins.
	ceil := policy.Ceilings{
		MaxTTL:    3600,
		K8sMaxTTL: 3600,
		Agents:    []string{"assistant"},
		Hosts:     []policy.HostCeiling{{Name: "web1", Logins: []string{"deploy", "readonly"}}},
	}
	if _, errs := policy.Compile(parsed, ceil); len(errs) == 0 {
		t.Fatalf("text should not compile under the ceilings")
	}

	// Call applyProposal directly with the non-compiling text.
	if err := env.srv.ApplyProposalForTest("pol_test123", text, []string{"gracie"}); err == nil {
		t.Fatalf("applyProposal with non-compiling text: want error, got nil")
	}

	// The policy file and history are byte-identical; the in-memory state is
	// unchanged.
	after, err := os.ReadFile(env.rulesPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("policy file changed after failed apply")
	}
	histAfter, err := os.ReadFile(filepath.Join(filepath.Dir(env.policyPath), "policy-history", "history.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(histBefore) != string(histAfter) {
		t.Fatalf("history changed after failed apply")
	}
	var afterPol struct {
		Version int    `json:"version"`
		Text    string `json:"text"`
		SHA256  string `json:"sha256"`
	}
	if err := json.Unmarshal(getPolicyJSON(t, h, cookie), &afterPol); err != nil {
		t.Fatal(err)
	}
	if afterPol.Version != beforePol.Version || afterPol.Text != beforePol.Text || afterPol.SHA256 != beforePol.SHA256 {
		t.Fatalf("policy state changed: v%d/%q vs v%d/%q", afterPol.Version, afterPol.Text, beforePol.Version, beforePol.Text)
	}
}

// TestProposalDiffAgainstCanonicalBase: the rules file carries a comment line
// (an operator edited it by hand); Format drops it. A proposal that adds a
// duration to a rule must yield a diff whose only +/- lines are the old and
// the new duration line: the diff is computed against the
// canonical form of the text in force, not the raw file text.
func TestProposalDiffAgainstCanonicalBase(t *testing.T) {
	for _, name := range []string{policy.TextRules} {
		t.Run(name, func(t *testing.T) {
			e := policyCrashSetup(t)
			path := filepath.Join(e.dir, name+".aja")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, append(raw, []byte("// a comment that Format() drops\n")...), 0600); err != nil {
				t.Fatal(err)
			}
			e = e.mustRestart(t)
			cookie := e.cookie

			var pol struct {
				Version   int    `json:"version"`
				Text      string `json:"text"`
				Canonical string `json:"canonical"`
			}
			req := httptest.NewRequest("GET", "/api/policy?text="+name, nil)
			req.Header.Set("Cookie", "aja_session="+cookie)
			rec := httptest.NewRecorder()
			e.h.ServeHTTP(rec, req)
			if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(pol.Text, "a comment that Format() drops") {
				t.Fatal("served text lost the comment")
			}
			if strings.Contains(pol.Canonical, "a comment that Format() drops") {
				t.Fatal("canonical form still contains the comment")
			}

			// A change of one line: the max_ttl of the rule.
			var lines []string
			changed := false
			for _, l := range strings.Split(pol.Canonical, "\n") {
				if !changed && strings.Contains(l, "max_ttl") && strings.Contains(l, `"1h"`) {
					l = strings.Replace(l, `"1h"`, `"30m"`, 1)
					changed = true
				}
				lines = append(lines, l)
			}
			if !changed {
				t.Fatalf("no max_ttl of 1h in\n%s", pol.Canonical)
			}
			text := strings.Join(lines, "\n")
			code, out := proposeText(t, e.h, cookie, name, text, "describe")
			if code != 201 {
				t.Fatalf("create proposal: %d %v", code, out)
			}
			id, _ := out["id"].(string)
			createDiff, _ := json.Marshal(out["diff"])
			var diff []diffLine
			_ = json.Unmarshal(createDiff, &diff)
			checkDiffAgainstCanonical(t, diff)

			// The list-proposals diff is computed against the canonical base too.
			var list []struct {
				ID   string     `json:"id"`
				Diff []diffLine `json:"diff"`
			}
			req = httptest.NewRequest("GET", "/api/policy/proposals", nil)
			req.Header.Set("Cookie", "aja_session="+cookie)
			rec = httptest.NewRecorder()
			e.h.ServeHTTP(rec, req)
			if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
				t.Fatal(err)
			}
			diff = nil
			for _, p := range list {
				if p.ID == id {
					diff = p.Diff
				}
			}
			if len(diff) == 0 {
				t.Fatalf("proposal %s not in the list", id)
			}
			checkDiffAgainstCanonical(t, diff)
		})
	}
}

// diffLine is one line of a proposal diff response.
type diffLine struct {
	Op   string `json:"op"`
	Text string `json:"text"`
}

// checkDiffAgainstCanonical asserts that the only +/- lines of the diff are
// the old and the new max_ttl line.
func checkDiffAgainstCanonical(t *testing.T, diff []diffLine) {
	t.Helper()
	plus, minus := []string{}, []string{}
	for _, d := range diff {
		switch d.Op {
		case "+":
			plus = append(plus, d.Text)
		case "-":
			minus = append(minus, d.Text)
		case "=":
			if strings.Contains(d.Text, "a comment that Format() drops") {
				t.Fatalf("diff kept the comment line: %q", d.Text)
			}
		}
	}
	if len(plus) != 1 || !strings.Contains(plus[0], `"30m"`) {
		t.Fatalf("plus lines = %q, want exactly the new max_ttl line", plus)
	}
	if len(minus) != 1 || !strings.Contains(minus[0], `"1h"`) {
		t.Fatalf("minus lines = %q, want exactly the old max_ttl line", minus)
	}
}
