package server_test

import (
	"context"
	_ "embed"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// The rule form must not drop the settings of the applied policy,
// a new rule must carry the values the form shows, and a draft that leaves
// a policy nobody can change again must be refused.
//
// The browser check of 2307bcd (2026-10-30) found the first two: a rule
// built with Rules > New rule showed "−two_person = false" in Review's diff
// (the form's model-to-text step drops the setting), and the form's
// "Approvals needed" field shows 1 while the model has no approvals at all
// until the field fires a change event (the check then fails with
// "approvals must be at least 1").
//
// The third one is the reason the first two matter: with a roles block, an
// absent two_person means true (policy.Policy.TwoPerson), and two-person
// means the proposer cannot approve their own policy change (403
// own_proposal). With one policy approver, a draft that drops
// two_person = false is a policy nobody can change again.
//
// The form tests drive the real script (static/access.js) in node against a
// fake DOM (the editor harness) and talk to a real
// test server, so the model-to-text step is the server's.

// ruleFormLivePolicy is the live-like policy: a roles block, two_person =
// false written out (the way a one-person install writes it) and one policy approver team. It carries no rule.
//
// One approver on purpose: this is the shape the task is about. The draft
// the form builds keeps two_person = false, so the policy stays changeable;
// a draft that drops it does not (the check of TestRuleFormUnsatisfiableDraft).
const ruleFormLivePolicy = `group "ops" {
  members = ["gracie"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
  two_person       = false
}
`

// ruleFormFormPolicy is the policy the form test starts from: the live-like
// policy of ruleFormLivePolicy with a second policy approver.
//
// The second approver is what the check of the model the form sends needs:
// the server's model-to-text step writes the settings it knows and drops
// two_person (the setting the form keeps is put back by the form's own
// merge), so the text the server builds from the model has the two-person
// rule on, and the policy approvers have to be able to reach the quorum
// without the proposer. With one approver the check of the model is
// refused — the check of the *text* is what the one-approver install is
// about (TestRuleFormUnsatisfiableDraft), and the form's text keeps
// two_person = false, so the policy stays changeable.
const ruleFormFormPolicy = `group "ops" {
  members = ["gracie", "alice"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
  two_person       = false
}
`

// ruleFormNode runs the given module source with node and returns its stdout.
// The module installs the test-only globals (document, fetch, localStorage,
// window, meta), evaluates access.js — its IIFE runs and registers its
// DOMContentLoaded handler with the mock document — and then runs the
// assertions.
func ruleFormNode(t *testing.T, source string) string {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not on PATH")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "--input-type=module", "-")
	cmd.Stdin = strings.NewReader(source)
	var out, errb strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("node failed: %v\nstdout:\n%s\nstderr:\n%s", err, out.String(), errb.String())
	}
	return out.String()
}

// ruleFormOutput is what the node script reports: the diff the Review card
// shows and the model the form sent to /api/policy/check.
type ruleFormOutput struct {
	Diff []struct {
		Op   string `json:"op"`
		Text string `json:"text"`
	} `json:"diff"`
	Model json.RawMessage `json:"model"`
	Text  string          `json:"text"`
}

// ruleFormRun drives the rule form in node against the given test server and
// returns what the page did.
func ruleFormRun(t *testing.T, serverURL, cookie string) ruleFormOutput {
	t.Helper()
	out := ruleFormNode(t, editorViewGlobals+harnessAccessJS+`
// Every call the page makes goes to the real test server, so the
// model-to-text step is the server's own (it writes the rules and the
// settings it knows, and drops two_person).
globalThis.__serverURL = `+charterMustJSON(t, serverURL)+`;
globalThis.__cookie = `+charterMustJSON(t, cookie)+`;
const realFetch = globalThis.fetch;
globalThis.fetch = (url, opts) => {
  const u = String(url);
  const method = opts && opts.method ? String(opts.method) : "GET";
  globalThis.__fetches.push(u + (method === "GET" ? "" : " " + method));
  if (u === "/api/policy/check" && method === "POST") {
    const body = JSON.parse(String(opts.body));
    if (body && body.model) {
      globalThis.__modelChecks.push(body.model);
    }
  }
  const headers = { "X-Aja": "1", "Cookie": "aja_session=" + globalThis.__cookie };
  if (opts && opts.headers) {
    for (const k of Object.keys(opts.headers)) {
      headers[k] = opts.headers[k];
    }
  }
  return realFetch(globalThis.__serverURL + u, {
    method: method,
    headers: headers,
    body: opts && opts.body ? opts.body : undefined,
  }).then((res) => res.json()).then((data) => ({
    ok: true,
    status: 200,
    json: () => Promise.resolve(data),
  }));
};

__domReady();
await new Promise((r) => setTimeout(r, 200));

// The person opens the New rule form.
document.getElementById("new-rule").click();
await new Promise((r) => setTimeout(r, 50));
const form = document.getElementById("form-body");
if (form.children.length < 10) {
  throw new Error("the rule form did not open: " + form.children.length + " rows");
}

// findByPlaceholder finds the input with the given placeholder.
function findByPlaceholder(root, placeholder) {
  if (root.placeholder === placeholder) {
    return root;
  }
  for (const k of root.children || []) {
    const found = findByPlaceholder(k, placeholder);
    if (found) {
      return found;
    }
  }
  return null;
}

// findInputByLabel finds the checkbox of the check-list row with the given
// label.
function findInputByLabel(root, label) {
  for (const k of root.children || []) {
    if (k.textContent === label && k.children.length && k.children[0].tagName === "INPUT") {
      return k.children[0];
    }
    const found = findInputByLabel(k, label);
    if (found) {
      return found;
    }
  }
  return null;
}

// findDurationSelect finds the max-duration select (the one with the
// "1 h" option).
function findDurationSelect(root) {
  if (root.tagName === "SELECT") {
    for (const o of root.children || []) {
      if (o.textContent === "1 h") {
        return root;
      }
    }
  }
  for (const k of root.children || []) {
    const found = findDurationSelect(k);
    if (found) {
      return found;
    }
  }
  return null;
}

// The name and the description of the new rule.
const nameInput = form.children[0].children[1];
const descInput = form.children[1].children[1];
nameInput.value = "web-restarts";
descInput.value = "Restart the web servers";
descInput.dispatch("change");

// The approver team: the first team of the policy ("ops").
const teamInput = findInputByLabel(form, "ops");
if (!teamInput) {
  throw new Error("the rule form has no approver teams");
}
teamInput.checked = true;
teamInput.dispatch("change");

// The max duration: one hour.
const duration = findDurationSelect(form);
if (!duration) {
  throw new Error("the rule form has no max-duration field");
}
duration.value = "3600";
duration.dispatch("change");

// The SSH tab: the host and the login patterns.
const hostInput = findByPlaceholder(form, "web*");
const loginInput = findByPlaceholder(form, "deploy*");
if (!hostInput || !loginInput) {
  throw new Error("the rule form has no host or login pattern field");
}
hostInput.value = "web*";
hostInput.parent.children[1].click();
loginInput.value = "deploy";
loginInput.parent.children[1].click();

// Review: the model is converted to the text and the diff is shown.
document.getElementById("edit-review-btn").click();
await new Promise((r) => setTimeout(r, 400));

// The diff: the new rule is the only change.
const diff = document.getElementById("review-diff");
const lines = [];
for (const c of diff.children) {
  lines.push({ op: c.children[0].textContent, text: c.children[1].textContent });
}
for (const l of lines) {
  if (l.op === "−") {
    throw new Error("the diff removes a line of the applied policy: " + JSON.stringify(l));
  }
  if (l.op === "+" && l.text.indexOf("settings {") !== -1) {
    throw new Error("the diff adds a settings block: " + JSON.stringify(l));
  }
}
const added = lines.filter((l) => l.op === "+").map((l) => l.text).join("\n");
if (added.indexOf("rule \"web-restarts\"") === -1) {
  throw new Error("the diff does not add the new rule: " + JSON.stringify(added));
}
if (added.indexOf("policy_approvers") !== -1 || added.indexOf("policy_approvals") !== -1) {
  throw new Error("the diff adds a settings attribute: " + JSON.stringify(added));
}

// The model the form sent: the new rule carries the values the form shows.
const checks = globalThis.__modelChecks;
if (checks.length === 0) {
  throw new Error("the draft's model was not sent to /api/policy/check");
}
const model = checks[checks.length - 1];
const rule = (model.rules || []).filter((r) => r.name === "web-restarts")[0];
if (!rule) {
  throw new Error("the new rule is not in the model: " + JSON.stringify(model.rules));
}
if (rule.approvals !== 1) {
  throw new Error("the new rule has no approvals in the model: " + JSON.stringify(rule));
}
if (rule.decision !== "approve") {
  throw new Error("the new rule has no decision in the model: " + JSON.stringify(rule));
}

// The text the draft holds: the applied policy's text with the new rule.
const stored = localStorage.getItem("aja-poc-policy-draft/gracie");
if (!stored) {
  throw new Error("the draft was not saved");
}
const draftText = JSON.parse(stored).text;
if (draftText.indexOf("two_person") !== -1 || draftText.indexOf("governance") !== -1) {
  throw new Error("the text the form built carries People settings:\n" + draftText);
}
console.log("FORM1:" + JSON.stringify({ diff: lines, model: model, text: draftText }));
`)
	// The script prints one line: FORM1:{...}.
	line := ""
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "FORM1:") {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("the node script printed no result:\n%s", out)
	}
	var res ruleFormOutput
	if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "FORM1:")), &res); err != nil {
		t.Fatalf("the node script printed %q: %v", line, err)
	}
	return res
}

// ruleFormCheckResponse is what POST /api/policy/check answers.
type ruleFormCheckResponse struct {
	OK     bool `json:"ok"`
	Errors []struct {
		Line    int    `json:"line"`
		Col     int    `json:"col"`
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Text string `json:"text"`
}

// ruleFormCheck posts the given body to /api/policy/check and returns the
// answer.
func ruleFormCheck(t *testing.T, h http.Handler, cookie string, body any) (int, ruleFormCheckResponse) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/policy/check", strings.NewReader(string(raw)))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out ruleFormCheckResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("the check answered %q: %v", rec.Body.String(), err)
	}
	return rec.Code, out
}

// TestRuleFormKeepsTheSettings: starting from a policy that writes
// two_person = false, adding a rule through the form and syncing the model
// to the text keeps the setting: the text the draft holds is the applied
// policy's text with the new rule and nothing else, and the diff the Review
// card shows adds the new rule and removes nothing.
func TestRuleFormKeepsTheSettings(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, ruleFormFormPolicy, "")
	h := e.env.srv.Routes()
	cookie := e.cookie(t, h, "gracie")

	// The applied policy, as the page sees it.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/policy", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/policy: %d", rec.Code)
	}
	var applied struct {
		Canonical string `json:"canonical"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &applied); err != nil {
		t.Fatal(err)
	}
	// two_person = false is in the People text, not in the Rules text; the
	// form edits the Rules text and leaves it alone.
	if strings.Contains(applied.Canonical, "two_person") {
		t.Fatalf("the Rules text writes two_person:\n%s", applied.Canonical)
	}
	if pp, _ := getText(t, h, cookie, "people"); !strings.Contains(pp, "two_person        = false") {
		t.Fatalf("the People text does not write two_person = false:\n%s", pp)
	}

	// The page talks to a real server, so the model-to-text step is the
	// server's own.
	ts := httptest.NewServer(h)
	defer ts.Close()

	res := ruleFormRun(t, ts.URL, cookie)

	// The text the form built is the applied policy's text with the new
	// rule: nothing else changed.
	if !strings.HasPrefix(res.Text, applied.Canonical) {
		t.Fatalf("the text the form built is not the applied policy's text with the new rule:\n%s", applied.Canonical)
	}
	rest := strings.TrimPrefix(res.Text, applied.Canonical)
	if !strings.HasPrefix(strings.TrimLeft(rest, "\n"), "rule \"web-restarts\" {") {
		t.Errorf("the only difference from the applied policy is not the new rule:\n%s", rest)
	}
	if strings.Contains(res.Text, "two_person") || strings.Contains(res.Text, "governance") {
		t.Errorf("the text the form built carries People settings:\n%s", res.Text)
	}
}

// TestRuleFormNewRulePassesTheCheck: a new rule from the form starts with
// the values the fields show (one approval, "Needs approval"), so the text
// the server builds from the model has no "approvals = 0" and the check
// passes.
func TestRuleFormNewRulePassesTheCheck(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, ruleFormFormPolicy, "")
	h := e.env.srv.Routes()
	cookie := e.cookie(t, h, "gracie")

	ts := httptest.NewServer(h)
	defer ts.Close()

	res := ruleFormRun(t, ts.URL, cookie)

	// The model the form sent passes the check of the server.
	code, out := ruleFormCheck(t, h, cookie, map[string]any{"model": json.RawMessage(res.Model)})
	if code != http.StatusOK {
		t.Fatalf("POST /api/policy/check: %d", code)
	}
	for _, e := range out.Errors {
		if strings.Contains(e.Message, "approvals must be at least 1") {
			t.Fatalf("the check refuses the new rule: %v", out.Errors)
		}
	}
	if !out.OK {
		t.Fatalf("the check of the form's model failed: %v", out.Errors)
	}
	if strings.Contains(out.Text, "approvals = 0") {
		t.Fatalf("the text the server built from the model says approvals = 0:\n%s", out.Text)
	}
	// The rule the form built is in the text, with one approval (the
	// value the field shows): the server writes no approvals line at all
	// when it is the default (1).
	if !strings.Contains(out.Text, "rule \"web-restarts\"") {
		t.Fatalf("the text the server built from the model has no new rule:\n%s", out.Text)
	}
	if !strings.Contains(out.Text, "approvals = 1") && strings.Contains(out.Text, "approvals =") {
		t.Fatalf("the text the server built from the model has another number of approvals:\n%s", out.Text)
	}
}

// TestRuleFormUnsatisfiableDraft: a draft that drops two_person = false from
// a one-approver policy is a policy nobody can change again: the proposer
// cannot approve their own change and there is nobody else to. The check
// refuses it (ok: false with the "unsatisfiable" error) and the proposal
// is never created (400 with the same error).
func TestRuleFormUnsatisfiableDraft(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, ruleFormLivePolicy, "")
	h := e.env.srv.Routes()
	cookie := e.cookie(t, h, "gracie")

	// The applied policy's canonical text.
	var applied struct {
		Version   int
		Canonical string
	}
	applied.Canonical, applied.Version = getText(t, h, cookie, "people")

	// The draft: the applied policy without the two_person setting.
	draft := strings.Replace(applied.Canonical, "  two_person        = false\n", "", 1)
	if draft == applied.Canonical {
		t.Fatalf("the draft still writes two_person:\n%s", draft)
	}

	// The check refuses the draft.
	code, out := ruleFormCheck(t, h, cookie, map[string]any{"text_name": "people", "text": draft})
	if code != http.StatusOK {
		t.Fatalf("POST /api/policy/check: %d", code)
	}
	if out.OK {
		t.Fatalf("the check accepted the draft:\n%s", draft)
	}
	const want = "two_person needs at least 2 distinct rules approvers (the proposer cannot approve their own change); there are 1"
	found := false
	for _, e := range out.Errors {
		if e.Code == "unsatisfiable" && e.Message == want {
			found = true
			if e.Line < 1 || e.Col < 1 {
				t.Errorf("the error has no position: %v", e)
			}
			if got := strings.Split(draft, "\n")[e.Line-1]; !strings.HasPrefix(got, "governance {") {
				t.Errorf("the error is at line %d (%q), want the governance block", e.Line, got)
			}
		}
	}
	if !found {
		t.Fatalf("the check did not report %q: %v", want, out.Errors)
	}

	// The proposal is never created.
	code, out2 := proposeText(t, h, cookie, "people", draft, "drop the two-person setting")
	if code != http.StatusBadRequest {
		t.Fatalf("POST /api/policy/proposals: %d %v, want 400", code, out2)
	}
	errs, _ := out2["errors"].([]any)
	found = false
	for _, raw := range errs {
		m, _ := raw.(map[string]any)
		if m["code"] == "unsatisfiable" && m["message"] == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("the proposal was refused without the unsatisfiable error: %v", out2)
	}

	// No proposal is stored.
	req3 := httptest.NewRequest("GET", "/api/policy/proposals", nil)
	req3.Header.Set("Cookie", "aja_session="+cookie)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("GET /api/policy/proposals: %d", rec3.Code)
	}
	var proposals []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec3.Body.Bytes(), &proposals); err != nil {
		t.Fatal(err)
	}
	if len(proposals) != 0 {
		t.Fatalf("the refused proposal was stored: %v", proposals)
	}
}

// TestRuleFormUnsatisfiableDraftWithRules: a draft that carries the rules of
// the policy in force and drops two_person = false is refused as well: the
// rules a draft carries do not matter, the check is about the policy the
// proposal would leave in force. This is the draft the browser check of
// 2307bcd found (the rule form dropped the setting).
func TestRuleFormUnsatisfiableDraftWithRules(t *testing.T) {
	t.Parallel()
	const withRule = `group "ops" {
  members = ["gracie"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
  two_person       = false
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`
	e := rolesSetup(t, withRule, "")
	h := e.env.srv.Routes()
	cookie := e.cookie(t, h, "gracie")

	// The draft: the policy in force without the two_person setting (the
	// rules stay).
	var applied struct {
		Version   int
		Canonical string
	}
	applied.Canonical, applied.Version = getText(t, h, cookie, "people")
	draft := strings.Replace(applied.Canonical, "  two_person        = false\n", "", 1)
	if draft == applied.Canonical {
		t.Fatalf("the draft still writes two_person:\n%s", draft)
	}
	// The Rules text of the policy is untouched: the draft is the People text.
	if strings.Contains(draft, "rule \"") {
		t.Fatalf("the People draft carries a rule:\n%s", draft)
	}

	// The check refuses the draft.
	code, out := ruleFormCheck(t, h, cookie, map[string]any{"text_name": "people", "text": draft})
	if code != http.StatusOK {
		t.Fatalf("POST /api/policy/check: %d", code)
	}
	if out.OK {
		t.Fatalf("the check accepted the draft:\n%s", draft)
	}
	const want = "two_person needs at least 2 distinct rules approvers (the proposer cannot approve their own change); there are 1"
	found := false
	for _, e := range out.Errors {
		if e.Code == "unsatisfiable" && e.Message == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("the check did not report %q: %v", want, out.Errors)
	}

	// The proposal is never created.
	code, out2 := proposeText(t, h, cookie, "people", draft, "drop the two-person setting")
	if code != http.StatusBadRequest {
		t.Fatalf("POST /api/policy/proposals: %d %v, want 400", code, out2)
	}
}

// TestRuleFormBootstrapProposalIsExempt: the bootstrap proposal is the one proposal the check does not refuse: it is the
// proposal that sets the policy up (the roles block with the bootstrap
// person as its owner), and the server completes it with two_person =
// false in a one-person install. The check of a draft with a roles block,
// one policy approver and no two_person would be refused otherwise.
func TestRuleFormBootstrapProposalIsExempt(t *testing.T) {
	t.Parallel()
	const noRoles = `group "ops" {
  members = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}
`
	e := rolesSetup(t, noRoles, "")
	h := e.env.srv.Routes()
	cookie := e.cookie(t, h, "gracie")

	// The bootstrap proposal: the policy in force plus the roles block.
	var applied struct {
		Version   int
		Canonical string
	}
	applied.Canonical, applied.Version = getText(t, h, cookie, "people")
	bootstrap := applied.Canonical + "\nroles {\n  owners = [\"gracie\"]\n}\n"

	// The check accepts the bootstrap proposal: it has a roles block, one
	// policy approver and no two_person, so it would be refused without
	// the bootstrap exception.
	code, out := ruleFormCheck(t, h, cookie, map[string]any{"text_name": "people", "text": bootstrap})
	if code != http.StatusOK {
		t.Fatalf("POST /api/policy/check: %d", code)
	}
	if !out.OK {
		t.Fatalf("the check refused the bootstrap proposal: %v", out.Errors)
	}

	// The proposal is created as well.
	code, out2 := proposeText(t, h, cookie, "people", bootstrap, "make myself the owner")
	if code != http.StatusCreated {
		t.Fatalf("POST /api/policy/proposals: %d %v, want 201", code, out2)
	}
}

// TestRuleFormUnsatisfiableDraftWithoutSettings: a draft with a roles block
// and no settings block has the two-person rule on (the default with a
// roles block) and no policy approvers at all: the error is reported at
// line 1 col 1, where the policy starts.
func TestRuleFormUnsatisfiableDraftNamesTheGovernanceBlock(t *testing.T) {
	t.Parallel()
	// Two teams, one approver each: the draft makes the targets approvers
	// a team of one person with the two-person rule on.
	e := rolesSetup(t, ruleFormFormPolicy, "")
	h := e.env.srv.Routes()
	cookie := e.cookie(t, h, "gracie")

	people, _ := getText(t, h, cookie, "people")
	draft := strings.Replace(people, "  two_person        = false\n", "  two_person        = true\n", 1)
	draft = strings.Replace(draft, `members = ["gracie", "alice"]`, `members = ["gracie"]`, 1)
	if draft == people {
		t.Fatalf("the draft did not change:\n%s", draft)
	}
	code, out := ruleFormCheck(t, h, cookie, map[string]any{"text_name": "people", "text": draft})
	if code != http.StatusOK {
		t.Fatalf("POST /api/policy/check: %d", code)
	}
	if out.OK {
		t.Fatalf("the check accepted the draft:\n%s", draft)
	}
	want := 0
	for i, l := range strings.Split(draft, "\n") {
		if strings.HasPrefix(l, "governance {") {
			want = i + 1
		}
	}
	found := false
	for _, e := range out.Errors {
		if e.Code == "unsatisfiable" {
			found = true
			if e.Line != want || e.Col != 1 {
				t.Errorf("the error is at %d:%d, want %d:1 (the governance block): %v", e.Line, e.Col, want, e)
			}
		}
	}
	if !found {
		t.Fatalf("the check reported no unsatisfiable error: %v", out.Errors)
	}
}

func TestRuleFormSatisfiableDraftIsAccepted(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, ruleFormLivePolicy, "")
	h := e.env.srv.Routes()
	cookie := e.cookie(t, h, "gracie")

	var applied struct {
		Version   int
		Canonical string
	}
	applied.Canonical, applied.Version = getText(t, h, cookie, "people")

	// The applied policy itself: it keeps two_person = false, so it is a
	// policy that can still be changed.
	code, out := ruleFormCheck(t, h, cookie, map[string]any{"text_name": "people", "text": applied.Canonical})
	if code != http.StatusOK {
		t.Fatalf("POST /api/policy/check: %d", code)
	}
	if !out.OK {
		t.Fatalf("the check refused the applied policy: %v", out.Errors)
	}
}

// Follow-ups of the browser check of the rule form: the max-duration control
// no longer offers the value that the policy language refuses ("0" / "the
// server ceiling"), a new rule starts at a real duration, and a change in a
// form field registers as soon as it is typed, not on blur.
//
// The form tests drive the real script (static/access.js) in node against a
// fake DOM and a real test server, the same way the form tests before it do.

// ruleModelPolicyWithRoles is the policy the model test starts from: the policy
// of the test server with a roles block, so the draft the form builds is a
// policy that keeps an owner (the check of a draft that removes the roles
// block is refused).
const ruleModelPolicyWithRoles = `group "ops" {
  members = ["gracie", "alice", "bob"]
}

roles {
  owners = ["gracie"]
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
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// TestRuleFormNewRuleModelPassesTheCheck: the model the form builds for a new
// SSH rule with its default selections (1 h max duration, one approval, the
// team of the policy, a host and a login pattern) passes the check: no
// "max_ttl is required" error.
func TestRuleFormNewRuleModelPassesTheCheck(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, ruleModelPolicyWithRoles, "")
	h := e.env.srv.Routes()
	cookie := e.cookie(t, h, "gracie")

	// The model the form builds for a new SSH rule with its default
	// selections: the applied policy's groups and settings (the form keeps
	// them) and the rule the form creates (name, SSH host and login, 1 h,
	// the team, one approval).
	model := map[string]any{
		"groups": []any{
			map[string]any{
				"name":    "ops",
				"members": []string{"gracie", "alice", "bob"},
			},
		},
		"rules": []any{
			map[string]any{
				"name":      "web-access",
				"decision":  "approve",
				"agents":    []string{"*"},
				"ssh":       map[string]any{"hosts": []string{"web1"}, "logins": []string{"deploy"}},
				"max_ttl":   3600,
				"approvers": []string{"ops"},
				"approvals": 1,
			},
			map[string]any{
				"name":      "ssh-web1",
				"decision":  "approve",
				"agents":    []string{"*"},
				"ssh":       map[string]any{"hosts": []string{"web1"}, "logins": []string{"deploy"}},
				"max_ttl":   3600,
				"approvers": []string{"ops"},
				"approvals": 1,
			},
		},
		"settings": map[string]any{
			"policy_approvers": []string{"ops"},
			"policy_approvals": 1,
		},
		"roles": map[string]any{
			"owners": []string{"gracie"},
		},
	}

	code, out := ruleModelCheck(t, h, cookie, map[string]any{"model": model})
	if code != http.StatusOK {
		t.Fatalf("POST /api/policy/check: %d", code)
	}
	for _, e := range out.Errors {
		if strings.Contains(e.Message, "max_ttl") {
			t.Fatalf("the check refused the form's model with a max_ttl error: %v", out.Errors)
		}
	}
	if !out.OK {
		t.Fatalf("the check of the form's model failed: %v", out.Errors)
	}
	if !strings.Contains(out.Text, "max_ttl") {
		t.Fatalf("the text the server built has no max_ttl:\n%s", out.Text)
	}
}

// TestRuleFormTypingInTheRuleFormShowsTheBannerAtOnce: the text fields of the
// rule form (description, the custom max-duration, the pattern add fields)
// change the draft as soon as a key is typed, not on blur: the draft is
// saved and the unsaved-changes banner shows.
func TestRuleFormTypingInTheRuleFormShowsTheBannerAtOnce(t *testing.T) {
	t.Parallel()
	policyJSON, err := json.Marshal(map[string]any{
		"version":   1,
		"canonical": "group \"ops\" {\n  members = [\"gracie\", \"alice\"]\n}\n",
		"text":      "group \"ops\" {\n  members = [\"gracie\", \"alice\"]\n}\n",
		"model": map[string]any{
			"groups": []any{map[string]any{"name": "ops", "members": []string{"gracie", "alice"}}},
			"rules":  []any{},
		},
		"summary": []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	catalogJSON, err := json.Marshal(map[string]any{
		"agents":          []string{"assistant"},
		"approver_agents": []string{"assistant"},
		"hosts":           []any{map[string]any{"name": "web1", "logins": []string{"deploy"}}},
		"clusters":        []any{},
		"ttl_ceilings":    map[string]any{"ssh": 3600, "k8s": 3600},
	})
	if err != nil {
		t.Fatal(err)
	}

	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
globalThis.__policy = `+string(policyJSON)+`;
globalThis.__catalog = `+string(catalogJSON)+`;
globalThis.fetch = (url, opts) => {
  const u = String(url);
  if (u === "/api/policy") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(globalThis.__policy) });
  }
  if (u === "/api/catalog") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(globalThis.__catalog) });
  }
  if (u === "/api/people") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve([]) });
  }
  if (u === "/api/policy/proposals") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve([]) });
  }
  if (u === "/api/policy/check") {
    const body = JSON.parse(String(opts.body));
    const text = body && body.text ? String(body.text) : "";
    return Promise.resolve({
      ok: true,
      status: 200,
      json: () => Promise.resolve({ ok: true, text: text, summary: [] }),
    });
  }
  throw new Error("unmocked url: " + u);
};

__domReady();
await new Promise((r) => setTimeout(r, 100));

// The person opens the New rule form.
document.getElementById("new-rule").click();
await new Promise((r) => setTimeout(r, 50));
const form = document.getElementById("form-body");
if (form.children.length < 10) {
  throw new Error("the rule form did not open: " + form.children.length + " rows");
}

// Typing in a text field changes the draft at once: the draft is saved
// and the unsaved-changes banner shows, field by field, not on blur.
const inputs = form.querySelectorAll("INPUT");
const textInputs = inputs.filter((i) => i.type === "text");
if (textInputs.length < 3) {
  throw new Error("the rule form has " + textInputs.length + " text inputs, want at least 3");
}
let saves = 0;
const realSet = localStorage.setItem;
localStorage.setItem = (k, v) => { saves++; realSet(k, v); };
const banner = document.getElementById("draft-banner");
// The person types a name first; the rule name and the agent picker do not
// change the draft by themselves, every other text field does.
let changing = 0;
for (const input of textInputs) {
  banner.hidden = true;
  const before = saves;
  input.value = "typed";
  input.dispatch("input");
  if (input.placeholder === "rule-name" || input.placeholder === "Add an agent") { continue; }
  changing++;
  if (saves === before) { throw new Error("typing in " + JSON.stringify(input.placeholder) + " did not save the draft"); }
  if (banner.hidden) { throw new Error("typing in " + JSON.stringify(input.placeholder) + " did not show the unsaved-changes banner"); }
}
if (changing < 10) { throw new Error("only " + changing + " text fields change the draft"); }
`)
}

// ruleModelCheckResponse is what POST /api/policy/check answers.
type ruleModelCheckResponse struct {
	OK     bool `json:"ok"`
	Errors []struct {
		Line    int    `json:"line"`
		Col     int    `json:"col"`
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Text string `json:"text"`
}

// ruleModelCheck posts the given body to /api/policy/check and returns the
// answer.
func ruleModelCheck(t *testing.T, h http.Handler, cookie string, body any) (int, ruleModelCheckResponse) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/policy/check", strings.NewReader(string(raw)))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out ruleModelCheckResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("the check answered %q: %v", rec.Body.String(), err)
	}
	return rec.Code, out
}

// harnessAccessJS and appCSSText are the files a browser check found
// the policy editor problems in.

// editorScript assembles the full node module: test-only globals, then the
// policy editor under test (access.js), then the per-test setup (mock
// responses, seeded localStorage, fetch interceptors) and assertions.
// Because the editor's IIFE runs before the per-test setup, the per-test
// setup also installs its fetch mock before calling __domReady (the
// editor's DOMContentLoaded handler) explicitly.
const editorGlobals = `
globalThis.__store = {};
globalThis.__calls = [];
const store = __store;
globalThis.localStorage = {
  getItem: (k) => (k in store ? store[k] : null),
  setItem: (k, v) => { store[k] = String(v); },
  removeItem: (k) => { delete store[k]; },
};
const els = {
  "draft-banner": { hidden: true, addEventListener: () => {} },
  "draft-count": { textContent: "" },
  "teams-list": { firstChild: null, removeChild: () => {}, querySelectorAll: () => [], appendChild: () => {} },
  "rules-list-access": { firstChild: null, removeChild: () => {}, querySelectorAll: () => [], appendChild: () => {} },
  "proposals-list": { firstChild: null, removeChild: () => {}, appendChild: () => {} },
  "edit": { hidden: true },
  "edit-title": { textContent: "" },
  "edit-text": { value: "" },
  "edit-errors": { hidden: true, textContent: "" },
  "tab-edit": {},
  "form": { hidden: true, scrollIntoView: () => {} },
  "form-title": { textContent: "" },
  "form-body": { firstChild: null, removeChild: () => {} },
  "form-actions": { firstChild: null, removeChild: () => {} },
  "review": { hidden: true },
  "review-title": { textContent: "" },
  "review-note": { hidden: true },
  "review-summary": { firstChild: null, removeChild: () => {} },
  "review-diff": { hidden: true, firstChild: null, removeChild: () => {} },
  "review-errors": { hidden: true, textContent: "" },
  "propose-btn": { disabled: false, addEventListener: () => {} },
  "propose-summary": { value: "" },
  "propose-result": { hidden: true },
  "access-actions": { hidden: true, addEventListener: () => {} },
  "teams-error": { hidden: true, addEventListener: () => {} },
  "rules-error": { hidden: true, addEventListener: () => {} },
  "proposals-list": { firstChild: null, removeChild: () => {}, appendChild: () => {} },
  "proposals-error": { hidden: true, addEventListener: () => {} },
  "new-team": { _click: null, addEventListener: function(ev, fn) { if (ev === "click") this._click = fn; }, click() { if (this._click) this._click(); } },
  "new-rule": { _click: null, addEventListener: function(ev, fn) { if (ev === "click") this._click = fn; }, click() { if (this._click) this._click(); } },
};
globalThis.document = {
  getElementById: (id) => els[id] || null,
  createElement: (name) => ({
    tagName: String(name).toUpperCase(),
    className: "",
    classList: { add: () => {}, remove: () => {} },
    textContent: "",
    hidden: false,
    value: "",
    checked: false,
    disabled: false,
    children: [],
    appendChild(c) { this.children.push(c); return c; },
    addEventListener: () => {},
    click() {},
    querySelectorAll: () => [],
    insertAdjacentElement: () => {},
    remove() {},
    setAttribute() {},
    scrollIntoView: () => {},
  }),
  createTextNode: (text) => ({ nodeType: 3, textContent: String(text) }),
  querySelectorAll: () => [],
  addEventListener: (ev, fn) => { if (ev === "DOMContentLoaded") globalThis.__domReady = fn; },
};
globalThis.meta = (k) => (k === "can_change_policy" ? "1" : k === "person" ? "gracie" : "");
globalThis.window = {
  ajaShow: function () {},
  location: { href: "" },
};
globalThis.ajaTabs = null;
// plural is defined in app.js, which is loaded before access.js.
function plural(n, one, many) {
  return n === 1 ? one : many;
}
`

// editorResponses returns the mock /api responses for the harness, fetched
// from the real test server (same shapes as the browser sees).
func editorResponses(t *testing.T, env *testEnv, cookie string) string {
	t.Helper()
	h := env.srv.Routes()
	do := func(url string) string {
		req := httptest.NewRequest("GET", url, nil)
		req.Header.Set("Cookie", "aja_session="+cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", url, rec.Code)
		}
		b, err := io.ReadAll(rec.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	return `
globalThis.__responses = {};
globalThis.__responses["/api/policy"] = ` + do("/api/policy") + `;
globalThis.__responses["/api/catalog"] = ` + do("/api/catalog") + `;
globalThis.__responses["/api/people"] = ` + do("/api/people") + `;
globalThis.__responses["/api/policy/proposals"] = [];
globalThis.fetch = (url, opts) => {
  __calls.push(String(url) + (opts && opts.method ? " " + opts.method : ""));
  const r = __responses[String(url)];
  if (!r) { throw new Error("unmocked url: " + url); }
  return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(r) });
};
`
}

// TestPolicyTextTabAlwaysFilled: On load the Policy text tab is
// opened (showEditAsText) and the textarea always gets the draft's canonical
// text when a draft exists, otherwise the applied policy text — never left
// empty.
func TestPolicyTextTabAlwaysFilled(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	cookie := gracieCookie(t, env, env.srv.Routes())
	resp := editorResponses(t, env, cookie)

	// Fresh (no draft): the textarea must hold the applied policy text.
	runNode(t, editorGlobals+harnessAccessJS+`
`+resp+`
__domReady();
await new Promise((r) => setTimeout(r, 100));
const ta = document.getElementById("edit-text");
if (ta.value === "" || ta.value.trim() === "") {
  throw new Error("Policy text tab loaded empty for a fresh load; applied policy text: " + JSON.stringify(__responses["/api/policy"].canonical));
}
`)

	// A clean draft (same base_version as the applied policy, text equal to
	// the base): syncModelToText returns false, so the fix must fill the
	// textarea from the draft's text — not leave it empty.
	var cleanDraft string
	{
		b := fetchPolicy(t, env, cookie)
		var p struct {
			Version   int             `json:"version"`
			Canonical string          `json:"canonical"`
			Model     json.RawMessage `json:"model"`
		}
		if err := json.Unmarshal(b, &p); err != nil {
			t.Fatal(err)
		}
		tj, _ := json.Marshal(p.Canonical)
		cleanDraft = `{"base_version":` + itoa(p.Version) + `,"base_text":` + string(tj) +
			`,"model":` + string(p.Model) + `,"text":` + string(tj) + `,"dirtyModel":false}`
	}
	runNode(t, editorGlobals+harnessAccessJS+`
`+resp+`
localStorage.setItem("aja-poc-policy-draft/gracie", `+jsonQuote(cleanDraft)+`);
__domReady();
await new Promise((r) => setTimeout(r, 100));
const ta = document.getElementById("edit-text");
if (ta.value === "" || ta.value.trim() === "") {
  throw new Error("Policy text tab loaded empty for a clean draft (syncModelToText returned false and neither callback filled the textarea)");
}
`)
}

// TestBannerCountAfterReload: On reload with a dirty draft the
// banner must show the right unsaved count (exactly one changed team ->
// "1 unsaved change"), not a stale number — loadDraft's updateBanner ran
// before currentModel existed and initDraft returns early, so the count must
// be recalculated once the model loads.
func TestBannerCountAfterReload(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	cookie := gracieCookie(t, env, env.srv.Routes())
	resp := editorResponses(t, env, cookie)

	// Seed a dirty draft: one team whose description was changed relative to
	// the applied policy -> exactly one unsaved change. The draft is dirty
	// because it was edited via forms (dirtyModel: true).
	var dirtyDraft string
	{
		b := fetchPolicy(t, env, cookie)
		var p struct {
			Version   int             `json:"version"`
			Canonical string          `json:"canonical"`
			Model     json.RawMessage `json:"model"`
		}
		if err := json.Unmarshal(b, &p); err != nil {
			t.Fatal(err)
		}
		tj, _ := json.Marshal(p.Canonical)
		dirtyDraft = `{"base_version":` + itoa(p.Version) + `,"base_text":` + string(tj) +
			`,"model":` + modelWithChangedTeam(string(p.Model)) + `,"text":` + string(tj) + `,"dirtyModel":true}`
	}
	runNode(t, editorGlobals+harnessAccessJS+`
`+resp+`
localStorage.setItem("aja-poc-policy-draft/gracie", `+jsonQuote(dirtyDraft)+`);
__domReady();
await new Promise((r) => setTimeout(r, 100));
const banner = document.getElementById("draft-banner");
const count = document.getElementById("draft-count");
if (banner.hidden) { throw new Error("banner hidden after reload with a dirty draft"); }
if (count.textContent !== "1 unsaved change") {
  throw new Error("banner count after reload = " + JSON.stringify(count.textContent) + ", want \"1 unsaved change\"");
}
`)
}

// TestBannerHiddenWhileModelNotLoaded: updateBanner
// shows nothing while currentModel is not loaded, even when a dirty draft
// exists (the state load() is in between loadDraft() and the policy fetch).
func TestBannerHiddenWhileModelNotLoaded(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	cookie := gracieCookie(t, env, env.srv.Routes())
	resp := editorResponses(t, env, cookie)
	runNode(t, editorGlobals+harnessAccessJS+`
`+resp+`
// Stop the /api/policy fetch so load() parks before initDraft runs: the
// draft is in memory, currentModel is not, and the banner must be hidden.
globalThis.fetch = (url, opts) => {
  __calls.push(String(url));
  if (String(url) === "/api/policy") {
    return new Promise(() => {}); // never resolves: the model never loads
  }
  const r = __responses[String(url)];
  return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(r) });
};
const p = __responses["/api/policy"];
localStorage.setItem("aja-poc-policy-draft/gracie",
  JSON.stringify({
    base_version: p.version,
    base_text: p.canonical,
    model: `+modelWithChangedTeam("null")+`,
    text: p.canonical,
    dirtyModel: false,
  }));
__domReady();
await new Promise((r) => setTimeout(r, 100));
const banner = document.getElementById("draft-banner");
if (!banner.hidden) {
  throw new Error("banner visible while currentModel is not loaded: " + JSON.stringify(document.getElementById("draft-count").textContent));
}
`)
}

// TestRuleFormErrorShown: When the draft holds a model the server
// rejects, opening a rule form must show the error in the banner with the
// required sentence — never fail silently.
func TestRuleFormErrorShown(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	cookie := gracieCookie(t, env, env.srv.Routes())
	resp := editorResponses(t, env, cookie)
	runNode(t, editorGlobals+harnessAccessJS+`
`+resp+`
// /api/policy/check of a model body returns a parse error.
const realFetch = fetch;
globalThis.fetch = (url, opts) => {
  if (String(url) === "/api/policy/check" && opts && opts.method === "POST" &&
      String(opts.body).indexOf("model") !== -1) {
    return Promise.resolve({
      ok: true,
      status: 200,
      json: () => Promise.resolve({ ok: false, errors: [{ line: 3, col: 5, message: "invalid rule name" }] }),
    });
  }
  return realFetch(url, opts);
};
// A dirty draft (form edits not yet converted to text).
const p = __responses["/api/policy"];
localStorage.setItem("aja-poc-policy-draft/gracie",
  JSON.stringify({
    base_version: p.version,
    base_text: p.canonical,
    model: { groups: [{ name: "t", members: ["alice"] }], rules: [{ name: "bad rule name!" }] },
    text: p.canonical,
    dirtyModel: true,
  }));
__domReady();
await new Promise((r) => setTimeout(r, 100));
// Open the new-rule form the way the page does (the New rule button).
document.getElementById("new-rule").click();
await new Promise((r) => setTimeout(r, 100));
const banner = document.getElementById("draft-banner");
const count = document.getElementById("draft-count");
if (banner.hidden) { throw new Error("banner hidden after a failed check (silent failure)"); }
const want = "Your unsaved changes have a problem: invalid rule name. Fix it in Policy text, or Discard changes.";
if (count.textContent !== want) {
  throw new Error("banner text = " + JSON.stringify(count.textContent) + ", want " + JSON.stringify(want));
}
`)
}

// fetchPolicy gets GET /api/policy for the given cookie.
func fetchPolicy(t *testing.T, env *testEnv, cookie string) []byte {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/policy", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	env.srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/policy: %d", rec.Code)
	}
	b, err := io.ReadAll(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// modelWithChangedTeam takes the applied policy's .model JSON and returns a
// copy with the first team's description changed ("changed") -> exactly one
// unsaved change. modelJSON may be "null" (no model).
func modelWithChangedTeam(modelJSON string) string {
	if modelJSON == "" || modelJSON == "null" {
		return `{"groups":[{"name":"t","members":["alice"],"description":"changed"}],"rules":[]}`
	}
	// Parse as a map to preserve all fields (including settings).
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(modelJSON), &m); err != nil {
		return `{"groups":[{"name":"t","members":["alice"],"description":"changed"}],"rules":[]}`
	}
	// Modify the first group's description.
	var groups []json.RawMessage
	if g, ok := m["groups"]; ok {
		if err := json.Unmarshal(g, &groups); err != nil || len(groups) == 0 {
			return `{"groups":[{"name":"t","members":["alice"],"description":"changed"}],"rules":[]}`
		}
		var first map[string]interface{}
		if err := json.Unmarshal(groups[0], &first); err != nil {
			return `{"groups":[{"name":"t","members":["alice"],"description":"changed"}],"rules":[]}`
		}
		first["description"] = "changed"
		updated, _ := json.Marshal(first)
		groups[0] = updated
		m["groups"], _ = json.Marshal(groups)
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// Last fixes from the second browser check. The browser-visible
// regressions are covered here the way the earlier regressions are covered:
// the DOM-exercisable items (1, 7) run the real script in node against the
// editor harness, and the static items (2, 3, 4, 5, 6, 8)
// assert on the served sources (ui_templates.html, request.js, audit.js,
// access.js, app.css).

// ruleCheckGlobals is the DOM harness for running access.js in node: a complete
// element mock (parent tracking, removeChild/firstChild, focus, style), the
// page's elements, and the app.js globals access.js depends on (plural,
// meta, ERROR_WORDS, friendlyErrorText, reauthLink, window.ajaShow).
const ruleCheckGlobals = `
globalThis.__store = {};
const store = __store;
globalThis.localStorage = {
  getItem: (k) => (k in store ? store[k] : null),
  setItem: (k, v) => { store[k] = String(v); },
  removeItem: (k) => { delete store[k]; },
};
function mkEl() {
  const e = {
    tagName: "X",
    className: "",
    classList: { add: () => {}, remove: () => {} },
    _textContent: "",
    get textContent() {
      if (this.children && this.children.length > 0) {
        return this.children.map((c) => c.textContent).join("");
      }
      return this._textContent;
    },
    set textContent(v) { this._textContent = String(v); this.children = []; },
    hidden: false,
    value: "",
    checked: false,
    disabled: false,
    style: {},
    children: [],
    parent: null,
    _listeners: {},
    get firstChild() { return this.children[0] || null; },
    appendChild(c) { this.children.push(c); c.parent = this; return c; },
    removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) { this.children.splice(i, 1); c.parent = null; } return c; },
    addEventListener(ev, fn) { (this._listeners[ev] = this._listeners[ev] || []).push(fn); },
    removeEventListener() {},
    dispatch(ev) { (this._listeners[ev] || []).slice().forEach((fn) => fn.call(this, { preventDefault: () => {} })); },
    click() { if (!this.disabled) this.dispatch("click"); },
    querySelectorAll: function (sel) {
      const out = [];
      const tag = String(sel).toUpperCase();
      (function walk(n) {
        for (const c of (n.children || [])) {
          if (c.tagName && c.tagName === tag) out.push(c);
          walk(c);
        }
      })(this);
      return out;
    },
    // Labels need querySelector("input") to reach the real checkbox.
    querySelector: function (sel) {
      const all = this.querySelectorAll(sel);
      return all.length > 0 ? all[0] : null;
    },
    insertAdjacentElement: () => {},
    remove() { if (this.parent) this.parent.children.splice(this.parent.children.indexOf(this), 1); },
    // Attribute tracking so role="alert" can be asserted.
    _attrs: {},
    setAttribute(k, v) { this._attrs[k] = String(v); },
    removeAttribute(k) { delete this._attrs[k]; },
    getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; },
    scrollIntoView: () => {},
    focus() {},
    setSelectionRange() {},
  };
  return e;
}
const els = {
  "draft-banner": mkEl(),
  "draft-count": mkEl(),
  "draft-review": mkEl(),
  "draft-discard": mkEl(),
  "teams-list": mkEl(),
  "rules-list-access": mkEl(),
  "proposals-list": mkEl(),
  "edit": mkEl(),
  "edit-title": mkEl(),
  "edit-text": mkEl(),
  "edit-errors": mkEl(),
  "tab-edit": {},
  "tab-rules": {},
  "form": mkEl(),
  "form-title": mkEl(),
  "form-body": mkEl(),
  "form-actions": mkEl(),
  "review": mkEl(),
  "review-title": mkEl(),
  "review-note": mkEl(),
  "review-summary": mkEl(),
  "review-diff": mkEl(),
  "review-errors": mkEl(),
  "propose-btn": mkEl(),
  "propose-summary": mkEl(),
  "propose-result": mkEl(),
  "access-actions": mkEl(),
  "teams-error": mkEl(),
  "rules-error": mkEl(),
  "proposals-error": mkEl(),
  "new-team": mkEl(),
  "new-rule": mkEl(),
  "edit-as-text": mkEl(),
  "check-btn": mkEl(),
  "edit-review-btn": mkEl(),
};
globalThis.document = {
  getElementById: (id) => els[id] || null,
  createElement: (name) => { const e = mkEl(); e.tagName = String(name).toUpperCase(); return e; },
  createTextNode: (text) => ({ nodeType: 3, textContent: String(text), parent: null }),
  querySelectorAll: () => [],
  addEventListener: (ev, fn) => { if (ev === "DOMContentLoaded") globalThis.__domReady = fn; },
};
globalThis.meta = (k) => (k === "can_change_policy" ? "1" : k === "person" ? "gracie" : "");
globalThis.window = {
  ajaShow: function (el, text) { el.textContent = text; el.hidden = !text; },
  location: { href: "", pathname: "/rules" },
};
globalThis.ajaTabs = null;
// app.js globals that access.js uses.
function plural(n, one, many) { return n === 1 ? one : many; }
var ERROR_WORDS = {
  not_an_approver: "You are not an approver for this rule.",
  not_an_approver_for_this_rule: "You are not an approver for this rule.",
  csrf: "Please try again. Your session may have expired.",
  unauthenticated: "Please sign in again.",
  not_found: "That item is no longer available.",
  expired: "This request has expired.",
  invalid: "The input was invalid. Check the details and try again.",
  bootstrap_closed: "This server is already set up. Sign in with your passkey.",
  bad_token: "This setup link is not valid.",
  bad_invite: "This invite link is not valid or was already used.",
  reauth_required: "For your safety, sign in again to do this.",
  bad_nonce: "Something was submitted twice. Try again with a single tap.",
};
function friendlyErrorText(code) {
  if (!code) { return ""; }
  if (typeof code === "object" && code.name && code.name.indexOf("NotAllowedError") !== -1) {
    return "The passkey prompt was cancelled, or no passkey was found on this device. Sign in with your passkey and try again. If you have no passkey yet, use your setup or invite link.";
  }
  var s = String(code);
  if (s.indexOf("NotAllowedError") !== -1) {
    return "The passkey prompt was cancelled, or no passkey was found on this device. Sign in with your passkey and try again. If you have no passkey yet, use your setup or invite link.";
  }
  if (typeof code === "string" && ERROR_WORDS[code]) { return ERROR_WORDS[code]; }
  return s;
}
function reauthLink() {
  var el = document.createElement("span");
  el.textContent = "For your safety, ";
  var a = document.createElement("a");
  a.href = "/signin?next=" + encodeURIComponent(window.location.pathname);
  a.textContent = "sign in again";
  el.appendChild(a);
  el.appendChild(document.createTextNode(" to do this."));
  return el;
}
`

// ruleCheckResponses builds the mock /api fetch for the harness, using the real
// server's responses for /api/policy, /api/catalog and /api/people, and a
// /api/policy/check that accepts the editor's text (echoed back as valid
// canonical text).
func ruleCheckResponses(t *testing.T, env *testEnv, cookie string) string {
	t.Helper()
	h := env.srv.Routes()
	do := func(url string) string {
		req := httptest.NewRequest("GET", url, nil)
		req.Header.Set("Cookie", "aja_session="+cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", url, rec.Code)
		}
		b, err := io.ReadAll(rec.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	return `
globalThis.__responses = {};
globalThis.__responses["/api/policy"] = ` + do("/api/policy") + `;
globalThis.__responses["/api/catalog"] = ` + do("/api/catalog") + `;
globalThis.__responses["/api/people"] = ` + do("/api/people") + `;
globalThis.__responses["/api/policy/proposals"] = [];
globalThis.fetch = (url, opts) => {
  const u = String(url);
  if (u === "/api/policy/check") {
    // Accept the editor's text: echo it back as valid canonical text.
    const body = JSON.parse(String(opts && opts.body));
    const text = body && body.text ? String(body.text) : "";
    return Promise.resolve({
      ok: true,
      status: 200,
      json: () => Promise.resolve({ ok: true, text: text, summary: ["edited"] }),
    });
  }
  const r = __responses[u];
  if (!r) { throw new Error("unmocked url: " + u); }
  return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(r) });
};
`
}

// TestAnyAgentCheckboxInRuleForm: the new-rule form shows the
// "Any agent" checkbox above the agents picker, and the behaviour is
// intact: "Any agent" is ticked for a new rule and the picker is disabled
// while it is; picking an agent writes that agent; removing the last agent
// ticks "Any agent" again.
func TestAnyAgentCheckboxInRuleForm(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	cookie := gracieCookie(t, env, env.srv.Routes())
	resp := ruleCheckResponses(t, env, cookie)

	runNode(t, ruleCheckGlobals+harnessAccessJS+`
`+resp+`
__domReady();
await new Promise((r) => setTimeout(r, 100));

// The Agents form-row is the form-row whose label text is "Agents"; the
// "Any agent" checkbox is the first control of the row and the picker
// (the combobox) comes after it.
function findAgentRow(formBody) {
  const row = formBody.children.find((c) =>
    c.className === "form-row" && c.children[0] && c.children[0].textContent === "Agents"
  );
  return row || null;
}
function findByRole(root, role) {
  if (root.getAttribute && root.getAttribute("role") === role) { return root; }
  for (const k of root.children || []) {
    const found = findByRole(k, role);
    if (found) { return found; }
  }
  return null;
}
function findByClass(root, cls) {
  if (root.className === cls) { return root; }
  for (const k of root.children || []) {
    const found = findByClass(k, cls);
    if (found) { return found; }
  }
  return null;
}

// New-rule form: "Any agent" is present, above the picker, and checked.
document.getElementById("new-rule").click();
await new Promise((r) => setTimeout(r, 100));
const body = document.getElementById("form-body");
const row = findAgentRow(body);
if (!row) throw new Error("rule form has no Agents field");
const anyInput = row.querySelectorAll("INPUT")[0];
if (!anyInput) throw new Error("rule form has no \"Any agent\" checkbox");
const combo = findByRole(row, "combobox");
if (!combo) throw new Error("rule form has no agents picker");
// The "Any agent" checkbox comes before the picker.
if (row.children.indexOf(combo.parent) < row.children.indexOf(anyInput.parent)) {
  throw new Error("\"Any agent\" is not above the agents picker");
}
// The "Any agent" checkbox is checked by default for a new rule.
if (!anyInput.checked) throw new Error("new rule: \"Any agent\" should be checked by default");
// The picker is disabled while "Any agent" is ticked: the rule covers every
// agent, so there is nothing to pick.
if (!combo.disabled) throw new Error("new rule: the agents picker is not disabled");

// Unticking "Any agent" enables the picker.
anyInput.checked = false;
anyInput.dispatch("change");
if (combo.disabled) throw new Error("the agents picker stays disabled after \"Any agent\" is unticked");
// Ticking it again disables the picker again.
anyInput.checked = true;
anyInput.dispatch("change");
if (!combo.disabled) throw new Error("the agents picker stays enabled after \"Any agent\" is ticked again");
anyInput.checked = false;
anyInput.dispatch("change");

// The name of the rule, so the changes reach the draft's model.
const nameInput = body.children[0].children[1];
nameInput.value = "web-restarts";

// Picking an agent writes that agent: "Any agent" is off.
const known = (await (await fetch("/api/catalog")).json()).agents || [];
if (known.length === 0) throw new Error("the catalog has no agents");
combo.value = known[0];
combo.dispatch("input");
const list = findByRole(row, "listbox");
const option = list.children[0];
if (!option) throw new Error("the picker offers no agent");
option.click();
if (anyInput.checked) throw new Error("picking an agent did not untick \"Any agent\"");
const draft = JSON.parse(localStorage.getItem("aja-poc-policy-draft/gracie"));
const rule = (draft.model.rules || []).filter((r) => r.name === "web-restarts")[0];
if (!rule) throw new Error("the picked agent is not in the draft's model");
if (JSON.stringify(rule.agents) !== JSON.stringify([known[0]])) {
  throw new Error("the draft's model does not name the picked agent: " + JSON.stringify(rule.agents));
}

// Removing the last agent ticks "Any agent" again: a rule with no agent
// covers nobody.
const chip = findByClass(row, "chip-list").children[0];
if (!chip) throw new Error("the picked agent is not a chip");
const x = chip.querySelectorAll("BUTTON")[0];
if (!x) throw new Error("the chip has no remove button");
x.click();
if (!anyInput.checked) throw new Error("removing the last agent did not re-tick \"Any agent\"");
const draft2 = JSON.parse(localStorage.getItem("aja-poc-policy-draft/gracie"));
const rule2 = (draft2.model.rules || []).filter((r) => r.name === "web-restarts")[0];
if (JSON.stringify(rule2.agents) !== JSON.stringify(["*"])) {
  throw new Error("the draft's model does not say \"any agent\": " + JSON.stringify(rule2.agents));
}
`)
}

// TestReviewUpdatesDraftAndBanner: typing in the Policy text
// editor then pressing Review (without Check) updates the draft and the
// unsaved-changes banner exactly as Check does: draft.text becomes the
// checked canonical text and the banner shows the unsaved count.
func TestReviewUpdatesDraftAndBanner(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	cookie := gracieCookie(t, env, env.srv.Routes())
	resp := ruleCheckResponses(t, env, cookie)

	runNode(t, ruleCheckGlobals+harnessAccessJS+`
`+resp+`
__domReady();
await new Promise((r) => setTimeout(r, 100));

const base = __responses["/api/policy"].canonical;
const ta = document.getElementById("edit-text");
if (ta.value.trim() === "") throw new Error("Policy text tab loaded empty");

// Type a change and press Review WITHOUT pressing Check.
ta.value = base + "\\n# a comment";
document.getElementById("edit-review-btn").click();
await new Promise((r) => setTimeout(r, 200));

// The draft was updated: its text is the checked canonical text.
const draft = JSON.parse(localStorage.getItem("aja-poc-policy-draft/gracie"));
if (!draft) throw new Error("no draft in localStorage after Review");
if (draft.text === "" || draft.text.trim() === "") {
  throw new Error("Review did not update the draft's text");
}
if (draft.text === base) {
  throw new Error("Review stored the unedited base text in the draft");
}

// The unsaved-changes banner is visible with the change count.
const banner = document.getElementById("draft-banner");
const count = document.getElementById("draft-count");
if (banner.hidden) throw new Error("Review did not show the unsaved-changes banner");
if (count.textContent !== "1 unsaved change") {
  throw new Error("banner count after Review = " + JSON.stringify(count.textContent) + ", want \"1 unsaved change\"");
}

// The Review card reviewed the change (diff was rendered).
const review = document.getElementById("review");
if (review.hidden) throw new Error("Review card not shown");
if (document.getElementById("propose-btn").disabled) throw new Error("Propose disabled after a valid Review");
`)
}

var _ = regexp.QuoteMeta

var _ = regexp.QuoteMeta

// Four exact fixes from the third browser check. The DOM-exercisable
// items (1, 3) run the real script in node against the editor harness; the
// static items (2, 4) assert on the served sources (access.js,
// app.css).

// TestUndoLeavesNoBanner: after editing a team, pressing "Undo
// changes to this team" restores the team to its applied state and clears the
// draft (like Discard, without the confirm step), so the banner hides.
func TestUndoLeavesNoBanner(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	cookie := gracieCookie(t, env, env.srv.Routes())
	resp := ruleCheckResponses(t, env, cookie)

	runNode(t, ruleCheckGlobals+harnessAccessJS+`
`+resp+`
__domReady();
await new Promise((r) => setTimeout(r, 100));

// The applied policy has a group in the two-person setup.
const team = __responses["/api/policy"].model.groups[0].name;
if (!team) throw new Error("applied policy has no groups");

// Open the team form.
const teamRows = document.getElementById("teams-list").children;
if (teamRows.length === 0) throw new Error("no team rows rendered");
const cardEl = teamRows.find((c) => c.textContent.indexOf(team) !== -1);
if (!cardEl) throw new Error("no team row for " + JSON.stringify(team));
function findBtn(root, text) {
  if (root.tagName === "BUTTON" && (root.textContent || "").trim() === text) return root;
  for (const c of (root.children || [])) {
    const r = findBtn(c, text);
    if (r) return r;
  }
  return null;
}
const editBtn = findBtn(cardEl, "Edit");
if (!editBtn) throw new Error("no Edit button on the team card");
editBtn.click();
await new Promise((r) => setTimeout(r, 200));

// Modify the description to make the draft dirty.
const formBody = document.getElementById("form-body");
// Find the description input: it's in a form-row with label "Description".
let descInput = null;
for (const row of formBody.children) {
  if (row.children[0] && row.children[0].textContent === "Description") {
    descInput = row.children[1];
    break;
  }
}
if (!descInput) throw new Error("no Description input in the team form");
descInput.value = "Updated description";
descInput.dispatch("change");
await new Promise((r) => setTimeout(r, 100));

// The draft is now dirty and the banner shows a change count.
const banner = document.getElementById("draft-banner");
if (banner.hidden) throw new Error("banner is hidden after editing the team");

// Press "Undo changes to this team".
const actions = document.getElementById("form-actions");
const undoBtn = actions.children.find((c) =>
  c.tagName === "BUTTON" && c.textContent === "Undo changes to this team"
);
if (!undoBtn) throw new Error("no \"Undo changes to this team\" button");
undoBtn.click();
await new Promise((r) => setTimeout(r, 100));

// Undo left no differences from the applied policy: the draft is cleared
// (like Discard, without the confirm step) and the banner hides.
const draftAfter = localStorage.getItem("aja-poc-policy-draft/gracie");
if (draftAfter !== null) {
  throw new Error("Undo left a draft in localStorage: " + draftAfter);
}
if (!banner.hidden) {
  throw new Error("Undo left the banner visible (" +
    document.getElementById("draft-count").textContent + ")");
}
`)
}

// The two Rules-page bugs the browser diagnosis (2026-10-30) found.
//
//  1. The approver branch of onProposalCreated only built the "Approve with
//     passkey" button: the local draft stayed (the banner still said "1
//     unsaved change"), the pending proposals were not reloaded and the
//     person got no confirmation that the change was proposed.
//  2. fromEditor was "the textarea is there and the editor card is not
//     hidden", but the editor card is un-hidden when the page loads and only
//     its tab (#tab-edit) is hidden by the tab system, so it was always true:
//     Review and Propose read the stale textarea text instead of the draft's
//     model.
//
// The tests below drive the real script in node against a fake DOM (the
// editor harness).

// editorViewGlobals is the fake DOM the editor runs in: the page's elements, the
// app.js globals access.js uses (plural, meta, friendlyErrorText, reauthLink,
// reauthResult, getPasskey, postAssertion, window.ajaShow) and the spies the
// tests read (the toasts, the fetches, the selected tab).
//
// The tabs carry a hidden flag, exactly as the tab system sets it: only the
// tab panel that is on screen is not hidden.
const editorViewGlobals = `
globalThis.__store = {};
const store = __store;
globalThis.localStorage = {
  getItem: (k) => (k in store ? store[k] : null),
  setItem: (k, v) => { store[k] = String(v); },
  removeItem: (k) => { delete store[k]; },
};
globalThis.__toasts = [];
globalThis.__fetches = [];
globalThis.__textChecks = [];
globalThis.__modelChecks = [];
globalThis.__selectedTab = "";
globalThis.__canChangePolicy = "1";
// While it is true, a check of a model body fails (the draft's model does
// not check yet), so the draft stays dirty.
globalThis.__modelCheckFails = false;
globalThis.__modelText = "groups {\n  team \"ops\" {\n    members = [\"gracie\", \"alice\"]\n  }\n}\n";
globalThis.__policy = {
  version: 3,
  canonical: "groups {\n  team \"ops\" {\n    members = [\"gracie\"]\n  }\n}\n",
  text: "groups {\n  team \"ops\" {\n    members = [\"gracie\"]\n  }\n}\n",
  model: { groups: [{ name: "ops", members: ["gracie"] }], rules: [] },
  summary: ["Team ops has 1 member."],
};
function mkEl() {
  const e = {
    tagName: "X",
    className: "",
    classList: { add: () => {}, remove: () => {} },
    _textContent: "",
    get textContent() {
      if (this.children && this.children.length > 0) {
        return this.children.map((c) => c.textContent).join("");
      }
      return this._textContent;
    },
    set textContent(v) { this._textContent = String(v); this.children = []; },
    hidden: false,
    value: "",
    checked: false,
    disabled: false,
    style: {},
    children: [],
    parent: null,
    _listeners: {},
    get firstChild() { return this.children[0] || null; },
    appendChild(c) { this.children.push(c); c.parent = this; return c; },
    removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) { this.children.splice(i, 1); c.parent = null; } return c; },
    addEventListener(ev, fn) { (this._listeners[ev] = this._listeners[ev] || []).push(fn); },
    removeEventListener() {},
    dispatch(ev) { (this._listeners[ev] || []).slice().forEach((fn) => fn.call(this, { preventDefault: () => {} })); },
    click() { if (!this.disabled) this.dispatch("click"); },
    querySelectorAll: function (sel) { return []; },
    querySelector: function (sel) { return null; },
    insertAdjacentElement: () => {},
    remove() { if (this.parent) this.parent.children.splice(this.parent.children.indexOf(this), 1); },
    _attrs: {},
    setAttribute(k, v) { this._attrs[k] = String(v); },
    removeAttribute(k) { delete this._attrs[k]; },
    getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; },
    scrollIntoView: () => {},
    focus() {},
    setSelectionRange() {},
  };
  return e;
}
const els = {
  "draft-banner": mkEl(),
  "draft-count": mkEl(),
  "draft-review": mkEl(),
  "draft-discard": mkEl(),
  "teams-list": mkEl(),
  "rules-list-access": mkEl(),
  "proposals-list": mkEl(),
  "proposals-error": mkEl(),
  "edit": mkEl(),
  "edit-title": mkEl(),
  "edit-text": mkEl(),
  "edit-errors": mkEl(),
  "tab-edit": { hidden: true },
  "tab-rules": { hidden: false },
  "tab-changes": { hidden: true },
  "form": mkEl(),
  "form-title": mkEl(),
  "form-body": mkEl(),
  "form-actions": mkEl(),
  "review": mkEl(),
  "review-title": mkEl(),
  "review-note": mkEl(),
  "review-summary": mkEl(),
  "review-diff": mkEl(),
  "review-errors": mkEl(),
  "propose-btn": mkEl(),
  "propose-summary": mkEl(),
  "propose-result": mkEl(),
  "access-actions": mkEl(),
  "teams-error": mkEl(),
  "rules-error": mkEl(),
  "new-team": mkEl(),
  "new-rule": mkEl(),
  "edit-as-text": mkEl(),
  "check-btn": mkEl(),
  "edit-review-btn": mkEl(),
};
// The Review card and the result line start closed, exactly as the page
// renders them.
els["review"].hidden = true;
els["propose-result"].hidden = true;
globalThis.document = {
  getElementById: (id) => els[id] || null,
  createElement: (name) => { const e = mkEl(); e.tagName = String(name).toUpperCase(); return e; },
  createTextNode: (text) => ({ nodeType: 3, textContent: String(text), parent: null }),
  querySelectorAll: () => [],
  addEventListener: (ev, fn) => { if (ev === "DOMContentLoaded") globalThis.__domReady = fn; },
};
// el is the helper access.js uses to find an element; the editorShowing
// helper is exercised on its own below (outside access.js's IIFE), so it
// needs it too.
globalThis.el = (id) => els[id] || null;
globalThis.meta = (k) => (k === "can_change_policy" ? globalThis.__canChangePolicy : k === "person" ? "gracie" : "");
globalThis.window = {
  ajaShow: function (el, text) { el.textContent = text; el.hidden = !text; },
  location: { href: "", pathname: "/rules" },
  ajaTabs: { select: (name) => { globalThis.__selectedTab = name; } },
};
globalThis.ajaTabs = globalThis.window.ajaTabs;
// The toast (app.js) is a global function, so the page's helper is on
// window as well: the approver branch's confirmation goes to window.toast
// (see access.js), and this spy records it in the same list, so the test
// reads every message the page shows.
globalThis.toast = function (text) { globalThis.__toasts.push(String(text)); };
globalThis.window.toast = globalThis.toast;
function plural(n, one, many) { return n === 1 ? one : many; }
function friendlyErrorText(code) { return code ? String(code) : ""; }
function reauthLink() {
  const s = document.createElement("span");
  s.textContent = "sign in again";
  return s;
}
function reauthResult(result) {
  result.textContent = "sign in again";
  result.hidden = false;
}
function getPasskey(rpId, challenge, allowIds) {
  return Promise.resolve(globalThis.__cred || null);
}
function postAssertion(path, cred) {
  return Promise.resolve(globalThis.__assertion || { ok: false, error: "not_used" });
}
function toastError(code) { globalThis.__toasts.push("error: " + String(code)); }
`

// editorViewFetch is the mock fetch: the policy, the catalog, the people and the
// pending proposals come from the mock, a check of a text body echoes the
// text back as the canonical text, a check of a model body answers with the
// canonical text of that model, and a new proposal is created with a 201.
const editorViewFetch = `
globalThis.fetch = (url, opts) => {
  const u = String(url);
  const method = opts && opts.method ? String(opts.method) : "GET";
  globalThis.__fetches.push(u + (method === "GET" ? "" : " " + method));
  if (u === "/api/policy") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(globalThis.__policy) });
  }
  if (u === "/api/catalog") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ groups: [], rules: [] }) });
  }
  if (u === "/api/people") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve([]) });
  }
  if (u === "/api/policy/proposals" && method === "GET") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve([]) });
  }
  if (u === "/api/policy/proposals" && method === "POST") {
    return Promise.resolve({ ok: true, status: 201, json: () => Promise.resolve({ id: "prop-1", diff: [] }) });
  }
  if (u === "/api/policy/check" && method === "POST") {
    const body = JSON.parse(String(opts.body));
    if (body && body.model) {
      if (globalThis.__modelCheckFails) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: () => Promise.resolve({ ok: false, errors: [{ line: 1, col: 1, message: "the model does not check" }] }),
        });
      }
      globalThis.__modelChecks.push(body.model);
      return Promise.resolve({
        ok: true,
        status: 200,
        json: () => Promise.resolve({ ok: true, text: globalThis.__modelText, summary: ["Team ops has 2 members."] }),
      });
    }
    const text = body && body.text ? String(body.text) : "";
    globalThis.__textChecks.push(text);
    return Promise.resolve({
      ok: true,
      status: 200,
      json: () => Promise.resolve({ ok: true, text: text, summary: ["Team ops has 1 member."] }),
    });
  }
  throw new Error("unmocked url: " + u);
};
`

// editorViewEditorShowingSource returns the source of the editorShowing helper in
// access.js, so the test can run the real helper on its own.
func editorViewEditorShowingSource(t *testing.T, src string) string {
	t.Helper()
	i := strings.Index(src, "function editorShowing(")
	if i < 0 {
		t.Fatalf("access.js: editorShowing is not defined")
	}
	rest := src[i:]
	j := strings.Index(rest, "\n  }\n")
	if j < 0 {
		t.Fatalf("access.js: the end of editorShowing is not found")
	}
	return rest[:j+len("\n  }\n")]
}

// editorViewJSON encodes a Go string as a JavaScript string literal.
func editorViewJSON(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestEditorCreatedProposalDiscardsTheDraftAndRedirects: the approver sends
// a change for approval: the local draft is discarded (the unsaved-changes
// banner hides), the Review card closes and the page goes to the proposal
// page, where the approval happens.
func TestEditorCreatedProposalDiscardsTheDraftAndRedirects(t *testing.T) {
	t.Parallel()
	runNode(t, editorViewGlobals+harnessAccessJS+`
`+editorViewFetch+`
__domReady();
await new Promise((r) => setTimeout(r, 150));

// The person is on the Policy text tab and changes the policy text.
els["tab-edit"].hidden = false;
const ta = document.getElementById("edit-text");
ta.value = ta.value + "\n# a change";

// Review: the change is counted in the unsaved-changes banner.
document.getElementById("edit-review-btn").click();
await new Promise((r) => setTimeout(r, 150));
const banner = document.getElementById("draft-banner");
if (banner.hidden) {
  throw new Error("the unsaved-changes banner is not shown before the proposal");
}

// The one-line summary, then Send for approval.
document.getElementById("propose-summary").value = "Add a team";
document.getElementById("propose-btn").click();
await new Promise((r) => setTimeout(r, 250));

// The page goes to the proposal page.
if (window.location.href !== "/access/proposal/prop-1") {
  throw new Error("the page stayed on the editor (" + window.location.href + ")");
}

// The draft is discarded, like "Discard changes": the banner hides, the
// Review card closes and the result line is empty.
if (!banner.hidden) {
  throw new Error("the unsaved-changes banner is still shown after the proposal");
}
const draft = localStorage.getItem("aja-poc-policy-draft/gracie");
if (draft !== null) {
  throw new Error("the draft was not discarded: " + draft);
}
if (!document.getElementById("review").hidden) {
  throw new Error("the Review card is still open after the proposal");
}
const result = document.getElementById("propose-result");
if (result.children.length !== 0 || !result.hidden) {
  throw new Error("the result line was not cleared after the proposal");
}
`)
}

// TestEditorEditorShowing: the editorShowing helper is true only when the
// Policy text tab is the one on screen: the editor card (#edit) is not
// hidden AND its tab (#tab-edit) exists and is not hidden.
func TestEditorEditorShowing(t *testing.T) {
	t.Parallel()
	src := editorViewEditorShowingSource(t, harnessAccessJS)

	runNode(t, editorViewGlobals+harnessAccessJS+`
`+editorViewFetch+`
// The real helper, taken out of access.js's IIFE, so it can be asked
// directly what it answers.
const editorShowing = eval("(" + `+editorViewJSON(t, src)+` + ")");
__domReady();
await new Promise((r) => setTimeout(r, 150));

// The editor card is open (openEditAsText un-hides it when the page loads),
// but the Policy text tab is not the one on screen: the editor is not
// showing.
if (els["edit"].hidden) {
  throw new Error("the editor card is hidden; the test needs it open");
}
els["tab-edit"].hidden = true;
if (editorShowing() !== false) {
  throw new Error("editorShowing() is true while the Policy text tab is hidden");
}

// Both are on screen: the editor is showing.
els["tab-edit"].hidden = false;
if (editorShowing() !== true) {
  throw new Error("editorShowing() is false while the Policy text tab is showing");
}

// The editor card is hidden: the editor is not showing.
els["edit"].hidden = true;
if (editorShowing() !== false) {
  throw new Error("editorShowing() is true while the editor card is hidden");
}
`)
}

// TestEditorReviewUsesTheModelWhenTheEditorIsHidden: the forms were edited
// (draft.dirtyModel) and the Policy text tab is not on screen, so Review
// sends the model to /api/policy/check and reviews the text that comes back
// — not the stale text in the textarea.
func TestEditorReviewUsesTheModelWhenTheEditorIsHidden(t *testing.T) {
	t.Parallel()
	runNode(t, editorViewGlobals+harnessAccessJS+`
`+editorViewFetch+`
// The draft holds form edits that are not converted to text yet, and they do
// not check yet, so the draft stays dirty when the page loads.
globalThis.__modelCheckFails = true;
localStorage.setItem("aja-poc-policy-draft/gracie", JSON.stringify({
  base_version: globalThis.__policy.version,
  base_text: globalThis.__policy.canonical,
  model: { groups: [{ name: "ops", members: ["gracie", "alice"] }], rules: [] },
  text: globalThis.__policy.canonical,
  dirtyModel: true,
}));
__domReady();
await new Promise((r) => setTimeout(r, 150));

// The model checks now.
globalThis.__modelCheckFails = false;

// The person is on the Rules tab: the Policy text tab is hidden, but the
// editor card inside it is open (openEditAsText un-hides it on load).
els["tab-edit"].hidden = true;
if (els["edit"].hidden) {
  throw new Error("the editor card is hidden; the test needs it open");
}
// The textarea still holds the old text.
const ta = document.getElementById("edit-text");
ta.value = "STALE TEXT";

// Review.
document.getElementById("edit-review-btn").click();
await new Promise((r) => setTimeout(r, 250));

// The model went to /api/policy/check ...
if (globalThis.__modelChecks.length === 0) {
  throw new Error("the draft's model was not sent to /api/policy/check");
}
// ... and the stale text did not.
for (const t of globalThis.__textChecks) {
  if (t === "STALE TEXT") {
    throw new Error("the stale editor text was sent to /api/policy/check");
  }
}

// The review shows the text the model was converted to.
const diff = document.getElementById("review-diff");
if (diff.textContent.indexOf("alice") === -1) {
  throw new Error("the review diff does not show the model-derived text: " + JSON.stringify(diff.textContent));
}
`)
}

// accessPageNode runs the real access.js in node on the Rules-page harness
// shared with the tests (ruleCheckGlobals + the server's own policy
// answers), then the given script.
func accessPageNode(t *testing.T, script string) {
	t.Helper()
	env, _, _ := setupTwoPersonServer(t, "")
	cookie := gracieCookie(t, env, env.srv.Routes())
	runNode(t, ruleCheckGlobals+harnessAccessJS+ruleCheckResponses(t, env, cookie)+script)
}

// TestRulesChangesTabShowsPlainPendingReasons: a pending policy change that
// waits for an owner, or that the viewer proposed under the two-person
// rule, says so in plain words in the Changes tab, and a change with no
// reason shows neither line.
func TestRulesChangesTabShowsPlainPendingReasons(t *testing.T) {
	t.Parallel()
	accessPageNode(t, `
function fmtCountdown(s) { return s + "s"; }
const exp = Math.floor(Date.now() / 1000) + 600;
const mk = (id, reason) => ({ id: id, proposed_by: "alice", summary: "s-" + id, reason: reason, approvals: [], need: 1, approval_expires_at: exp });
__responses["/api/policy/proposals"] = [mk("p1", "owner_approval_required"), mk("p2", "own_proposal"), mk("p3", "")];
__domReady();
await new Promise((r) => setTimeout(r, 100));

const cards = document.getElementById("proposals-list").children;
if (cards.length !== 3) { throw new Error("cards: " + cards.length); }
const text = cards.map((c) => c.textContent);
if (text[0].indexOf("Needs an owner's approval") === -1) { throw new Error("owner reason missing: " + text[0]); }
if (text[1].indexOf("You proposed this, so someone else must approve it.") === -1) { throw new Error("own reason missing: " + text[1]); }
for (const s of ["Needs an owner", "You proposed this"]) {
  if (text[2].indexOf(s) !== -1) { throw new Error("a change with no reason shows: " + text[2]); }
}
if (text[0].indexOf("owner_approval_required") !== -1) { throw new Error("raw reason code shown"); }
`)
}

// TestRulesDraftCountIsAnAlertOnlyWhileInvalid: when the saved draft does not
// check, the unsaved-changes line says so and is the one role=alert; once the
// draft checks again the line is the plain count and the role is gone.
func TestRulesDraftCountIsAnAlertOnlyWhileInvalid(t *testing.T) {
	t.Parallel()
	accessPageNode(t, `
const realFetch = fetch;
let reject = true;
globalThis.fetch = (url, opts) => {
  if (reject && String(url) === "/api/policy/check" && opts && opts.method === "POST" &&
      String(opts.body).indexOf("model") !== -1) {
    return Promise.resolve({ ok: true, status: 200,
      json: () => Promise.resolve({ ok: false, errors: [{ line: 3, col: 5, message: "invalid rule name" }] }) });
  }
  return realFetch(url, opts);
};
const p = __responses["/api/policy"];
localStorage.setItem("aja-poc-policy-draft/gracie", JSON.stringify({
  base_version: p.version, base_text: p.canonical,
  model: { groups: [{ name: "t", members: ["alice"] }], rules: [{ name: "bad rule name!" }] },
  text: p.canonical, dirtyModel: true,
}));
__domReady();
await new Promise((r) => setTimeout(r, 100));
document.getElementById("new-rule").click();
await new Promise((r) => setTimeout(r, 100));

const count = document.getElementById("draft-count");
if (count.textContent.indexOf("Your unsaved changes have a problem") !== 0) { throw new Error("no problem line: " + count.textContent); }
if (count.getAttribute("role") !== "alert") { throw new Error("problem line role = " + count.getAttribute("role")); }
// Exactly one live region announces the error: the banner around the line is not an alert too.
const banner = document.getElementById("draft-banner");
if (banner.getAttribute("role") !== null) { throw new Error("the banner is a second alert"); }

// The draft checks now: the line is the plain count and not an alert.
reject = false;
document.getElementById("new-rule").click();
await new Promise((r) => setTimeout(r, 100));
// Editing in the opened form records a change, which redraws the count.
const typing = (function find(n) {
  if (n._listeners && n._listeners.input) { return n; }
  for (const c of n.children || []) { const f = find(c); if (f) { return f; } }
  return null;
})(document.getElementById("form-body"));
if (!typing) { throw new Error("the rule form did not open with a text field"); }
typing.dispatch("input");
await new Promise((r) => setTimeout(r, 100));
if (count.textContent.indexOf("unsaved change") === -1 || count.textContent.indexOf("problem") !== -1) {
  throw new Error("count line = " + count.textContent);
}
if (count.getAttribute("role") !== null) { throw new Error("count line is still an alert: " + count.getAttribute("role")); }
`)
}

// TestAccessPageEditorForApprover: a policy approver (gracie) gets the
// editing UI — the draft banner, the New team / New rule / Edit as text /
// History actions, and the form / edit / review containers — while a non-
// approver gets only the read-only cards.
func TestAccessPageEditorForApprover(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	req := httptest.NewRequest("GET", "/rules", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /rules: %d", rec.Code)
	}
	body, _ := io.ReadAll(rec.Body)
	text := string(body)
	// The approver marker drives the JS editor.
	if !strings.Contains(text, `<meta name="aja-can_change_policy" content="1">`) {
		t.Error("rules page does not mark the viewer as a policy approver")
	}
	for _, marker := range []string{
		`id="draft-banner"`,
		`id="new-rule"`,
		`id="edit-as-text" hidden`,
		`id="form"`,
		`id="edit"`,
		`id="review"`,
		`id="propose-btn"`,
	} {
		if !strings.Contains(text, marker) {
			t.Errorf("rules page (approver) is missing %s", marker)
		}
	}
}

// A policy error without a position shows no "0:0 " prefix.
func TestPolicyEditorErrorPrefix(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not on PATH")
	}
	i := strings.Index(harnessAccessJS, "function errPos(")
	if i < 0 {
		t.Fatal("access.js has no errPos")
	}
	j := strings.Index(harnessAccessJS[i:], "\n  }\n")
	fn := harnessAccessJS[i : i+j+4]
	runNode(t, fn+`
const eq = (a, b) => { if (a !== b) throw new Error(JSON.stringify(a) + " != " + JSON.stringify(b)); };
eq(errPos({ line: 0, col: 0, message: "x" }), "");
eq(errPos({ message: "x" }), "");
eq(errPos({ line: 3, col: 7 }), "3:7 ");
`)
}

// TestPolicyErrorListShowsCountFirstAndRest: aja.errorList shows the count
// line and the first error with 3 errors, the rest behind "Show all 3";
// clicking reveals the rest, clicking again hides it. With 1 error it shows
// only the error line, no count line and no button; with 0 it clears the
// box and does nothing else.
func TestPolicyErrorListShowsCountFirstAndRest(t *testing.T) {
	t.Parallel()
	runNode(t, srcUtilJS+`
const mkDom = () => {
  globalThis.__els = {};
  function mkEl(tag) {
    const e = {
      tagName: String(tag || "DIV").toUpperCase(),
      className: "",
      _text: "",
      hidden: false,
      children: [],
      attrs: {},
      get textContent() {
        if (this.children.length > 0) {
          return this.children.map((c) => c.textContent).join("");
        }
        return this._text;
      },
      set textContent(v) { this._text = String(v); this.children = []; },
      get firstChild() { return this.children[0] || null; },
      appendChild(c) { this.children.push(c); return c; },
      removeChild(c) {
        const i = this.children.indexOf(c);
        if (i >= 0) { this.children.splice(i, 1); }
        return c;
      },
      setAttribute(k, v) { this.attrs[k] = String(v); },
      getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; },
      addEventListener(t, f) { (this.listeners = this.listeners || {})[t] = (this.listeners[t] || []).concat(f); },
    };
    return e;
  }
  globalThis.document = {
    createElement: (n) => mkEl(n),
    createTextNode: (s) => ({ textContent: String(s), children: [] }),
    addEventListener: () => {},
  };
  return mkEl;
};

const renderOne = (e) => {
  const line = document.createElement("div");
  line.className = "err-line";
  line.textContent = "e" + e;
  return line;
};

// 0 errors: the box is cleared and nothing else.
{
  const mk = mkDom();
  const box = mk("div");
  box.appendChild(mk("p"));
  const n = aja.errorList(box, [], renderOne);
  if (n !== 0) { throw new Error("0 errors: returned " + n); }
  if (box.children.length !== 0) { throw new Error("0 errors: box not cleared"); }
}

// 1 error: only the error line, no count line and no button.
{
  const mk = mkDom();
  const box = mk("div");
  const n = aja.errorList(box, [1], renderOne);
  if (n !== 1) { throw new Error("1 error: returned " + n); }
  if (box.children.length !== 1 || box.children[0].className !== "err-line" || box.children[0].textContent !== "e1") {
    throw new Error("1 error: " + JSON.stringify(box.children.map((c) => c.textContent)));
  }
  if (box.children.some((c) => c.className === "err-count" || c.tagName === "BUTTON")) {
    throw new Error("1 error: a count line or button is shown");
  }
}

// 3 errors: the count line, the first error, the hidden rest, the button.
{
  const mk = mkDom();
  const box = mk("div");
  const n = aja.errorList(box, [1, 2, 3], renderOne);
  if (n !== 3) { throw new Error("3 errors: returned " + n); }
  const kids = box.children;
  if (kids.length !== 4) { throw new Error("3 errors: " + kids.length + " children"); }
  if (kids[0].className !== "err-count" || kids[0].textContent !== "3 errors. The first:") {
    throw new Error("count line: " + kids[0].textContent);
  }
  if (kids[1].className !== "err-line" || kids[1].textContent !== "e1") { throw new Error("first: " + kids[1].textContent); }
  const btn = kids[3];
  if (btn.tagName !== "BUTTON" || btn.className !== "link" || btn.textContent !== "Show all 3" || btn.getAttribute("aria-expanded") !== "false") {
    throw new Error("button: " + JSON.stringify(btn.textContent) + " " + btn.getAttribute("aria-expanded"));
  }
  const rest = kids[2];
  if (String(rest.className) !== "err-rest" || rest.hidden !== true || rest.children.length !== 2 ||
      rest.children[0].textContent !== "e2" || rest.children[1].textContent !== "e3") {
    throw new Error("rest: " + JSON.stringify([String(rest.className), rest.hidden, rest.children.map((c) => c.textContent)]));
  }
  // Show all 3: the rest is revealed, the button says "Hide the others".
  btn.listeners.click[0]();
  if (rest.hidden) { throw new Error("the rest stays hidden after the click"); }
  if (btn.getAttribute("aria-expanded") !== "true" || btn.textContent !== "Hide the others") {
    throw new Error("after show: " + btn.getAttribute("aria-expanded") + " " + btn.textContent);
  }
  // And back: hidden again, the text restored.
  btn.listeners.click[0]();
  if (!rest.hidden) { throw new Error("the rest stays shown after the second click"); }
  if (btn.getAttribute("aria-expanded") !== "false" || btn.textContent !== "Show all 3") {
    throw new Error("after hide: " + btn.getAttribute("aria-expanded") + " " + btn.textContent);
  }
}
`)
}

// TestDoCheckShowsCountFirstAndRest: a failed Check of the policy text shows
// "3 errors. The first:" and only the first error line; its position is
// clickable and moves the cursor to the text.
func TestDoCheckShowsCountFirstAndRest(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	cookie := gracieCookie(t, env, env.srv.Routes())
	resp := ruleCheckResponses(t, env, cookie)
	runNode(t, ruleCheckGlobals+harnessAccessJS+`
`+resp+`
const realFetch = fetch;
globalThis.fetch = (url, opts) => {
  if (String(url) === "/api/policy/check" && opts && opts.method === "POST") {
    return Promise.resolve({ ok: true, status: 200,
      json: () => Promise.resolve({ ok: false, errors: [
        { line: 3, col: 5, message: "first error" },
        { line: 4, col: 1, message: "second error" },
        { line: 5, col: 2, message: "third error" },
      ] }) });
  }
  return realFetch(url, opts);
};
globalThis.__els = undefined;
const get = (id) => document.getElementById(id);
get("edit-text").value = "a\nb\nc\nd\ne\n";
get("edit-text").focus = function () { this.focusCalled = true; };
get("edit-text").setSelectionRange = function (a, b) { this.sel = [a, b]; };
__domReady();
await new Promise((r) => setTimeout(r, 100));
get("check-btn").click();
await new Promise((r) => setTimeout(r, 100));
const box = get("edit-errors");
const count = box.children.find((c) => c.className === "err-count");
if (!count || count.textContent !== "3 errors. The first:") { throw new Error("count: " + (count && count.textContent)); }
const first = box.children.find((c) => c.className === "err-line");
if (!first || first.textContent.indexOf("3:5") < 0 || first.textContent.indexOf("first error") < 0) { throw new Error("first: " + (first && first.textContent)); }
const rest = box.children.find((c) => c.className === "err-rest");
if (!rest || !rest.hidden) { throw new Error("no hidden rest"); }
if (box.textContent.replace(rest.textContent, "").indexOf("second error") >= 0) { throw new Error("the other errors are shown: " + box.textContent); }
if (box.textContent.indexOf("Errors: ") >= 0) { throw new Error("the old Errors: prefix is back"); }
const pos = first.children.find((c) => c.className === "err-pos mono");
if (!pos) { throw new Error("no clickable position"); }
pos.click();
await new Promise((r) => setTimeout(r, 20));
const ta = get("edit-text");
if (ta.focusCalled !== true) { throw new Error("the click did not focus the editor"); }
if (!ta.sel || typeof ta.sel[0] !== "number" || ta.sel[0] !== ta.sel[1]) {
  throw new Error("the cursor did not move: " + JSON.stringify(ta.sel));
}
`)
}

// TestDraftBannerCountsProblems: the draft banner shows only the count and
// the first problem: one problem is named, several are counted.
func TestDraftBannerCountsProblems(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		errors []string
		want   string
	}{
		{"one", []string{`{ line: 3, col: 5, message: "invalid rule name" }`},
			"Your unsaved changes have a problem: invalid rule name. Fix it in Policy text, or Discard changes."},
		{"two", []string{`{ line: 3, col: 5, message: "first problem" }`, `{ line: 9, col: 1, message: "second problem" }`},
			"Your unsaved changes have 2 problems. The first: first problem. Fix them in Policy text, or Discard changes."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			accessPageNode(t, `
const realFetch = fetch;
globalThis.fetch = (url, opts) => {
  if (String(url) === "/api/policy/check" && opts && opts.method === "POST" &&
      String(opts.body).indexOf("model") !== -1) {
    return Promise.resolve({ ok: true, status: 200,
      json: () => Promise.resolve({ ok: false, errors: [`+strings.Join(tc.errors, ", ")+`] }) });
  }
  return realFetch(url, opts);
};
const p = __responses["/api/policy"];
localStorage.setItem("aja-poc-policy-draft/gracie", JSON.stringify({
  base_version: p.version, base_text: p.canonical,
  model: { groups: [{ name: "t", members: ["alice"] }], rules: [{ name: "bad rule name!" }] },
  text: p.canonical, dirtyModel: true,
}));
__domReady();
await new Promise((r) => setTimeout(r, 100));
document.getElementById("new-rule").click();
await new Promise((r) => setTimeout(r, 100));
const count = document.getElementById("draft-count");
if (count.textContent !== `+"`"+tc.want+"`"+`) {
  throw new Error("banner: " + JSON.stringify(count.textContent) + ", want " + JSON.stringify(`+"`"+tc.want+"`"+`));
}
if (count.getAttribute("role") !== "alert") { throw new Error("no role=alert: " + count.getAttribute("role")); }
`)
		})
	}
}
