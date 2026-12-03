// Tests for agent labels (0.3.13): where an agent's labels come from (config,
// the signed join request, an owner's passkey-signed change), policy
// matching by label, what a label change revokes, and the proposal review
// text that says who a label rule covers.

package server_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/server"

	"golang.org/x/crypto/ssh"
)

// labelsPolicy: an approve rule for the agents labelled ci. gracie is the
// owner, alice an admin, bob a member (the agt8 environment).
const labelsPolicy = `group "ops" {
  members = ["gracie", "alice", "bob"]
}

roles {
  owners = ["gracie"]
  admins = ["alice"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "ci-access" {
  agents = ["label:ci"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}

`

// labelsEnv is the agt8 environment with the config agent "assistant"
// labelled ci and web, and labelsPolicy in force.
func labelsEnv(t *testing.T) *agentAdminEnv {
	t.Helper()
	e := setupAgentAdminServerWith(t, func(cfg map[string]any) {
		cfg["agents"].(map[string]any)["assistant"].(map[string]any)["labels"] = []string{"web", "ci"}
	})
	e.setPolicy(t, labelsPolicy)
	return e
}

// join enrolls an agent that asks for the labels (and has an approver key
// when asked) and approves it as the owner.
func (e *agentAdminEnv) join(t *testing.T, name, token string, labels []string, approver bool) {
	t.Helper()
	e.srv.ReleaseNameForTest(name) // these tests re-join a removed name (see agents_test.go enrollAgent)
	body := enrollBody(name, token)
	if labels != nil {
		body["labels"] = labels
	}
	if approver {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		body["approver_key"] = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPubKey(t, pub))))
	}
	code, out := enrollPost(t, e.h, "10.7.0.1", body)
	if code != 202 {
		t.Fatalf("join %s: %d %v", name, code, out)
	}
	id, _ := out["id"].(string)
	doc := enrollDocument(t, e.h, e.ownerCookie, id)
	code, out, _ = enrollSessionReq(t, e.h, e.ownerCookie, "POST", "/api/agents/enrollments/"+id+"/approve", signDoc(t, e.owner, doc))
	if code != 200 {
		t.Fatalf("approve join %s: %d %v", name, code, out)
	}
}

// setLabels changes the labels of an enrolled agent with the given person's
// session and passkey: the document is fetched, signed and posted.
func (e *agentAdminEnv) setLabels(t *testing.T, cookie string, key *softPasskey, name string, labels []string) (int, map[string]any) {
	t.Helper()
	code, doc := e.fetchDocument(t, cookie, "/api/agents/labels-document?name="+name+"&labels="+url.QueryEscape(strings.Join(labels, ",")))
	if code != 200 {
		return code, map[string]any{"stage": "document"}
	}
	body := signDoc(t, key, doc)
	body["labels"] = labels
	code, out, _ := e.sessionPost(t, cookie, "/api/agents/"+name+"/labels", body)
	return code, out
}

// agentDetail returns GET /api/agents/{name} as the owner.
func (e *agentAdminEnv) agentDetail(t *testing.T, name string) map[string]any {
	t.Helper()
	code, out, raw := enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/agents/"+name, nil)
	if code != 200 {
		t.Fatalf("agent %s: %d %s", name, code, raw)
	}
	return out
}

func strList(v any) []string {
	out := []string{}
	if l, ok := v.([]any); ok {
		for _, x := range l {
			out = append(out, x.(string))
		}
	}
	return out
}

func (e *agentAdminEnv) auditEvents(t *testing.T) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(e.auditFile)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var ev map[string]any
		if json.Unmarshal([]byte(line), &ev) == nil {
			out = append(out, ev)
		}
	}
	return out
}

func (e *agentAdminEnv) lastAudit(t *testing.T, event, agent string) map[string]any {
	t.Helper()
	var found map[string]any
	for _, ev := range e.auditEvents(t) {
		if ev["event"] == event && ev["agent"] == agent {
			found = ev
		}
	}
	return found
}

// A config agent's labels match a rule by label; an agent without the label
// gets no matching rule. The request record and its audit event keep the
// labels the agent had.
func TestLabelsConfigAgentMatchesRule(t *testing.T) {
	e := labelsEnv(t)
	e.join(t, "plain", "plain-8", nil, false)

	code, id := e.sshReq(t, "assistant-8")
	if code != 201 {
		t.Fatalf("labelled agent: %d, want 201", code)
	}
	code, _ = e.sshReq(t, "plain-8")
	if code != 403 {
		t.Fatalf("unlabelled agent: %d, want 403 no_matching_rule", code)
	}
	if got := e.srv.AgentLabelsForTest("assistant"); !reflect.DeepEqual(got, []string{"ci", "web"}) {
		t.Fatalf("config labels = %v, want sorted [ci web]", got)
	}
	rec := e.srv.RequestForTest(id)
	if got := rec.LabelsForTest(); !reflect.DeepEqual(got, []string{"ci", "web"}) {
		t.Fatalf("request labels = %v", got)
	}
	ev := e.lastAudit(t, "requested", "assistant")
	if ev == nil || !reflect.DeepEqual(strList(ev["labels"]), []string{"ci", "web"}) {
		t.Fatalf("requested audit event labels = %v", ev)
	}
	// The labels are in the state file too (the audit of a later decision
	// and a restart read them from the record).
	raw, _ := os.ReadFile(e.srv.StateFile())
	var st struct {
		Requests map[string]struct {
			Labels []string `json:"labels"`
		} `json:"requests"`
	}
	_ = json.Unmarshal(raw, &st)
	if got := st.Requests[id].Labels; !reflect.DeepEqual(got, []string{"ci", "web"}) {
		t.Fatalf("state file labels = %v", got)
	}
}

// The labels of a join request are in the enrollment document the owner
// signs, sorted, and approving the join gives the agent exactly them.
func TestLabelsJoinRequestIsSigned(t *testing.T) {
	e := labelsEnv(t)
	body := enrollBody("newbie", "newbie-8")
	body["labels"] = []string{"deploy", "ci"}
	code, out := enrollPost(t, e.h, "10.7.0.1", body)
	if code != 202 {
		t.Fatalf("join: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	// The owner sees the labels in Waiting to join.
	code, _, raw := enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/agents/enrollments", nil)
	var list []map[string]any
	_ = json.Unmarshal(raw, &list)
	if code != 200 || len(list) != 1 || !reflect.DeepEqual(strList(list[0]["labels"]), []string{"ci", "deploy"}) {
		t.Fatalf("waiting list: %d %s", code, raw)
	}
	doc := enrollDocument(t, e.h, e.ownerCookie, id)
	var d map[string]any
	_ = json.Unmarshal(doc, &d)
	if !reflect.DeepEqual(strList(d["labels"]), []string{"ci", "deploy"}) {
		t.Fatalf("signed document has labels %v: %s", d["labels"], doc)
	}
	code, out, _ = enrollSessionReq(t, e.h, e.ownerCookie, "POST", "/api/agents/enrollments/"+id+"/approve", signDoc(t, e.owner, doc))
	if code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}
	det := e.agentDetail(t, "newbie")
	if !reflect.DeepEqual(strList(det["labels"]), []string{"ci", "deploy"}) || det["labels_source"] != "join" || det["labels_rev"] != float64(0) {
		t.Fatalf("agent detail: %v", det)
	}
	if ev := e.lastAudit(t, "agent_enrolled", "newbie"); ev == nil || !reflect.DeepEqual(strList(ev["labels"]), []string{"ci", "deploy"}) {
		t.Fatalf("agent_enrolled audit: %v", ev)
	}
	// And the labels count at once: the agent is covered by the ci rule.
	if code, _ := e.sshReq(t, "newbie-8"); code != 201 {
		t.Fatalf("joined agent with ci: %d, want 201", code)
	}
}

// A join without labels has none, and bad labels are refused.
func TestLabelsJoinValidation(t *testing.T) {
	e := labelsEnv(t)
	many := []string{}
	for i := 0; i < 17; i++ {
		many = append(many, "l"+strings.Repeat("a", i))
	}
	n := 0
	for name, labels := range map[string][]string{
		"upper":     {"CI"},
		"digit":     {"1ci"},
		"space":     {"a b"},
		"empty":     {""},
		"too long":  {"a" + strings.Repeat("b", 32)},
		"duplicate": {"ci", "ci"},
		"17 labels": many,
		"prefix":    {"label:ci"},
	} {
		body := enrollBody("agent-x", "tok-x")
		body["labels"] = labels
		n++ // one client IP per case: the join rate limit is per IP
		code, out := enrollPost(t, e.h, fmt.Sprintf("10.7.1.%d", n), body)
		if code != 400 || out["error"] != "bad_labels" {
			t.Errorf("%s: %d %v, want 400 bad_labels", name, code, out)
		}
	}
	// 16 labels and a 32-character label are fine.
	body := enrollBody("agent-y", "tok-y")
	body["labels"] = append(many[:15:15], "a"+strings.Repeat("b", 31))
	if code, out := enrollPost(t, e.h, "10.7.2.1", body); code != 202 {
		t.Errorf("16 labels: %d %v, want 202", code, out)
	}
	e.join(t, "none", "none-8", nil, false)
	if got := strList(e.agentDetail(t, "none")["labels"]); len(got) != 0 {
		t.Errorf("no labels asked, got %v", got)
	}
}

// A signature is good for one change of one incarnation and one exact set.
func TestLabelsChangeSignatureCannotBeReplayed(t *testing.T) {
	e := labelsEnv(t)
	e.join(t, "worker-b", "worker-b-8", nil, false)

	// A signature for {ci} at revision 0.
	_, doc0 := e.fetchDocument(t, e.ownerCookie, "/api/agents/labels-document?name=worker-b&labels=ci")
	sig0 := signDoc(t, e.owner, doc0)
	sig0["labels"] = []string{"ci"}

	// It does not authorize another set.
	other := signDoc(t, e.owner, doc0)
	other["labels"] = []string{"ci", "db"}
	if code, _, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/worker-b/labels", other); code != 403 {
		t.Fatalf("signature over another set: %d, want 403", code)
	}
	// It works once.
	if code, _, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/worker-b/labels", sig0); code != 200 {
		t.Fatalf("first use: %d, want 200", code)
	}
	// The labels move on; replaying the old signature must not set {ci}
	// again.
	if code, out := e.setLabels(t, e.ownerCookie, e.owner, "worker-b", []string{"db"}); code != 200 {
		t.Fatalf("second change: %d %v", code, out)
	}
	if code, _, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/worker-b/labels", sig0); code != 403 {
		t.Fatalf("replay: %d, want 403", code)
	}
	if got := e.srv.AgentLabelsForTest("worker-b"); !reflect.DeepEqual(got, []string{"db"}) {
		t.Fatalf("labels after replay = %v, want [db]", got)
	}

	// A signature for the old incarnation is not good for an agent that
	// joined again under the same name.
	_, docOld := e.fetchDocument(t, e.ownerCookie, "/api/agents/labels-document?name=worker-b&labels=ci")
	staleOld := signDoc(t, e.owner, docOld)
	staleOld["labels"] = []string{"ci"}
	_, rmDoc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=worker-b&action=remove")
	// The rule names no agent explicitly, so the agent can be removed.
	if code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/worker-b/remove", signDoc(t, e.owner, rmDoc)); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}
	e.join(t, "worker-b", "worker-b-8b", nil, false)
	// Same revision (0 after the new join... the old one was 2), so make the
	// revisions equal first: two changes on the new incarnation.
	for _, set := range [][]string{{"x"}, {"y"}} {
		if code, out := e.setLabels(t, e.ownerCookie, e.owner, "worker-b", set); code != 200 {
			t.Fatalf("new incarnation change: %d %v", code, out)
		}
	}
	// {ci} at revision 2 of the old incarnation == revision 2 of the new
	// one, so only the enrollment id keeps the stale signature out.
	_, docNow := e.fetchDocument(t, e.ownerCookie, "/api/agents/labels-document?name=worker-b&labels=ci")
	var oldD, nowD map[string]any
	_ = json.Unmarshal(docOld, &oldD)
	_ = json.Unmarshal(docNow, &nowD)
	if oldD["rev"] != nowD["rev"] || oldD["enrollment_id"] == nowD["enrollment_id"] {
		t.Fatalf("test setup: old %v new %v", oldD, nowD)
	}
	if code, _, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/worker-b/labels", staleOld); code != 403 {
		t.Fatalf("stale incarnation: %d, want 403", code)
	}
}

// A label change acts like a policy change for that one agent: its pending
// requests are cancelled, its standing approvals revoked, its charters
// revoked; access already issued keeps working; other agents are untouched.
func TestLabelsChangeRevokesWhatDependedOnTheOldRules(t *testing.T) {
	e := labelsEnv(t)
	e.join(t, "builder", "builder-8", []string{"ci"}, false)
	e.join(t, "other", "other-8", []string{"ci"}, false)

	// Four requests wait: one is approved plainly (issued access), one is
	// approved with a standing approval, one stays pending, and one belongs
	// to another agent.
	_, issuedID := e.sshReq(t, "builder-8")
	_, standingSrc := e.sshReq(t, "builder-8")
	_, pendingID := e.sshReq(t, "builder-8")
	_, otherPending := e.sshReq(t, "other-8")
	_, gb := e.fetchDocument(t, e.ownerCookie, "/api/requests/"+issuedID+"/grant")
	if code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/requests/"+issuedID+"/approve", signDoc(t, e.owner, gb)); code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}
	cert := e.srv.RequestForTest(issuedID).CertificateForTest()
	if cert == "" {
		t.Fatal("no certificate issued")
	}
	_, gb2 := e.fetchDocument(t, e.ownerCookie, "/api/requests/"+standingSrc+"/grant")
	sa := standingAssertion(t, e.owner, e.owner.credID, gb2, 3600)
	sa["standing_seconds"] = 3600
	if code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/requests/"+standingSrc+"/approve", sa); code != 200 {
		t.Fatalf("standing approve: %d %v", code, out)
	}
	// The standing works: the next request is approved by it.
	if code, id := e.sshReq(t, "builder-8"); code != 201 || e.srv.RequestForTest(id).StateForTest() != "approved" {
		t.Fatalf("standing approval does not match before the change: %d", code)
	}
	if rec := e.srv.RequestForTest(pendingID); rec == nil || rec.StateForTest() != "pending" {
		t.Fatalf("pending request state: %v", rec)
	}

	// The builder keeps ci and gains db: the rules that cover it are the
	// same, but the set changed, so everything is re-asked.
	if code, out := e.setLabels(t, e.ownerCookie, e.owner, "builder", []string{"ci", "db"}); code != 200 {
		t.Fatalf("change: %d %v", code, out)
	}
	rec := e.srv.RequestForTest(pendingID)
	if rec.StateForTest() != "cancelled" || rec.CancelReasonForTest() == nil || *rec.CancelReasonForTest() != "policy_changed" {
		t.Errorf("pending request after change: %s %v", rec.StateForTest(), rec.CancelReasonForTest())
	}
	if rec := e.srv.RequestForTest(otherPending); rec.StateForTest() != "pending" {
		t.Errorf("another agent's pending request: %s, want pending", rec.StateForTest())
	}
	if got := e.srv.RequestForTest(issuedID); got.StateForTest() != "approved" || got.CertificateForTest() != cert {
		t.Errorf("issued access changed: %s", got.StateForTest())
	}
	found := false
	for _, ev := range e.auditEvents(t) {
		if ev["event"] == "standing_revoked" && ev["agent"] == "builder" && ev["error"] == "policy_changed" {
			found = true
		}
	}
	if !found {
		t.Error("no standing_revoked (policy_changed) event for the builder")
	}
	// The standing no longer pre-approves: the next request waits.
	if code, id := e.sshReq(t, "builder-8"); code != 201 || e.srv.RequestForTest(id).StateForTest() != "pending" {
		t.Errorf("request after change: %d, want pending", code)
	}

	// Losing the label: the agent is no longer covered at all, now.
	if code, out := e.setLabels(t, e.ownerCookie, e.owner, "builder", []string{"db"}); code != 200 {
		t.Fatalf("drop ci: %d %v", code, out)
	}
	if code, _ := e.sshReq(t, "builder-8"); code != 403 {
		t.Errorf("request without the label: %d, want 403", code)
	}
	if code, _ := e.sshReq(t, "other-8"); code != 201 {
		t.Errorf("other agent still covered: %d, want 201", code)
	}
}

// The charters an agent leads end when its labels change; a charter needs
// the supervisor to be covered by the rule through a label it has now.
func TestLabelsChangeRevokesCharters(t *testing.T) {
	e := labelsEnv(t)
	e.join(t, "lead", "lead-8", []string{"ci"}, true)
	e.join(t, "nolabel", "nolabel-8", nil, true)

	newCharter := func(token string) (int, string) {
		raw, _ := json.Marshal(map[string]any{"rules": []string{"ci-access"}, "max_workers": 2, "hours": 2, "reason": "test"})
		code, out := e.agentBody(t, "POST", "/api/charters", token, raw)
		return code, stringOf(out["id"])
	}
	if code, out := newCharter("nolabel-8"); code != 403 {
		t.Fatalf("charter by an agent without the label: %d %v, want 403 not_in_rule", code, out)
	}
	code, id := newCharter("lead-8")
	if code != 201 {
		t.Fatalf("charter by the labelled agent: %d", code)
	}
	e.charterApprove(t, id)

	if code, out := e.setLabels(t, e.ownerCookie, e.owner, "lead", []string{"web"}); code != 200 {
		t.Fatalf("change: %d %v", code, out)
	}
	code, _, raw := enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/charters", nil)
	var list []map[string]any
	_ = json.Unmarshal(raw, &list)
	if code != 200 || len(list) != 1 || list[0]["state"] != "revoked" {
		t.Fatalf("charter after label change: %d %s", code, raw)
	}
	ev := e.lastAudit(t, "charter_revoked", "lead")
	if ev == nil || ev["credential_name"] != "policy_changed" {
		t.Fatalf("charter_revoked audit = %v", ev)
	}
}

// agentBody sends a raw JSON body as the agent token.
func (e *agentAdminEnv) agentBody(t *testing.T, method, path, token string, body []byte) (int, map[string]any) {
	t.Helper()
	return labelsAgentBody(t, e, method, path, token, body)
}

// A worker does not inherit its supervisor's labels.
func TestLabelsWorkersDoNotInherit(t *testing.T) {
	e := labelsEnv(t)
	e.join(t, "lead", "lead-8", []string{"ci"}, true)
	if got := e.srv.AgentLabelsForTest("lead/w1"); len(got) != 0 {
		t.Fatalf("worker labels = %v, want none", got)
	}
	if got := e.srv.AgentLabelsForTest("lead"); !reflect.DeepEqual(got, []string{"ci"}) {
		t.Fatalf("supervisor labels = %v", got)
	}
	// A worker minted by a labelled supervisor is not covered by the label
	// rule (only by a rule that names "lead/*").
	raw, _ := json.Marshal(map[string]any{"rules": []string{"ci-access"}, "max_workers": 2, "hours": 2, "reason": "test"})
	code, out := e.agentBody(t, "POST", "/api/charters", "lead-8", raw)
	if code != 201 {
		t.Fatalf("charter: %d %v", code, out)
	}
	e.charterApprove(t, stringOf(out["id"]))
	wraw, _ := json.Marshal(map[string]any{"name": "w1"})
	code, wOut := e.agentBody(t, "POST", "/api/charters/"+stringOf(out["id"])+"/workers", "lead-8", wraw)
	if code != 201 {
		t.Fatalf("worker: %d %v", code, wOut)
	}
	if code, _ := e.sshReq(t, stringOf(wOut["token"])); code != 403 {
		t.Fatalf("worker request under a label-only rule: %d, want 403", code)
	}
}

// The policy summary says who a label rule covers now, the catalog lists the
// labels, and a proposal says who its label rules would reach.
func TestLabelsSummaryCatalogAndProposalNotes(t *testing.T) {
	e := labelsEnv(t)
	e.join(t, "builder", "builder-8", []string{"ci"}, false)

	_, _, raw := enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/policy", nil)
	var pol struct {
		Summary []string `json:"summary"`
	}
	_ = json.Unmarshal(raw, &pol)
	want := "agents labelled ci (now: 2 agents: assistant, builder) may request"
	if !strings.Contains(strings.Join(pol.Summary, "\n"), want) {
		t.Fatalf("summary lacks %q:\n%s", want, strings.Join(pol.Summary, "\n"))
	}

	_, cat, _ := enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/catalog", nil)
	labels, _ := cat["labels"].([]any)
	got := map[string][]string{}
	for _, l := range labels {
		m := l.(map[string]any)
		got[m["label"].(string)] = strList(m["agents"])
	}
	if !reflect.DeepEqual(got, map[string][]string{"ci": {"assistant", "builder"}, "web": {"assistant"}}) {
		t.Fatalf("catalog labels = %v", got)
	}

	// A proposal naming a label that nobody has yet is allowed, and says so.
	text := labelsPolicy + `rule "db-access" {
  agents = ["label:db", "label:web"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`
	_, text = legacySplit(t, text)
	code, _, rawCheck := enrollSessionReq(t, e.h, e.ownerCookie, "POST", "/api/policy/check", map[string]any{"text": text})
	var chk struct {
		OK      bool     `json:"ok"`
		Summary []string `json:"summary"`
	}
	_ = json.Unmarshal(rawCheck, &chk)
	if code != 200 || !chk.OK {
		t.Fatalf("check: %d %s", code, rawCheck)
	}
	joined := strings.Join(chk.Summary, "\n")
	if !strings.Contains(joined, "agents labelled db (now: no agents) and agents labelled web (now: 1 agent: assistant)") {
		t.Fatalf("check summary:\n%s", joined)
	}
	code, _, rawProp := enrollSessionReq(t, e.h, e.ownerCookie, "POST", "/api/policy/proposals", map[string]any{"text": text, "base_version": e.srv.PolicyVersionForTest(), "summary": "db rule"})
	if code != 201 {
		t.Fatalf("proposal: %d %s", code, rawProp)
	}
	_, _, rawList := enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/policy/proposals", nil)
	var props []struct {
		Meaning []string `json:"meaning"`
	}
	_ = json.Unmarshal(rawList, &props)
	wantMeaning := []string{
		`Rule "ci-access" covers 2 agents now (assistant, builder); it will also cover any agent that gets the label ci later.`,
		`Rule "ci-access" matches 1 host now (web1).`,
		`Rule "db-access" covers 1 agent now (assistant); it will also cover any agent that gets the label db and any agent that gets the label web later.`,
		`Rule "db-access" matches 1 host now (web1).`,
	}
	if len(props) != 1 || !reflect.DeepEqual(props[0].Meaning, wantMeaning) {
		t.Fatalf("meaning = %s", rawList)
	}
	// The check answer and the policy in force say the same about the rules.
	var chk2 struct {
		Meaning []string `json:"meaning"`
	}
	_ = json.Unmarshal(rawCheck, &chk2)
	if !reflect.DeepEqual(chk2.Meaning, wantMeaning) {
		t.Fatalf("check meaning = %v", chk2.Meaning)
	}
	var cur struct {
		Meaning []string `json:"meaning"`
	}
	_, _, rawPol := enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/policy", nil)
	_ = json.Unmarshal(rawPol, &cur)
	if len(cur.Meaning) != 2 || cur.Meaning[0] != wantMeaning[0] {
		t.Fatalf("policy meaning = %v", cur.Meaning)
	}
}

// A host pattern is shown as meaning too: how many hosts it matches now, and
// that hosts added to the Targets text later will match it as well.
func TestLabelsHostPatternMeaning(t *testing.T) {
	e := labelsEnv(t)
	text := labelsPolicy + `rule "all-web" {
  agents = ["assistant"]
  ssh {
    hosts  = ["web*"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`
	_, text = legacySplit(t, text)
	_, _, rawCheck := enrollSessionReq(t, e.h, e.ownerCookie, "POST", "/api/policy/check", map[string]any{"text": text})
	var chk struct {
		Meaning []string `json:"meaning"`
	}
	_ = json.Unmarshal(rawCheck, &chk)
	want := []string{
		`Rule "ci-access" covers 1 agent now (assistant); it will also cover any agent that gets the label ci later.`,
		`Rule "ci-access" matches 1 host now (web1).`,
		`Rule "all-web" covers 1 agent now (assistant).`,
		`Rule "all-web" matches 1 host now (web1); it will also match hosts that you add to Targets later.`,
	}
	if !reflect.DeepEqual(chk.Meaning, want) {
		t.Fatalf("meaning = %q, want %q", chk.Meaning, want)
	}
}

// A team lists agents by name only: an approver is never "whoever has a
// label".
func TestLabelsTeamRefusesLabelEntries(t *testing.T) {
	e := labelsEnv(t)
	people, _ := legacySplit(t, labelsPolicy)
	people = strings.Replace(people, `members = ["gracie", "alice", "bob"]`, "members = [\"gracie\", \"alice\", \"bob\"]\n  agents = [\"label:ci\"]", 1)
	_, _, raw := enrollSessionReq(t, e.h, e.ownerCookie, "POST", "/api/policy/check", map[string]any{"text_name": "people", "text": people})
	if !strings.Contains(string(raw), "a team lists agents by name, not by label") {
		t.Fatalf("check answer: %s", raw)
	}
}

func labelsAgentBody(t *testing.T, e *agentAdminEnv, method, path, token string, body []byte) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// A request is evaluated with the labels the agent has when it asks, and it
// is stored only if they are still the same: when the labels change between
// the evaluation and the insert, the request is refused with 409
// policy_changed and nothing is stored.
func TestLabelsChangeDuringSubmitRefusesTheRequest(t *testing.T) {
	e := labelsEnv(t)
	e.join(t, "builder", "builder-8", []string{"ci"}, false)
	changed := false
	e.srv.SetSubmitTestHook(func() {
		if changed {
			return
		}
		changed = true
		if code, out := e.setLabels(t, e.ownerCookie, e.owner, "builder", []string{"web"}); code != 200 {
			t.Errorf("change in the hook: %d %v", code, out)
		}
	})
	code, id := e.sshReq(t, "builder-8")
	if code != 409 || id != "" {
		t.Fatalf("request while the labels changed: %d %q, want 409 and no request", code, id)
	}
	// The next request is judged with the new labels: no rule covers it.
	if code, _ := e.sshReq(t, "builder-8"); code != 403 {
		t.Fatalf("request with the new labels: %d, want 403", code)
	}
}

// labelsAllowPolicy adds an allow rule for label ci to labelsPolicy.
const labelsAllowPolicy = labelsPolicy + `rule "ci-auto" {
  decision = "allow"
  agents   = ["label:ci"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl = "10m"
}
`

// Approving a join with a label can give access, so the Waiting list names
// the rules the requested labels put the agent under, allow rules included.
func TestLabelsJoinListsTheRulesTheLabelsPutItIn(t *testing.T) {
	e := labelsEnv(t)
	e.setPolicy(t, labelsAllowPolicy)
	for i, labels := range [][]string{{"ci"}, {"web"}, {"ci", "ci-x"}} {
		body := enrollBody(fmt.Sprintf("cand-%d", i), fmt.Sprintf("cand-%d-8", i))
		body["labels"] = labels
		if code, out := enrollPost(t, e.h, fmt.Sprintf("10.8.0.%d", i+1), body); code != 202 {
			t.Fatalf("join: %d %v", code, out)
		}
	}
	_, _, raw := enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/agents/enrollments", nil)
	var list []struct {
		Name  string `json:"name"`
		Rules []struct{ Name, Decision, Connector string }
	}
	if err := json.Unmarshal(raw, &list); err != nil || len(list) != 3 {
		t.Fatalf("list: %v %s", err, raw)
	}
	got := map[string]string{}
	for _, x := range list {
		s := []string{}
		for _, r := range x.Rules {
			s = append(s, r.Decision+":"+r.Name+":"+r.Connector)
		}
		got[x.Name] = strings.Join(s, ",")
	}
	want := map[string]string{"cand-0": "approve:ci-access:ssh,allow:ci-auto:ssh", "cand-1": "", "cand-2": "approve:ci-access:ssh,allow:ci-auto:ssh"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("rules = %v, want %v", got, want)
	}
	if !strings.Contains(string(raw), `"rules":[]`) {
		t.Fatalf("an enrollment with no rule must list [] : %s", raw)
	}
}

// Who has which label is shown to admins, owners and policy approvers only.
func TestLabelsWhoHasWhichIsNotShownToMembers(t *testing.T) {
	e := labelsEnv(t)
	// bob is a member who is in no policy_approvers team.
	e.setPolicy(t, strings.Replace(labelsPolicy, `policy_approvers = ["ops"]`, `policy_approvers = ["appr"]`, 1)+`group "appr" {
  members = ["gracie", "alice"]
}
`)
	e.join(t, "lead", "lead-8", []string{"ci"}, true)
	raw, _ := json.Marshal(map[string]any{"rules": []string{"ci-access"}, "max_workers": 2, "hours": 2, "reason": "test"})
	code, out := e.agentBody(t, "POST", "/api/charters", "lead-8", raw)
	if code != 201 {
		t.Fatalf("charter: %d %v", code, out)
	}
	chID := stringOf(out["id"])
	text := e.srv.PolicyTextForTest() + `rule "db-access" {
  agents = ["label:ci"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
}
`
	if code, _, b := enrollSessionReq(t, e.h, e.ownerCookie, "POST", "/api/policy/proposals", map[string]any{"text": text, "base_version": e.srv.PolicyVersionForTest(), "summary": "x"}); code != 201 {
		t.Fatalf("proposal: %d %s", code, b)
	}
	// What each person sees of the label mapping.
	probe := func(cookie string) (cat, policyNow, notes, charter bool) {
		_, c, _ := enrollSessionReq(t, e.h, cookie, "GET", "/api/catalog", nil)
		l, _ := c["labels"].([]any)
		cat = len(l) > 0
		_, _, p := enrollSessionReq(t, e.h, cookie, "GET", "/api/policy", nil)
		policyNow = strings.Contains(string(p), "(now:")
		_, _, pr := enrollSessionReq(t, e.h, cookie, "GET", "/api/policy/proposals", nil)
		notes = strings.Contains(string(pr), "agent now (") || strings.Contains(string(pr), "agents now (")
		_, _, cr := enrollSessionReq(t, e.h, cookie, "GET", "/api/charters/"+chID+"/rules", nil)
		charter = strings.Contains(string(cr), "(now:")
		// The check endpoint too.
		_, _, ck := enrollSessionReq(t, e.h, cookie, "POST", "/api/policy/check", map[string]any{"text": text})
		if strings.Contains(string(ck), "(now:") != policyNow {
			t.Errorf("check endpoint disagrees with the policy endpoint")
		}
		return
	}
	for who, c := range map[string]string{"owner": e.ownerCookie, "admin": e.adminCookie} {
		if a, b, n, ch := probe(c); !a || !b || !n || !ch {
			t.Errorf("%s: catalog=%v summary=%v notes=%v charter=%v, want all", who, a, b, n, ch)
		}
	}
	if a, b, n, ch := probe(e.memberCookie); a || b || n || ch {
		t.Errorf("member: catalog=%v summary=%v notes=%v charter=%v, want none", a, b, n, ch)
	}
	// The member still gets the rule text, without the who.
	_, _, p := enrollSessionReq(t, e.h, e.memberCookie, "GET", "/api/policy", nil)
	if !strings.Contains(string(p), "agents labelled ci may request") {
		t.Errorf("member summary lacks the plain rule: %s", p)
	}
	// A policy approver who is neither admin nor owner sees them.
	e.setPolicy(t, strings.Replace(labelsPolicy, `policy_approvers = ["ops"]`, `policy_approvers = ["appr"]`, 1)+`group "appr" {
  members = ["gracie", "bob"]
}
`)
	if a, b, _, _ := probe(e.memberCookie); !a || !b {
		t.Errorf("policy approver: catalog=%v summary=%v, want both", a, b)
	}
}

// Names of API routes cannot be agent names.
func TestLabelsReservedAgentNames(t *testing.T) {
	e := labelsEnv(t)
	for i, name := range []string{"labels-document", "decision-document"} {
		code, out := enrollPost(t, e.h, fmt.Sprintf("10.9.0.%d", i+1), enrollBody(name, "tok-"+name))
		if code != 400 || out["error"] != "bad_name" {
			t.Errorf("%s: %d %v, want 400 bad_name", name, code, out)
		}
	}
}

// The signed labels are checked before the passkey counter is spent: a join
// refused for a label mismatch costs the owner nothing, so the same
// assertion works once the mismatch is gone.
func TestLabelsApproveChecksSignedLabelsBeforeSpendingTheCounter(t *testing.T) {
	e := labelsEnv(t)
	body := enrollBody("early", "early-8")
	body["labels"] = []string{"ci"}
	_, out := enrollPost(t, e.h, "10.7.0.1", body)
	id, _ := out["id"].(string)
	doc := enrollDocument(t, e.h, e.ownerCookie, id)
	digest := sha256.Sum256(doc)
	res := softkey.AssertCounter(e.owner.priv, e.owner.spki, -8, e.owner.credID, digest[:], testOrigin, testRPID, 0x05, 7)
	a := map[string]any{"credential_id": res.CredentialID, "client_data_json": res.ClientDataJSON, "authenticator_data": res.AuthenticatorData, "signature": res.Signature}
	e.srv.SetEnrollmentLabelsForTest(id, []string{"web"})
	if code, _, _ := enrollSessionReq(t, e.h, e.ownerCookie, "POST", "/api/agents/enrollments/"+id+"/approve", a); code != 500 {
		t.Fatalf("mismatch: %d, want 500", code)
	}
	e.srv.SetEnrollmentLabelsForTest(id, []string{"ci"})
	if code, out, _ := enrollSessionReq(t, e.h, e.ownerCookie, "POST", "/api/agents/enrollments/"+id+"/approve", a); code != 200 {
		t.Fatalf("same assertion after the mismatch is gone: %d %v, want 200 (the counter was spent)", code, out)
	}
}

// A malformed label in a signed document is never stored.
func TestLabelsOfEnrollmentDocValidates(t *testing.T) {
	for doc, want := range map[string]bool{
		`{"labels":["b","a"]}`:   true,
		`{"labels":[]}`:          true,
		`{}`:                     true,
		`{"labels":["Bad"]}`:     false,
		`{"labels":["a","a"]}`:   false,
		`{"labels":["label:x"]}`: false,
		`not json`:               false,
	} {
		_, ok := server.LabelsOfEnrollmentDocForTest([]byte(doc))
		if ok != want {
			t.Errorf("%s: ok=%v, want %v", doc, ok, want)
		}
	}
}

// A label change cancels each pending request with an audit event and lists
// them in agent_labels_changed.
func TestLabelsChangeAuditsEachCancelledRequest(t *testing.T) {
	e := labelsEnv(t)
	e.join(t, "builder", "builder-8", []string{"ci"}, false)
	_, id1 := e.sshReq(t, "builder-8")
	_, id2 := e.sshReq(t, "builder-8")
	if code, out := e.setLabels(t, e.ownerCookie, e.owner, "builder", []string{"web"}); code != 200 {
		t.Fatalf("change: %d %v", code, out)
	}
	seen := map[string]bool{}
	for _, ev := range e.auditEvents(t) {
		if ev["event"] == "cancelled" && ev["agent"] == "builder" && ev["error"] == "policy_changed" {
			seen[ev["id"].(string)] = true
		}
	}
	if !seen[id1] || !seen[id2] || len(seen) != 2 {
		t.Fatalf("cancelled events = %v, want %s and %s", seen, id1, id2)
	}
	ev := e.lastAudit(t, "agent_labels_changed", "builder")
	got := strList(ev["cancelled"])
	sort.Strings(got)
	want := []string{id1, id2}
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("agent_labels_changed cancelled = %v, want %v", got, want)
	}
}

// Labels and incarnations together: the label events carry the agent's
// incarnation (enrolled:<enrollment id>, the id the label document binds), a
// request record keeps its labels and its source in the state file, and a
// label change of a re-enrolled agent acts on the new incarnation only.
func TestLabelsAndIncarnations(t *testing.T) {
	e := labelsEnv(t)
	e.join(t, "builder", "builder-8", []string{"ci"}, false)
	_, doc := e.fetchDocument(t, e.ownerCookie, "/api/agents/labels-document?name=builder&labels=web")
	var d map[string]any
	_ = json.Unmarshal(doc, &d)
	inst1 := "enrolled:" + d["enrollment_id"].(string)

	_, reqID := e.sshReq(t, "builder-8")
	raw, _ := os.ReadFile(e.srv.StateFile())
	var st struct {
		Requests map[string]struct {
			Labels   []string `json:"labels"`
			SourceIP string   `json:"source_ip"`
			Inst     string   `json:"agent_inst"`
		} `json:"requests"`
	}
	_ = json.Unmarshal(raw, &st)
	if r := st.Requests[reqID]; !reflect.DeepEqual(r.Labels, []string{"ci"}) || r.SourceIP == "" || r.Inst != inst1 {
		t.Fatalf("request record = %+v, want labels, source and incarnation", r)
	}
	if code, out := e.setLabels(t, e.ownerCookie, e.owner, "builder", []string{"web"}); code != 200 {
		t.Fatalf("change: %d %v", code, out)
	}
	for _, name := range []string{"agent_labels_changed", "cancelled"} {
		ev := e.lastAudit(t, name, "builder")
		if ev == nil || ev["agent_inst"] != inst1 {
			t.Fatalf("%s event = %v, want agent_inst %s", name, ev, inst1)
		}
	}

	// The agent is removed and joins again: a new incarnation. Its label
	// change must not touch anything of the first one, and its own pending
	// request is cancelled.
	_, rmDoc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=builder&action=remove")
	if code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/builder/remove", signDoc(t, e.owner, rmDoc)); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}
	e.join(t, "builder", "builder-8b", []string{"ci"}, false)
	_, id2 := e.sshReq(t, "builder-8b")
	if code, out := e.setLabels(t, e.ownerCookie, e.owner, "builder", []string{"db"}); code != 200 {
		t.Fatalf("change 2: %d %v", code, out)
	}
	rec := e.srv.RequestForTest(id2)
	if rec.StateForTest() != "cancelled" {
		t.Fatalf("pending request of the new incarnation: %s", rec.StateForTest())
	}
	ev := e.lastAudit(t, "agent_labels_changed", "builder")
	if ev["agent_inst"] == inst1 || !strings.HasPrefix(ev["agent_inst"].(string), "enrolled:") {
		t.Fatalf("second change names the old incarnation: %v", ev["agent_inst"])
	}
}

// The audit log does not give a member the label mapping the catalog hides:
// the audit API, the export and the search drop the labels (and search runs on
// the redacted copy, so a label cannot be guessed); admins and policy
// approvers see them.
func TestLabelsAreRedactedFromTheAuditLogForMembers(t *testing.T) {
	e := labelsEnv(t)
	// bob is a member and in no policy_approvers team.
	e.setPolicy(t, strings.Replace(labelsPolicy, `policy_approvers = ["ops"]`, `policy_approvers = ["appr"]`, 1)+`group "appr" {
  members = ["gracie", "alice"]
}
`)
	e.join(t, "builder", "builder-8", []string{"ci"}, false)
	if code, _ := e.sshReq(t, "builder-8"); code != 201 {
		t.Fatalf("request: %d", code)
	}
	if code, out := e.setLabels(t, e.ownerCookie, e.owner, "builder", []string{"ci", "zz-secret"}); code != 200 {
		t.Fatalf("change: %d %v", code, out)
	}
	paths := []string{"/api/audit?limit=200", "/api/audit/export?format=jsonl", "/api/audit/export?format=csv"}
	for _, p := range paths {
		_, _, raw := enrollSessionReq(t, e.h, e.memberCookie, "GET", p, nil)
		for _, leak := range []string{`"labels"`, `"labels_old"`, "zz-secret"} {
			if strings.Contains(string(raw), leak) {
				t.Errorf("member %s shows %s", p, leak)
			}
		}
		_, _, raw = enrollSessionReq(t, e.h, e.ownerCookie, "GET", p, nil)
		if !strings.Contains(string(raw), "agent_labels_changed") {
			t.Errorf("owner %s lacks the events: %s", p, raw)
		}
	}
	// Search: a member finds nothing by a label, an admin does.
	count := func(cookie, q string) int {
		_, _, raw := enrollSessionReq(t, e.h, cookie, "GET", "/api/audit?limit=200&q="+q, nil)
		var out struct {
			Events []map[string]any `json:"events"`
		}
		_ = json.Unmarshal(raw, &out)
		return len(out.Events)
	}
	if n := count(e.memberCookie, "zz-secret"); n != 0 {
		t.Errorf("member search for a label found %d events", n)
	}
	if n := count(e.adminCookie, "zz-secret"); n == 0 {
		t.Errorf("admin search for a label found nothing")
	}
	// Labels in the admin's view.
	_, _, raw := enrollSessionReq(t, e.h, e.adminCookie, "GET", "/api/audit?limit=200&event=agent_labels_changed", nil)
	if !strings.Contains(string(raw), `"labels":["ci","zz-secret"]`) || !strings.Contains(string(raw), `"labels_old":["ci"]`) {
		t.Errorf("admin audit lacks the labels: %s", raw)
	}
	// A policy approver who is neither admin nor owner reads only the events
	// about requests and proposals they decide (0.4.6): the label events are
	// not among them.
	e.setPolicy(t, strings.Replace(labelsPolicy, `policy_approvers = ["ops"]`, `policy_approvers = ["appr"]`, 1)+`group "appr" {
  members = ["gracie", "bob"]
}
`)
	if n := count(e.memberCookie, "zz-secret"); n != 0 {
		t.Errorf("a policy approver who is a member found %d label events", n)
	}
	// Request summaries carry no labels at all.
	_, id := e.sshReq(t, "builder-8")
	_ = id
	_, _, inbox := enrollSessionReq(t, e.h, e.memberCookie, "GET", "/api/requests", nil)
	if strings.Contains(string(inbox), `"labels"`) {
		t.Errorf("request list carries labels: %s", inbox)
	}
}
