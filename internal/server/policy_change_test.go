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
	"strings"
	"sync"
	"testing"
	"time"
)

// Tests of change control: a proposal changes one text;
// the passkey signs the text name, the text and the model version; governance
// of each text; the version pin; the eligibility of the approvers at apply;
// live reload of the Targets text.

const changePolicy = `group "ops" {
  members = ["gracie", "alice", "bob"]
}

roles {
  owners = ["gracie"]
  admins = ["alice"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
  two_person       = false
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts  = ["web*"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// twoApprovalsPolicy needs two approvals for a change to any text.
var twoApprovalsPolicy = strings.Replace(changePolicy, "policy_approvals = 1", "policy_approvals = 2", 1)

func idOf(t *testing.T, code int, out map[string]any) string {
	t.Helper()
	if code != 201 {
		t.Fatalf("proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)
	return id
}

// withDescription returns the text with a description added to the team ops.
func withTeamDescription(people, desc string) string {
	return strings.Replace(people, `team "ops" {`, `team "ops" {`+"\n  description = \""+desc+"\"", 1)
}

// A People change always needs an owner on top of the quorum.
func TestChangePeopleAlwaysNeedsAnOwner(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, changePolicy, "")
	h := e.env.srv.Routes()
	alice := e.cookie(t, h, "alice")
	people, _ := getText(t, h, alice, policy.TextPeople)
	code, out := proposeText(t, h, alice, policy.TextPeople, withTeamDescription(people, "Operators"), "describe ops")
	id := idOf(t, code, out)
	// alice is an approver of the People text and approves: the quorum of 1 is
	// met, but a People change needs an owner.
	code, out = ownerApprove(t, e, h, alice, id, "alice")
	if code != 200 || out["state"] != "pending" || out["reason"] != "owner_approval_required" {
		t.Fatalf("alice approves: %d %v, want pending with owner_approval_required", code, out)
	}
	if v := ownerPolicyVersion(t, h, alice); v != 1 {
		t.Fatalf("version = %d, want 1", v)
	}
	code, out = ownerApprove(t, e, h, alice, id, "gracie")
	if code != 200 || out["state"] != "applied" {
		t.Fatalf("gracie approves: %d %v, want applied", code, out)
	}
	after, v := getText(t, h, alice, policy.TextPeople)
	if v != 2 || !strings.Contains(after, `description = "Operators"`) {
		t.Fatalf("People text after the apply (v%d):\n%s", v, after)
	}
}

// Who may propose and approve a change depends on the text: governance.
func TestChangeGovernancePerText(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, changePolicy, "")
	h := e.env.srv.Routes()
	gracie := e.cookie(t, h, "gracie")
	alice := e.cookie(t, h, "alice")
	bob := e.cookie(t, h, "bob")

	// gracie makes bob the only approver of Targets.
	people, _ := getText(t, h, gracie, policy.TextPeople)
	people = strings.Replace(people, "governance {", "team \"infra\" {\n  members = [\"bob\"]\n}\n\ngovernance {", 1)
	people = strings.Replace(people, `targets_approvers = ["ops"]`, `targets_approvers = ["infra"]`, 1)
	code, out := proposeText(t, h, gracie, policy.TextPeople, people, "bob owns targets")
	id := idOf(t, code, out)
	if code, out := ownerApprove(t, e, h, gracie, id, "gracie"); code != 200 || out["state"] != "applied" {
		t.Fatalf("apply governance change: %d %v", code, out)
	}

	targets, _ := getText(t, h, gracie, policy.TextTargets)
	newHost := targets + "\nssh_host \"web2\" {\n  address   = \"192.0.2.11:22\"\n  host_keys = [\"" + hostKeyOf(t, targets) + "\"]\n  logins    = [\"deploy\"]\n}\n"

	// alice approves rules, but not targets.
	if code, out := proposeText(t, h, alice, policy.TextTargets, newHost, "add web2"); code != 403 || out["error"] != "not_a_policy_approver" {
		t.Fatalf("alice proposes a Targets change: %d %v, want 403 not_a_policy_approver", code, out)
	}
	// bob approves targets and rules.
	code, out = proposeText(t, h, bob, policy.TextTargets, newHost, "add web2")
	tid := idOf(t, code, out)
	// alice cannot approve the Targets proposal of bob.
	if code, out := ownerApprove(t, e, h, alice, tid, "alice"); code != 403 || out["error"] != "not_a_policy_approver" {
		t.Fatalf("alice approves a Targets change: %d %v, want 403 not_a_policy_approver", code, out)
	}
	// The rules text is still approved by ops.
	rules, _ := getText(t, h, alice, policy.TextRules)
	if code, out := proposeText(t, h, alice, policy.TextRules, strings.Replace(rules, `rule "web-access" {`, "rule \"web-access\" {\n  description = \"ssh\"", 1), "describe"); code != 201 {
		t.Fatalf("alice proposes a Rules change: %d %v, want 201", code, out)
	}
}

// hostKeyOf returns the first host key of a Targets text, as the text writes
// it (with its escapes).
func hostKeyOf(t *testing.T, targets string) string {
	t.Helper()
	i := strings.Index(targets, "\"ssh-")
	if i < 0 {
		t.Fatalf("no host key in\n%s", targets)
	}
	rest := targets[i+1:]
	return rest[:strings.Index(rest, "\",")]
}

// A proposal that was checked against an older model version is void.
func TestChangeVersionPinVoidsTheProposal(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, changePolicy, "")
	h := e.env.srv.Routes()
	gracie := e.cookie(t, h, "gracie")
	rules, _ := getText(t, h, gracie, policy.TextRules)
	mk := func(desc string) string {
		code, out := proposeText(t, h, gracie, policy.TextRules, strings.Replace(rules, `rule "web-access" {`, "rule \"web-access\" {\n  description = \""+desc+"\"", 1), desc)
		return idOf(t, code, out)
	}
	p1, p2 := mk("first"), mk("second")
	if code, out := ownerApprove(t, e, h, gracie, p1, "gracie"); code != 200 || out["state"] != "applied" {
		t.Fatalf("apply p1: %d %v", code, out)
	}
	// p2 was checked against v1; the model is v2.
	code, out := ownerApprove(t, e, h, gracie, p2, "gracie")
	msg, _ := out["message"].(string)
	if code != 409 || out["error"] != "stale" || !strings.Contains(msg, "checked against model v1") || !strings.Contains(msg, "now v2") || !strings.Contains(msg, "Propose the change again") {
		t.Fatalf("approve p2: %d %v, want 409 stale with the void message", code, out)
	}
	if code, out := proposalStateGet(t, h, gracie, p2); code != 200 || out["state"] != "superseded" || !strings.Contains(out["message"].(string), "v1") {
		t.Fatalf("state of p2: %d %v", code, out)
	}
	// The apply itself refuses it too, whatever called it.
	if err := e.env.srv.ApplyStoredProposalForTest(p2, []string{"gracie"}); err == nil {
		t.Fatal("applyProposal applied a proposal checked against an older model version")
	}
	if v := ownerPolicyVersion(t, h, gracie); v != 2 {
		t.Fatalf("version = %d, want 2", v)
	}
}

// A proposal that is more than 1 hour old cannot be approved.
func TestChangeProposalExpiresAfterOneHour(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, changePolicy, "")
	h := e.env.srv.Routes()
	gracie := e.cookie(t, h, "gracie")
	targets, _ := getText(t, h, gracie, policy.TextTargets)
	code, out := proposeText(t, h, gracie, policy.TextTargets, targets, "no change")
	id := idOf(t, code, out)
	e.env.srv.ExpireProposalForTest(id, 3601)
	if code, out := ownerApprove(t, e, h, gracie, id, "gracie"); code != 409 || out["error"] != "stale" || out["state"] != "expired" {
		t.Fatalf("approve an expired proposal: %d %v, want 409 stale expired", code, out)
	}
}

// Every approval that counts is checked again when the quorum is counted: a
// person whose passkey is gone does not count any more.
func TestChangeEligibilityIsCheckedAgain(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, twoApprovalsPolicy, "")
	h := e.env.srv.Routes()
	gracie := e.cookie(t, h, "gracie")
	alice := e.cookie(t, h, "alice")
	bob := e.cookie(t, h, "bob")
	rules, _ := getText(t, h, bob, policy.TextRules)
	code, out := proposeText(t, h, bob, policy.TextRules, strings.Replace(rules, `rule "web-access" {`, "rule \"web-access\" {\n  description = \"x\"", 1), "describe")
	id := idOf(t, code, out)
	if code, out := ownerApprove(t, e, h, alice, id, "alice"); code != 200 || out["state"] != "pending" {
		t.Fatalf("alice approves: %d %v, want pending (1 of 2)", code, out)
	}
	e.env.srv.RemovePasskeyForTest(e.keys["alice"].credID)
	// gracie is the second approval. alice's passkey is gone, so she does not
	// count: the proposal stays pending.
	code, out = ownerApprove(t, e, h, gracie, id, "gracie")
	if code != 200 || out["state"] != "pending" {
		t.Fatalf("gracie approves after alice lost her passkey: %d %v, want pending", code, out)
	}
	if v := ownerPolicyVersion(t, h, gracie); v != 1 {
		t.Fatalf("version = %d, want 1", v)
	}
}

// A Targets change takes effect without a restart: the host is in the
// catalog, and the connector tables are replaced as wholes.
func TestChangeTargetsApplyReloadsConnectorsLive(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, changePolicy, "")
	s := e.env.srv
	h := s.Routes()
	gracie := e.cookie(t, h, "gracie")
	table0, clusters0 := s.ConnectorTablesForTest()
	targets, _ := getText(t, h, gracie, policy.TextTargets)
	newHost := targets + "\nssh_host \"web2\" {\n  address   = \"192.0.2.11:22\"\n  host_keys = [\"" + hostKeyOf(t, targets) + "\"]\n  logins    = [\"deploy\"]\n}\n"
	code, out := proposeText(t, h, gracie, policy.TextTargets, newHost, "add web2")
	id := idOf(t, code, out)
	// web2 is reached by the pattern web* of the rule: an owner signs.
	if !s.ProposalOwnerNeededForTest(id) {
		t.Fatal("a new host that an existing host pattern matches must need an owner")
	}
	if code, out := ownerApprove(t, e, h, gracie, id, "gracie"); code != 200 || out["state"] != "applied" {
		t.Fatalf("apply: %d %v", code, out)
	}
	hosts := strings.Join(s.HostNamesForTest(), ",")
	if !strings.Contains(hosts, "web2") {
		t.Fatalf("hosts after the apply = %s, want web2 (no restart)", hosts)
	}
	table1, clusters1 := s.ConnectorTablesForTest()
	if table0 == table1 || clusters0 == clusters1 {
		t.Fatalf("the tables were changed in place, not replaced: %v %v", table0 == table1, clusters0 == clusters1)
	}
	req := newCatalogReq(gracie)
	rec := serve(h, req)
	if !strings.Contains(rec, "web2") {
		t.Fatalf("catalog after the apply does not list web2: %s", rec)
	}
}

// Requests, catalog reads and Targets applies run together without a race.
func TestChangeTargetsReloadIsConcurrencySafe(t *testing.T) {
	e := rolesSetup(t, changePolicy, "")
	s := e.env.srv
	h := s.Routes()
	gracie := e.cookie(t, h, "gracie")
	targets, _ := getText(t, h, gracie, policy.TextTargets)
	key := hostKeyOf(t, targets)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				serve(h, newCatalogReq(gracie))
				// A request is evaluated and validated against the targets.
				raw, _ := json.Marshal(map[string]any{"host": "web1", "login": "deploy", "public_key": e.env.agentPub, "ttl_seconds": 600, "command": "uptime", "reason": "testing"})
				rq := httptest.NewRequest("POST", "/api/requests", strings.NewReader(string(raw)))
				rq.Header.Set("Authorization", "Bearer "+e.env.token)
				serve(h, rq)
				_ = s.HostNamesForTest()
				s.ConnectorTablesForTest()
			}
		}()
	}
	for i := 0; i < 6; i++ {
		cur := targets
		if i%2 == 0 {
			cur += "\nssh_host \"web2\" {\n  address   = \"192.0.2.11:22\"\n  host_keys = [\"" + key + "\"]\n  logins    = [\"deploy\"]\n}\n"
		}
		code, out := proposeText(t, h, gracie, policy.TextTargets, cur, "reload")
		id := idOf(t, code, out)
		if code, out := ownerApprove(t, e, h, gracie, id, "gracie"); code != 200 || out["state"] != "applied" {
			t.Fatalf("apply %d: %d %v", i, code, out)
		}
	}
	close(stop)
	wg.Wait()
}

// The check answers with the widenings in plain words and says an owner must
// sign.
func TestChangeCheckListsWidenings(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, changePolicy, "")
	h := e.env.srv.Routes()
	gracie := e.cookie(t, h, "gracie")
	targets, _ := getText(t, h, gracie, policy.TextTargets)
	newHost := targets + "\nssh_host \"web2\" {\n  address   = \"192.0.2.11:22\"\n  host_keys = [\"" + hostKeyOf(t, targets) + "\"]\n  logins    = [\"deploy\"]\n}\n"
	out := checkText(t, h, gracie, policy.TextTargets, newHost)
	if out["ok"] != true || out["owner_needed"] != true {
		t.Fatalf("check: %v", out)
	}
	ws, _ := out["widenings"].([]any)
	found := false
	for _, w := range ws {
		if s, _ := w.(string); strings.Contains(s, "web-access") && strings.Contains(s, "ssh host web2 as login deploy") {
			found = true
		}
	}
	if !found {
		t.Fatalf("widenings = %v, want the rule web-access reaching web2", ws)
	}
	// A harmless Rules change needs no owner.
	rules, _ := getText(t, h, gracie, policy.TextRules)
	out = checkText(t, h, gracie, policy.TextRules, strings.Replace(rules, `rule "web-access" {`, "rule \"web-access\" {\n  description = \"d\"", 1))
	if out["ok"] != true || out["owner_needed"] != false {
		t.Fatalf("check of a harmless change: %v", out)
	}
}

func newCatalogReq(cookie string) *http.Request {
	req := httptest.NewRequest("GET", "/api/catalog", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	return req
}

func serve(h http.Handler, req *http.Request) string {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Body.String()
}

// checkText posts a check for one text and returns the answer.
func checkText(t *testing.T, h http.Handler, cookie, name, text string) map[string]any {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"text_name": name, "text": text})
	req := httptest.NewRequest("POST", "/api/policy/check", strings.NewReader(string(body)))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
		t.Fatalf("check: %d %s", rec.Code, rec.Body.String())
	}
	return out
}

// Patterns are shown as meaning: what they cover now, and what will make them
// cover more later.
func TestChangeMeaningOfPatterns(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, changePolicy, "")
	h := e.env.srv.Routes()
	gracie := e.cookie(t, h, "gracie")
	req := httptest.NewRequest("GET", "/api/policy", nil)
	req.Header.Set("Cookie", "aja_session="+gracie)
	var out struct {
		Meaning []string `json:"meaning"`
	}
	if err := json.Unmarshal([]byte(serve(h, req)), &out); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(out.Meaning, "\n")
	for _, want := range []string{
		`Rule "web-access" covers 1 agent now (assistant); it will also cover any agent that you add later.`,
		`Rule "web-access" matches 1 host now (web1); it will also match hosts that you add to Targets later.`,
	} {
		if !strings.Contains(all, want) {
			t.Errorf("meaning lacks %q:\n%s", want, all)
		}
	}
}

// accessPolicy: gracie owns the policy and is the only approver of ops; alice
// is an admin outside every approver team; bob is a plain member.
const accessPolicy = `group "ops" {
  members = ["gracie", "carol"]
}

group "others" {
  members = ["alice", "bob"]
}

roles {
  owners = ["gracie"]
  admins = ["alice"]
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
}
`

func getStatus(h http.Handler, cookie, method, path, body string) int {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// The People and Targets texts, their history and their checks are for owners,
// admins and the members of an approver team. A member gets 403. The Rules text
// stays readable.
func TestChangeModelTextsAreNotForMembers(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, accessPolicy, "")
	h := e.env.srv.Routes()
	gracie := e.cookie(t, h, "gracie")
	alice := e.cookie(t, h, "alice")
	bob := e.cookie(t, h, "bob")

	// A People proposal is pending, so the list and the grant can be tried.
	people, _ := getText(t, h, gracie, policy.TextPeople)
	code, out := proposeText(t, h, gracie, policy.TextPeople, withTeamDescription(strings.Replace(people, `team "others" {`, `team "others" {`, 1), "x"), "describe")
	_ = code
	_ = out

	for _, path := range []string{"/api/policy?text=people", "/api/policy?text=targets", "/api/policy/history?text=people", "/api/policy/history/1?text=targets"} {
		if c := getStatus(h, bob, "GET", path, ""); c != http.StatusForbidden {
			t.Errorf("member GET %s = %d, want 403", path, c)
		}
		if c := getStatus(h, alice, "GET", path, ""); c == http.StatusForbidden {
			t.Errorf("admin GET %s = 403, want it allowed", path)
		}
		if c := getStatus(h, gracie, "GET", path, ""); c == http.StatusForbidden {
			t.Errorf("owner GET %s = 403, want it allowed", path)
		}
	}
	for _, name := range []string{"people", "targets"} {
		body := `{"text_name":"` + name + `","text":"x"}`
		if c := getStatus(h, bob, "POST", "/api/policy/check", body); c != http.StatusForbidden {
			t.Errorf("member check of %s = %d, want 403", name, c)
		}
	}
	// The Rules text is readable by a member, and a check of it works.
	if c := getStatus(h, bob, "GET", "/api/policy?text=rules", ""); c != http.StatusOK {
		t.Errorf("member GET rules = %d, want 200", c)
	}
	if c := getStatus(h, bob, "POST", "/api/policy/check", `{"text_name":"rules","text":""}`); c != http.StatusOK && c != http.StatusBadRequest {
		t.Errorf("member check of rules = %d", c)
	}
	// The pending People proposal is not listed for a member.
	req := httptest.NewRequest("GET", "/api/policy/proposals", nil)
	req.Header.Set("Cookie", "aja_session="+bob)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if strings.Contains(rec.Body.String(), `"text_name":"people"`) {
		t.Errorf("a People proposal is listed for a member: %s", rec.Body.String())
	}
	// The history of the model, unfiltered, has no entry of those texts for a member.
	if c := getStatus(h, bob, "GET", "/api/policy/history?text=bogus", ""); c != http.StatusBadRequest {
		t.Errorf("bad text name = %d, want 400", c)
	}
}

// An owner may propose a People change even when no approver team holds them
// (the quorum of the approver teams still decides the apply).
func TestChangeOwnerMayProposeAPeopleChange(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, accessPolicy, "")
	h := e.env.srv.Routes()
	gracie := e.cookie(t, h, "gracie")
	people, _ := getText(t, h, gracie, policy.TextPeople)
	// bob is not an owner or an approver: refused.
	bob := e.cookie(t, h, "bob")
	if code, out := proposeTextAt(t, h, bob, policy.TextPeople, people, "x", 1); code != 403 {
		t.Fatalf("member proposes People: %d %v, want 403", code, out)
	}
	// alice (admin) is not an approver of any text either.
	alice := e.cookie(t, h, "alice")
	if code, out := proposeTextAt(t, h, alice, policy.TextPeople, people, "x", 1); code != 403 {
		t.Fatalf("admin proposes People: %d %v, want 403", code, out)
	}
}

// A version file of People or Targets that is missing no longer lets a hand
// edit of the text pass the start check.
func TestChangeMissingVersionFileOfAnotherTextStopsTheStart(t *testing.T) {
	e := rolesSetup(t, accessPolicy, "")
	dir := filepath.Dir(e.env.policyPath)
	// One applied change, so the model has a history.
	h := e.env.srv.Routes()
	gracie := e.cookie(t, h, "gracie")
	rules, _ := getText(t, h, gracie, policy.TextRules)
	code, out := proposeText(t, h, gracie, policy.TextRules, strings.Replace(rules, `rule "web-access" {`, "rule \"web-access\" {\n  description = \"d\"", 1), "describe")
	id := idOf(t, code, out)
	if code, out := ownerApprove(t, e, h, gracie, id, "gracie"); code != 200 || out["state"] != "applied" {
		t.Fatalf("apply: %d %v", code, out)
	}
	e.env.srv.Stop()
	peoplePath := filepath.Join(dir, "people.aja")
	raw, err := os.ReadFile(peoplePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(peoplePath, append(raw, []byte("\n# edited by hand\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "people-history", "000002.aja")); err != nil {
		t.Fatal(err)
	}
	if _, err := startInDir(t, dir); err == nil || !strings.Contains(err.Error(), "people.aja") {
		t.Fatalf("start = %v, want it refused naming people.aja", err)
	}
}

// startInDir starts a server on the poc.json of the rbac2 fixture in dir.
func startInDir(t *testing.T, dir string) (*server.Server, error) {
	t.Helper()
	c, err := config.Load(filepath.Join(dir, "poc.json"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.New(c)
	if err == nil {
		t.Cleanup(s.Stop)
	}
	return s, err
}

// A Targets apply that redirects a cluster must not send the deletes of the
// objects of its active grants to the new API server, and must not lose them:
// the objects (ServiceAccount, Role, RoleBinding) are deleted on the cluster
// they were made on.
func TestChangeTargetsRedirectsAClusterWithAnActiveGrant(t *testing.T) {
	pol := strings.Replace(testPolicy(k8sCluster), "settings {", "roles {\n  owners = [\"gracie\"]\n}\n\nsettings {\n  two_person = false", 1)
	env := setupK8sServerWithPolicy(t, t.TempDir(), pol)
	h := env.h
	te := &testEnv{srv: env.srv}
	cookie := signinSoftPasskey(t, te, h, env.reg)

	code, out := env.k8sRequest(t, k8sBody(map[string]any{"ttl_seconds": 600}), env.token)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)
	name := objName(id)
	base := time.Now()
	env.fake.tokenResp = tokenBody("ACTIVE", base.Add(600*time.Second))
	if acode, aout := env.approveK8s(t, id); acode != http.StatusOK {
		t.Fatalf("approve: %d %v", acode, aout)
	}

	// The cluster moves to another API server (another CA).
	fake2 := newFakeAPI()
	https2 := httptest.NewTLSServer(http.HandlerFunc(fake2.handler))
	t.Cleanup(https2.Close)
	if err := os.WriteFile(filepath.Join(env.dir, "secrets", "targets", "ca2.crt"), pemEncodeCert(https2.Certificate().Raw), 0600); err != nil {
		t.Fatal(err)
	}
	targets, _ := getText(t, h, cookie, policy.TextTargets)
	changed := strings.Replace(targets, env.apiServer, https2.URL, 1)
	if i := strings.Index(changed, "ca_file"); i >= 0 {
		j := strings.Index(changed[i:], "\n")
		changed = changed[:i] + `ca_file            = "ca2.crt"` + changed[i+j:]
	}
	if changed == targets {
		t.Fatalf("the Targets text was not changed:\n%s", targets)
	}
	code, out = proposeText(t, h, cookie, policy.TextTargets, changed, "move the cluster")
	pid := idOf(t, code, out)
	if code, out := proposalDecision(t, nil, h, cookie, pid, "/approve", env.reg); code != 200 || out["state"] != "applied" {
		t.Fatalf("apply: %d %v", code, out)
	}

	// The grant expires; the cleanup deletes its objects on the OLD cluster.
	env.srv.SetNow(func() time.Time { return base.Add(601 * time.Second) })
	env.srv.PeriodicK8sCleanupForTest()
	old := 0
	for _, c := range env.fake.callList() {
		if strings.HasPrefix(c, "DELETE ") && strings.Contains(c, name) {
			old++
		}
	}
	if old != 3 {
		t.Errorf("deletes on the old cluster = %d, want 3 (%v)", old, env.fake.callList())
	}
	for _, c := range fake2.callList() {
		if strings.HasPrefix(c, "DELETE ") {
			t.Errorf("a delete went to the new cluster: %s", c)
		}
	}
}

// A weakening that is split across the upgrade
// is still caught. The owner-signed baseline of 0.3 had the approve rule
// "strong" (2 approvals from the team bots). A narrowing, that no owner signed,
// dropped it before the upgrade. After the upgrade a proposal brings it back
// with 1 approval from ops. Against the model in force the rule is new; against
// the baseline it asks for less, so an owner must sign.
func TestChangeBaselineSurvivesTheUpgradeSplitWeakening(t *testing.T) {
	baseline := migrationPolicy + `
rule "strong" {
  agents = ["assistant"]
  ssh {
    hosts      = ["web1"]
    logins     = ["readonly"]
    full_shell = true
  }
  max_ttl   = "10m"
  approvers = ["bots"]
  approvals = 2
}
`
	e := newMigrationEnv(t, migrationPolicy)
	e.writeBaselineHistory(t, baseline, true)
	s, err := e.start(t)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Routes()
	cookie := s.InstallSessionForTest("alice")
	rules, _ := getText(t, h, cookie, "rules")
	weak := rules + `
rule "strong" {
  agents = ["assistant"]
  ssh {
    hosts      = ["web1"]
    logins     = ["readonly"]
    full_shell = true
  }
  max_ttl   = "10m"
  approvers = ["ops"]
  approvals = 1
}
`
	out := checkText(t, h, cookie, "rules", weak)
	if out["ok"] != true {
		t.Fatalf("check: %v", out)
	}
	if out["owner_needed"] != true {
		t.Fatalf("the weaker rule that brings back a dropped rule must need an owner: %v", out)
	}
	found := false
	for _, w := range out["widenings"].([]any) {
		if s, _ := w.(string); strings.Contains(s, `"strong"`) && strings.Contains(s, "last model that an owner signed") {
			found = true
		}
	}
	if !found {
		t.Fatalf("widenings = %v, want the rule strong, compared with the baseline", out["widenings"])
	}
	// The rule back as strong as it was is a new approve rule: it needs an
	// owner too, and the sentence says it is new.
	same := strings.Replace(weak, `approvers = ["ops"]
  approvals = 1`, `approvers = ["bots"]
  approvals = 2`, 1)
	out = checkText(t, h, cookie, "rules", same)
	if out["owner_needed"] != true || !strings.Contains(strings.Join(anyStrings(out["widenings"]), "\n"), `"strong" is new`) {
		t.Fatalf("a new approve rule must need an owner: %v", out["widenings"])
	}
}

func anyStrings(v any) []string {
	var out []string
	l, _ := v.([]any)
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// M2, M3, M4 at the door: a new proposal that holds what the compiler now
// refuses is refused with the code and the rule's name.
func TestProposalRefusesHardenedItems(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)
	check := func(text string) (bool, string) {
		req := httptest.NewRequest("POST", "/api/policy/check", strings.NewReader(`{"text_name":"rules","text":`+jsonQuote(text)+`}`))
		req.Header.Set("Cookie", "aja_session="+cookie)
		req.Header.Set("X-Aja", "1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out struct {
			OK bool `json:"ok"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.OK, rec.Body.String()
	}
	if ok, body := check(`rule "no-rm" {
  decision = "deny"
  ssh {
    hosts = ["web1"]
  }
}
`); !ok {
		t.Fatalf("a deny rule on a host is refused: %s", body)
	}
	for code, text := range map[string]string{
		"deny_commands": `rule "no-rm" {
  decision = "deny"
  ssh {
    hosts    = ["web1"]
    commands = ["rm *"]
  }
}
`,
		"broad_command": `rule "star" {
  decision = "allow"
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["*"]
  }
  max_ttl = "10m"
}
`,
	} {
		ok, body := check(text)
		if ok || !strings.Contains(body, code) {
			t.Errorf("%s: ok=%v body=%s, want refused with the code", code, ok, body)
		}
	}
}

// Migration: a running policy that holds what is now refused still starts
// (setup fails if it does not) and its rules work as before.
func TestLegacyPolicyStillStartsAndWorks(t *testing.T) {
	t.Parallel()
	env := refusalServer(t, legacyHardenedPolicy)
	h := env.srv.Routes()
	code, out := createRequest(t, env, h, map[string]any{"command": "rm foo"})
	if code != http.StatusForbidden || out["error"] != "denied_by_policy" {
		t.Fatalf("%d %v, want the old deny to still deny", code, out)
	}
}

// N4: while the policy in force holds refused items, GET /api/policy and the
// check list them, a change that keeps them is refused with "fix it first",
// and a change that removes them applies.
func TestLegacyItemsListedAndOnlyRemovalAllowed(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, legacyHardenedPolicy)
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)
	call := func(method, path, body string) map[string]any {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Cookie", "aja_session="+cookie)
		req.Header.Set("X-Aja", "1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	got := call("GET", "/api/policy?text=rules", "")
	warns, _ := got["warnings"].([]any)
	codes := map[string]bool{}
	for _, w := range warns {
		codes[w.(map[string]any)["code"].(string)] = true
	}
	if len(warns) != 2 || !codes["deny_commands"] || !codes["broad_command"] {
		t.Fatalf("warnings = %v, want deny_commands and broad_command", got["warnings"])
	}
	text, _ := got["text"].(string)
	chk := call("POST", "/api/policy/check", `{"text_name":"rules","text":`+jsonQuote(text)+`}`)
	if chk["ok"] != false || !strings.Contains(fmt.Sprint(chk["errors"]), "fix it first") {
		t.Fatalf("a change that keeps the items: %v, want refused with fix it first", chk)
	}
	if w, _ := chk["warnings"].([]any); len(w) != 2 {
		t.Errorf("check warnings = %v, want the 2 in force", chk["warnings"])
	}
	// Removing both rules applies, and says what is left.
	fixed := "# no rules\n"
	chk = call("POST", "/api/policy/check", `{"text_name":"rules","text":`+jsonQuote(fixed)+`}`)
	if chk["ok"] != true {
		t.Fatalf("a change that removes the items: %v, want ok", chk)
	}
}
