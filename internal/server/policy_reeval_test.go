package server_test

import (
	"github.com/ajahq/aja/internal/policy"
	"strings"
	"testing"
)

// testDenyWeb1Rule is a rule that changes what a request for web1 gets: a
// test that needs an apply to end a waiting request appends it.
const testDenyWeb1Rule = "\nrule \"deny-web1\" {\n  decision = \"deny\"\n  ssh {\n    hosts = [\"web1\"]\n  }\n}\n"

// The apply keeps what it does not affect (design 3), through the whole
// server: a waiting request under another rule stays, and is re-stamped with
// the new version so it can still be approved.
func TestApplyKeepsUnaffectedWaitingRequest(t *testing.T) {
	t.Parallel()
	env, gracie, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	_, a := createRequest(t, env, h, nil) // rule web-access
	_, b := createRequest(t, env, h, map[string]any{"login": "readonly"})
	idA, _ := a["id"].(string)
	idB, _ := b["id"].(string)
	if idA == "" || idB == "" {
		t.Fatalf("create: %v %v", a, b)
	}

	// The max_ttl of solo-rule (request B) is lowered.
	text := testPolicyTwoTeams()
	old := "logins = [\"readonly\"]\n    full_shell = true\n  }\n  max_ttl   = \"1h\""
	if !strings.Contains(text, old) {
		t.Fatal("test policy changed")
	}
	applyPolicyText(t, env, h, cookie, strings.Replace(text, old, strings.Replace(old, "1h", "30m", 1), 1))

	if st := env.get(t, h, idB); st["state"] != "cancelled" || st["error"] != "policy_changed" {
		t.Errorf("request under the changed rule: %v, want cancelled/policy_changed", st)
	}
	st := env.get(t, h, idA)
	if st["state"] != "pending" {
		t.Fatalf("request under the unchanged rule: %v, want pending", st)
	}
	// It can still be approved under the new version.
	gb, _ := getGrant(t, env, h, idA)
	code, out := env.post(t, h, "POST", "/api/requests/"+idA+"/approve", "", buildAssertion(t, gracie, "cred-gracie-", gb))
	if code != 200 || out["state"] != "pending" {
		t.Fatalf("approve after the apply: %d %v, want 200 pending (needs the security team too)", code, out)
	}
}

// A person removed from an approver team: the request stays and the approval
// that person gave is dropped; the request keeps waiting.
func TestApplyDropsApprovalOfRemovedApprover(t *testing.T) {
	t.Parallel()
	env, gracie, alice := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	_, a := createRequest(t, env, h, nil)
	id, _ := a["id"].(string)
	gb, _ := getGrant(t, env, h, id)
	code, out := env.post(t, h, "POST", "/api/requests/"+id+"/approve", "", buildAssertion(t, alice, "cred-alice_-", gb))
	if code != 200 || out["state"] != "pending" || haveSum(out) != 1 {
		t.Fatalf("alice approves: %d %v, want pending with 1 approval", code, out)
	}

	people, _ := getText(t, h, cookie, policy.TextPeople)
	next := people
	for _, from := range []string{`, "alice"`, `"alice", `} {
		if strings.Contains(next, from) {
			next = strings.Replace(next, from, "", 1)
			break
		}
	}
	if next == people {
		t.Fatalf("alice not found in the people text:\n%s", people)
	}
	err := env.srv.ApplyTextForTest(policy.TextPeople, next)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}

	st := env.get(t, h, id)
	if st["state"] != "pending" {
		t.Fatalf("request after the removal: %v, want pending", st)
	}
	// The stored approval of alice is gone (not only uncounted), and the
	// audit says one approval was dropped.
	if persons := env.srv.RequestForTest(id).ApprovalPersonsForTest(); len(persons) != 0 {
		t.Fatalf("stored approvals after the removal = %v, want none", persons)
	}
	if !hasAuditEvent(t, readAuditEvents(t, env), "kept_after_policy_change", func(ev map[string]any) bool {
		n, _ := ev["credential_name"].(string)
		return strings.Contains(n, "approvals_dropped=1")
	}) {
		t.Error("no kept_after_policy_change event with approvals_dropped=1")
	}
	// Gracie's approval counts, alice's was dropped: with hers the two
	// approvals would be there and the request approved.
	code, out = env.post(t, h, "POST", "/api/requests/"+id+"/approve", "", buildAssertion(t, gracie, "cred-gracie-", gb))
	if code != 200 || out["state"] != "pending" || haveSum(out) != 1 {
		t.Fatalf("gracie approves: %d %v, want pending with 1 approval (alice left the team)", code, out)
	}
}

// haveSum adds up the approvals each requirement of a request shows.
func haveSum(st map[string]any) int {
	n := 0
	reqs, _ := st["requirements"].([]any)
	for _, r := range reqs {
		m, _ := r.(map[string]any)
		if v, ok := m["have"].(float64); ok {
			n += int(v)
		}
	}
	return n
}

// A standing approval that an apply keeps still works: its version is
// re-stamped, so the next request it covers is approved by it.
func TestApplyKeptStandingApprovalStillWorks(t *testing.T) {
	env, _ := setupStandingServer(t)
	h := env.srv.Routes()
	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	_, gb := getGrantJSON(t, env, h, id)
	if code, out = approveWithStanding(t, env, h, id, gb, 3600); code != 200 {
		t.Fatalf("standing approve: %d %v", code, out)
	}

	cookie := gracieCookie(t, env, h)
	text := strings.Replace(testPolicyStanding, `rule "solo-rule" {`, "rule \"solo-rule\" {\n  description = \"described\"", 1)
	if text == testPolicyStanding {
		t.Fatal("test policy changed")
	}
	applyPolicyText(t, env, h, cookie, text)

	code, out = createRequest(t, env, h, nil)
	if code != 201 || out["state"] != "approved" {
		t.Fatalf("request after the apply: %d %v, want approved by the kept standing approval", code, out)
	}
	if !hasAuditEvent(t, readAuditEvents(t, env), "standing_used", nil) {
		t.Error("no standing_used event after the apply")
	}
}

// A charter that an apply keeps still carries authority.
func TestApplyKeptCharterStillWorks(t *testing.T) {
	env := setupCharterServer(t)
	h := env.srv.Routes()
	cookie := signinSoftPasskey(t, env, h, env.bootstrapPasskey)
	if err := env.srv.ApplyProposalForTest("p1", smcNewPolicy, []string{"gracie"}); err != nil {
		t.Fatal(err)
	}
	id := smcNewCharter(t, env, h, "kept one")
	if code, out := smcDecide(t, env, h, id, "approve", cookie); code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}
	code, out := env.post(t, h, "POST", "/api/charters/"+id+"/workers", env.token, map[string]any{"name": "w1"})
	if code != 201 {
		t.Fatalf("create worker: %d %v", code, out)
	}
	token := out["token"].(string)

	described := strings.Replace(smcNewPolicy, `rule "web-access" {`, "rule \"web-access\" {\n  description = \"described\"", 1)
	if err := env.srv.ApplyProposalForTest("p2", described, []string{"gracie"}); err != nil {
		t.Fatal(err)
	}
	if c := smcWorkerGet(h, token); c != 200 {
		t.Errorf("worker token after the apply: %d, want 200", c)
	}
	if code, out := env.post(t, h, "POST", "/api/charters/"+id+"/workers", env.token, map[string]any{"name": "w2"}); code != 201 {
		t.Errorf("second worker after the apply: %d %v, want 201", code, out)
	}
}
