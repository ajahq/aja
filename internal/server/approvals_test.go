package server_test

import (
	"crypto/sha256"
	"encoding/json"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/server"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Tests for the server integration of the policy: evaluation at submission with full
// requirements in the grant, multi-person approval, not_an_approver,
// already_approved, deny by an eligible approver, policy proposals (approve,
// stale, deny), pending requests cancelled on a policy change, invites, the
// passkey→person migration, and the K8s grant's stored requirements.

// setupTwoPersonServer builds a server whose policy has two approver teams:
// gracie and alice (ops, policy approvers) and bob (security). gracie and
// alice already have passkeys (pre-seeded in passkeys.json with their
// person); bob does not at first.
// policyFor returns the policy text the two-person server loads; tests may
// override it (e.g. to exercise a deny rule or a scope with no matching
// rule) before calling setupTwoPersonServer.
var policyFor = func(t *testing.T) string { return testPolicyTwoTeams() }

// TestMultiApproval: an SSH request matched by a rule with approvals = 2 and
// approver teams [ops, security] needs approvals recorded from two distinct
// people. The grant document stores the requirement rule names (in file
// order) under the policy version it was evaluated under.
func TestMultiApproval(t *testing.T) {
	t.Parallel()
	env, gracie, alice := setupTwoPersonServer(t, "")
	h := env.srv.Routes()

	// The request (login deploy → web-access) needs two approvals.
	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)

	// The grant document stores the requirement rule names (just strings).
	gb, hdr := getGrant(t, env, h, id)
	if hdr != "pending" {
		t.Fatalf("X-Aja-State = %q", hdr)
	}
	var g struct {
		PolicyVersion int      `json:"policy_version"`
		Rules         []string `json:"rules"`
	}
	if err := json.Unmarshal(gb, &g); err != nil {
		t.Fatal(err)
	}
	if g.PolicyVersion != 1 {
		t.Fatalf("policy_version = %d, want 1", g.PolicyVersion)
	}
	if len(g.Rules) != 1 || g.Rules[0] != "web-access" {
		t.Fatalf("rules = %v", g.Rules)
	}

	// gracie (ops) approves first: recorded, still pending.
	a1 := buildAssertion(t, gracie, "cred-gracie-", gb)
	code, out = env.post(t, h, "POST", "/api/requests/"+id+"/approve", "", a1)
	if code != 200 {
		t.Fatalf("approve 1: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("after 1st approval state = %v, want pending", out["state"])
	}
	approvals, _ := out["approvals"].([]any)
	if len(approvals) != 1 {
		t.Fatalf("approvals = %v", approvals)
	}
	var ap0 map[string]any
	_ = json.Unmarshal([]byte(marshalJSON(approvals[0])), &ap0)
	if ap0["person"] != "gracie" {
		t.Fatalf("approver = %v, want gracie", ap0["person"])
	}

	// alice (also ops) approves second: her approval counts toward the
	// requirement (a member of an approver team); it is satisfied → approved.
	a2 := buildAssertion(t, alice, "cred-alice_-", gb)
	code, out = env.post(t, h, "POST", "/api/requests/"+id+"/approve", "", a2)
	if code != 200 {
		t.Fatalf("approve 2: %d %v", code, out)
	}
	if out["state"] != "approved" {
		t.Fatalf("after 2nd approval state = %v, want approved", out["state"])
	}
}

// TestNotAnApprover: a person who is not a member of any approver team of the
// request's requirements gets 403 not_an_approver; eligibility is checked
// server-side from the stored requirements, not client claims.
func TestNotAnApprover(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()

	// bob (security team) has no passkey: register one via an invite.
	spkiB, privB, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	cookie := gracieCookie(t, env, h)
	_ = cookie // gracie signs in; the invite is created under his session.
	token := createInvite(t, env, h, "bob")
	bobReg := &softPasskey{spki: spkiB, credID: "cred-bob", priv: privB}
	code, out := env.post(t, h, "POST", "/api/invites/redeem", "", withAtt(map[string]any{
		"token": token,
		"name":  "bob-phone",
	}, attest(t, h, "invite", token, privB, "cred-bob")))
	if code != 200 {
		t.Fatalf("redeem: %d %v", code, out)
	}

	// A web-access request (login deploy): approvers [ops, security].
	code, out = createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	gb, _ := getGrant(t, env, h, id)

	// bob (security) is eligible for web-access and can approve it.
	aBob := buildAssertion(t, bobReg, "cred-bob", gb)
	code, out = env.post(t, h, "POST", "/api/requests/"+id+"/approve", "", aBob)
	if code != 200 {
		t.Fatalf("bob approves web-access: %d %v", code, out)
	}

	// A solo-rule request (login readonly): approvers [ops] only. bob is not
	// in ops → 403 not_an_approver.
	code, out = createRequest(t, env, h, map[string]any{"login": "readonly"})
	if code != 201 {
		t.Fatalf("create readonly: %d %v", code, out)
	}
	id2, _ := out["id"].(string)
	gb2, _ := getGrant(t, env, h, id2)
	aBob2 := buildAssertion(t, bobReg, "cred-bob", gb2)
	code, out = env.post(t, h, "POST", "/api/requests/"+id2+"/approve", "", aBob2)
	if code != 403 {
		t.Fatalf("bob approves solo-rule: %d %v, want 403", code, out)
	}
	if out["error"] != "not_an_approver" {
		t.Fatalf("error = %v, want not_an_approver", out["error"])
	}
}

// TestAlreadyApproved: the same person approving the same request twice gets
// 409 already_approved.
func TestAlreadyApproved(t *testing.T) {
	t.Parallel()
	env, gracie, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()

	// A web-access request (approvals = 2) stays pending after the first
	// approval, so a second one from the same person reaches the check.
	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	gb, _ := getGrant(t, env, h, id)

	a1 := buildAssertion(t, gracie, "cred-gracie-", gb)
	code, out = env.post(t, h, "POST", "/api/requests/"+id+"/approve", "", a1)
	if code != 200 || out["state"] != "pending" {
		t.Fatalf("first approve: %d %v", code, out)
	}

	// gracie again → 409 already_approved.
	a2 := buildAssertion(t, gracie, "cred-gracie-", gb)
	code, out = env.post(t, h, "POST", "/api/requests/"+id+"/approve", "", a2)
	if code != 409 {
		t.Fatalf("second approve by same person: %d %v, want 409", code, out)
	}
	if out["error"] != "already_approved" {
		t.Fatalf("error = %v, want already_approved", out["error"])
	}
}

// TestDenyByEligibleApprover: any eligible approver can deny a pending
// request; a decided request cannot be denied again (409 not_pending).
func TestDenyByEligibleApprover(t *testing.T) {
	t.Parallel()
	env, _, alice := setupTwoPersonServer(t, "")
	h := env.srv.Routes()

	code, out := createRequest(t, env, h, nil) // web-access: [ops, security]
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	gb, _ := getGrant(t, env, h, id)

	// alice (ops) denies → denied. The deny assertion signs the deny
	// challenge.
	gbDigest := sha256.Sum256(gb)
	a := buildAssertionChallenge(t, alice, "cred-alice_-", grant.DenyChallenge(gbDigest[:]))
	code, out = env.post(t, h, "POST", "/api/requests/"+id+"/deny", "", a)
	if code != 200 || out["state"] != "denied" {
		t.Fatalf("deny: %d %v", code, out)
	}

	// Decided: further deny → 409 not_pending.
	a2 := buildAssertionChallenge(t, alice, "cred-alice_-", grant.DenyChallenge(gbDigest[:]))
	code, out = env.post(t, h, "POST", "/api/requests/"+id+"/deny", "", a2)
	if code != 409 || out["error"] != "not_pending" {
		t.Fatalf("deny twice: %d %v, want 409 not_pending", code, out)
	}
}

// TestGrantStoresFullRequirementsK8s: the K8s grant document stores the
// requirement rule names (just strings) in rules under the policy version.
func TestGrantStoresFullRequirementsK8s(t *testing.T) {
	t.Parallel()
	env := setupK8sServer(t)

	code, out := env.k8sRequest(t, k8sBody(map[string]any{
		"ttl_seconds": 600,
		"reason":      "testing",
	}), env.token)
	if code != 201 {
		t.Fatalf("create k8s: %d %v", code, out)
	}
	id, _ := out["id"].(string)

	req := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("grant: %d %s", rec.Code, rec.Body.String())
	}
	var g struct {
		PolicyVersion int      `json:"policy_version"`
		PolicyRules   []string `json:"rules"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &g); err != nil {
		t.Fatal(err)
	}
	if g.PolicyVersion != 1 {
		t.Fatalf("policy_version = %d, want 1", g.PolicyVersion)
	}
	if len(g.PolicyRules) != 1 || g.PolicyRules[0] != "lab-pods" {
		t.Fatalf("policy_rules = %+v", g.PolicyRules)
	}
}

// TestPolicyDenyRejectsRequestAtSubmission: an SSH request matched by a
// deny rule is rejected at submission with 403 denied_by_policy and the rule
// name, and is never stored.
func TestPolicyDenyRejectsRequestAtSubmission(t *testing.T) {
	env, _, _ := setupTwoPersonServer(t, testPolicyTwoTeams())
	h := env.srv.Routes()

	// "deploy" on web2 matches the "never-shell" deny rule.
	code, out := createRequest(t, env, h, map[string]any{"host": "web2"})
	if code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body %v", code, out)
	}
	if out["error"] != "denied_by_policy" {
		t.Fatalf("error = %v, want denied_by_policy", out["error"])
	}
	if out["rule"] != "never-shell" {
		t.Fatalf("rule = %v, want never-shell", out["rule"])
	}

	// The request was rejected, not stored: no id was issued and the inbox
	// is empty.
	if _, ok := out["id"]; ok {
		t.Fatalf("rejected request has an id: %v", out)
	}
	cookie := gracieCookie(t, env, h)
	req := httptest.NewRequest("GET", "/api/inbox", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("inbox: %d %s", rec.Code, rec.Body.String())
	}
	var inbox struct {
		Pending []any `json:"pending"`
		Recent  []any `json:"recent"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &inbox); err != nil {
		t.Fatal(err)
	}
	if len(inbox.Pending) != 0 || len(inbox.Recent) != 0 {
		t.Fatalf("inbox not empty: pending=%v recent=%v", inbox.Pending, inbox.Recent)
	}
}

// TestPolicyNoMatchingRuleRejectsRequestAtSubmission: an SSH request that
// matches no rule is rejected at submission with 403 no_matching_rule and
// never stored.
func TestPolicyNoMatchingRuleRejectsRequestAtSubmission(t *testing.T) {
	env, _, _ := setupTwoPersonServer(t, testPolicyNoMatch())
	h := env.srv.Routes()

	// web1/deploy is valid for the connector, but the policy has no SSH
	// rule, so the request matches no rule.
	code, out := createRequest(t, env, h, nil)
	if code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body %v", code, out)
	}
	if out["error"] != "no_matching_rule" {
		t.Fatalf("error = %v, want no_matching_rule", out["error"])
	}
	if _, ok := out["id"]; ok {
		t.Fatalf("rejected request has an id: %v", out)
	}
	cookie := gracieCookie(t, env, h)
	req := httptest.NewRequest("GET", "/api/inbox", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("inbox: %d %s", rec.Code, rec.Body.String())
	}
	var inbox struct {
		Pending []any `json:"pending"`
		Recent  []any `json:"recent"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &inbox); err != nil {
		t.Fatal(err)
	}
	if len(inbox.Pending) != 0 || len(inbox.Recent) != 0 {
		t.Fatalf("inbox not empty: pending=%v recent=%v", inbox.Pending, inbox.Recent)
	}
}

// TestGetPolicySummary: GET /api/policy carries the plain-English summary
// sentences (one per team and rule) in the "summary" field.
func TestGetPolicySummary(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	req := httptest.NewRequest("GET", "/api/policy", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/policy: %d %s", rec.Code, rec.Body.String())
	}
	var pol struct {
		Version int            `json:"version"`
		Text    string         `json:"text"`
		Model   map[string]any `json:"model"`
		Summary []string       `json:"summary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		t.Fatal(err)
	}
	if len(pol.Summary) == 0 {
		t.Fatal("summary is empty")
	}
	// The test policy has group "ops", a settings line, and three rules.
	// Summary should have at least: team sentence, policy settings sentence,
	// and three rule sentences.
	if len(pol.Summary) < 5 {
		t.Fatalf("summary has %d entries, want at least 5: %v", len(pol.Summary), pol.Summary)
	}
	// Check that the summary mentions the team name.
	foundTeam := false
	for _, s := range pol.Summary {
		if strings.Contains(s, "Team ops") {
			foundTeam = true
			break
		}
	}
	if !foundTeam {
		t.Error("summary does not mention team ops")
	}
	// Check that the summary mentions the deny rule.
	foundDeny := false
	for _, s := range pol.Summary {
		if strings.HasPrefix(s, "Never allowed:") {
			foundDeny = true
			break
		}
	}
	if !foundDeny {
		t.Error("summary does not include a deny rule sentence")
	}
	// Check that the summary mentions the SSH rule.
	foundSSH := false
	for _, s := range pol.Summary {
		if strings.Contains(s, "may request SSH") {
			foundSSH = true
			break
		}
	}
	if !foundSSH {
		t.Error("summary does not include an SSH rule sentence")
	}
}

// Tests for the fail-closed requirement storage:
// a request with two requirements is not approved if the second rule is
// removed from the policy; a request with empty stored requirements is
// cancelled at load time; a policy version mismatch makes everyone
// ineligible.
//
// Also tests the invite takeover prevention: creating an
// invite for a person who already has a passkey is refused, and redeeming
// an invite when the person has gained a passkey since creation is refused.

// TestEmptyRequirementsNeverApproved: a request restored from the state file
// with empty stored requirements is cancelled at load time (fail closed).
func TestEmptyRequirementsNeverApproved(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()

	// Create a request.
	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)

	// Load the state file, remove the requirements for this request, and
	// restart the server.
	statePath := env.srv.StateFile()
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var stateDoc struct {
		Requests map[string]map[string]any `json:"requests"`
	}
	if err := json.Unmarshal(raw, &stateDoc); err != nil {
		t.Fatal(err)
	}
	req, ok := stateDoc.Requests[id]
	if !ok {
		t.Fatalf("request %s not in state file", id)
	}
	delete(req, "requirements")
	delete(req, "policy_version")

	stateRaw, err := json.Marshal(stateDoc)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeStateKeepingAgents(t, statePath, stateRaw); err != nil {
		t.Fatal(err)
	}

	// Restart the server.
	cfgPath := filepath.Join(filepath.Dir(statePath), "poc.json")
	c, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := server.New(c)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	h2 := s2.Routes()

	// The request should be cancelled at load time.
	st := env.get(t, h2, id)
	if st["state"] != "cancelled" {
		t.Fatalf("state = %v, want cancelled", st["state"])
	}
	if st["error"] != "policy_changed" {
		t.Fatalf("error = %v, want policy_changed", st["error"])
	}
}
