package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Tests for the rules in docs/policy.md that decide whether an
// approval on a policy proposal can be applied.
//
//   - the owner's signature: a proposal that changes the roles, changes
//     the connections block or adds or widens an allow rule waits for an owner;
//   - the two-person rule: the person who created the proposal
//     cannot approve it;
//   - the bootstrap exception: while the policy has no
//     roles block, the bootstrap person may apply the one proposal that
//     names them the owner.
//
// Every path of the test config points into t.TempDir().

// ownerPolicyText is the policy in force for most of the tests: gracie is
// the owner, alice and bob are members, and all three are policy approvers.
// two_person is off, so the proposer may approve their own proposal.
const ownerPolicyText = `group "ops" {
  members = ["gracie", "alice", "bob"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
  two_person      = false
}

rule "web-access" {
  agents = ["*"]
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

// ownerTwoApprovalPolicyText is ownerPolicyText with a rule that needs
// two approvals: the quorum of the rule is the three members of ops.
var ownerTwoApprovalPolicyText = strings.Replace(ownerPolicyText, "\n  approvals = 1\n}", "\n  approvals = 2\n}", 1)

// ownerWideRulePolicyText is ownerPolicyText with a rule that covers both
// logins of the host web1 and asks for two approvals: a draft that splits
// the rule in two governs the requests of both parts with two rules.
var ownerWideRulePolicyText = strings.Replace(ownerTwoApprovalPolicyText, `logins   = ["deploy"]`, `logins   = ["deploy", "readonly"]`, 1)

// ownerAllowPolicyText is the same policy with an allow rule: the CA may
// mint a certificate for those commands with no human gesture.
const ownerAllowPolicyText = `group "ops" {
  members = ["gracie", "alice", "bob"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
  two_person      = false
}

rule "web-allow" {
  decision = "allow"
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime", "whoami"]
  }
  max_ttl = "30m"
}
`

// ownerAllowDenyPolicyText is a policy with an allow rule and a deny rule.
// The deny rule guards the allow rule: a request it covers is refused
// whatever the allow rule says, so removing or loosening it can let the
// allow rule pre-approve more.
const ownerAllowDenyPolicyText = `group "ops" {
  members = ["gracie", "alice", "bob"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
  two_person      = false
}

rule "web-allow" {
  decision = "allow"
  agents   = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl = "30m"
}

rule "no-delete" {
  decision = "deny"
  agents   = ["assistant"]
  ssh {
    hosts  = ["web1"]
    logins = ["root"]
  }
}
`

// ownerNoRolesPolicyText is a policy without a roles block: it has no owner
// and no admin. The two-person rule is on, and the
// quorum is two, so the bootstrap proposal needs the exception to be
// applied at all.
const ownerNoRolesPolicyText = `group "ops" {
  members = ["gracie", "alice", "bob"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 2
  two_person      = true
}

rule "web-access" {
  agents = ["*"]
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

// ownerOwnerNotApproverPolicyText is a policy whose owner (gracie) is not
// a member of settings.policy_approvers: the policy approvers are alice and
// bob.
const ownerOwnerNotApproverPolicyText = `group "others" {
  members = ["alice", "bob"]
}

roles {
  owners = ["gracie"]
}

settings {
  policy_approvers = ["others"]
  policy_approvals = 2
  two_person      = false
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl   = "1h"
  approvers = ["others"]
  approvals = 1
}
`

// ownerApprove approves the proposal with the given person's passkey (the
// passkey assertion is over the stored proposal bytes, like every other
// approval). The approval must be signed by the approver's own passkey,
// so the session cookie belongs to the same person: when it does
// not, the person's own cookie is used.
func ownerApprove(t *testing.T, e *rolesEnv, h http.Handler, cookie, id, person string) (int, map[string]any) {
	t.Helper()
	return personApprove(t, e.env, e.keys, h, id, person)
}

// ownerPolicyVersion returns the version of the policy in force.
func ownerPolicyVersion(t *testing.T, h http.Handler, cookie string) int {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/policy", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("get policy: %d %s", rec.Code, rec.Body.String())
	}
	var pol struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		t.Fatal(err)
	}
	return pol.Version
}

// ownerProposals returns the pending proposals.
func ownerProposals(t *testing.T, h http.Handler, cookie string) []map[string]any {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/policy/proposals", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("list proposals: %d %s", rec.Code, rec.Body.String())
	}
	var list []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	return list
}

// TestOwnerRolesChangeNeedsAnOwner: a proposal that changes the roles waits
// for an owner's signature. The approval of
// a member who is not an owner is recorded, but the proposal stays pending
// with the reason owner_approval_required; the owner's approval applies it.
func TestOwnerRolesChangeNeedsAnOwner(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, ownerPolicyText, "")
	h := e.env.srv.Routes()
	owner := e.cookie(t, h, "gracie")
	member := e.cookie(t, h, "alice")

	// Only an owner may propose a change of the roles, so gracie
	// proposes it.
	text := strings.Replace(ownerPolicyText, `owners = ["gracie"]`, `owners = ["gracie", "alice"]`, 1)
	code, out := proposePeopleOfLegacy(t, h, owner, text, "make alice an owner")
	if code != 201 {
		t.Fatalf("proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)

	// alice is not an owner: her approval is recorded, but the proposal
	// stays pending and says why.
	code, out = ownerApprove(t, e, h, member, id, "alice")
	if code != 200 {
		t.Fatalf("alice approves: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("state = %v, want pending", out["state"])
	}
	if out["reason"] != "owner_approval_required" {
		t.Fatalf("reason = %v, want owner_approval_required", out["reason"])
	}
	if v := ownerPolicyVersion(t, h, owner); v != 1 {
		t.Fatalf("policy version = %d, want 1: the proposal is not applied", v)
	}

	// The approval is recorded, and the proposal list carries the reason.
	list := ownerProposals(t, h, owner)
	if len(list) != 1 {
		t.Fatalf("proposals = %v, want 1", list)
	}
	if list[0]["reason"] != "owner_approval_required" {
		t.Fatalf("list reason = %v, want owner_approval_required", list[0]["reason"])
	}
	approvals, _ := list[0]["approvals"].([]any)
	if len(approvals) != 1 {
		t.Fatalf("approvals = %v, want 1", approvals)
	}

	// The owner approves: the proposal is applied.
	code, out = ownerApprove(t, e, h, owner, id, "gracie")
	if code != 200 {
		t.Fatalf("gracie approves: %d %v", code, out)
	}
	if out["state"] != "applied" {
		t.Fatalf("state = %v, want applied", out["state"])
	}
	if v := ownerPolicyVersion(t, h, owner); v != 2 {
		t.Fatalf("policy version = %d, want 2", v)
	}
}

// TestOwnerAllowRuleAddNeedsAnOwner: a proposal that adds an allow rule
// waits for an owner's signature: an allow rule makes the CA
// mint a certificate with no human gesture.
func TestOwnerAllowRuleAddNeedsAnOwner(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, ownerPolicyText, "")
	h := e.env.srv.Routes()
	owner := e.cookie(t, h, "gracie")
	member := e.cookie(t, h, "alice")

	text := ownerPolicyText + `
rule "web-allow" {
  decision = "allow"
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl = "10m"
}
`
	// bob is a member: an allow rule does not need an owner to propose it.
	code, out := rolesPropose(t, h, e.cookie(t, h, "bob"), text, "add an allow rule")
	if code != 201 {
		t.Fatalf("proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)

	// A member who is not an owner approves: the proposal waits.
	code, out = ownerApprove(t, e, h, member, id, "alice")
	if code != 200 {
		t.Fatalf("alice approves: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("state = %v, want pending", out["state"])
	}
	if out["reason"] != "owner_approval_required" {
		t.Fatalf("reason = %v, want owner_approval_required", out["reason"])
	}
	if v := ownerPolicyVersion(t, h, owner); v != 1 {
		t.Fatalf("policy version = %d, want 1: the proposal is not applied", v)
	}

	// The owner approves: the proposal is applied.
	code, out = ownerApprove(t, e, h, owner, id, "gracie")
	if code != 200 {
		t.Fatalf("gracie approves: %d %v", code, out)
	}
	if out["state"] != "applied" {
		t.Fatalf("state = %v, want applied", out["state"])
	}
	if v := ownerPolicyVersion(t, h, owner); v != 2 {
		t.Fatalf("policy version = %d, want 2", v)
	}
}

// TestOwnerAllowRuleWidenNeedsAnOwner: a proposal that widens an allow rule
// waits for an owner's signature.
func TestOwnerAllowRuleWidenNeedsAnOwner(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, ownerAllowPolicyText, "")
	h := e.env.srv.Routes()
	owner := e.cookie(t, h, "gracie")
	member := e.cookie(t, h, "alice")

	// The draft adds a command to the allow rule.
	text := strings.Replace(ownerAllowPolicyText, `["uptime", "whoami"]`, `["uptime", "whoami", "id"]`, 1)
	code, out := rolesPropose(t, h, e.cookie(t, h, "bob"), text, "widen the allow rule")
	if code != 201 {
		t.Fatalf("proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)

	// A member who is not an owner approves: the proposal waits.
	code, out = ownerApprove(t, e, h, member, id, "alice")
	if code != 200 {
		t.Fatalf("alice approves: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("state = %v, want pending", out["state"])
	}
	if out["reason"] != "owner_approval_required" {
		t.Fatalf("reason = %v, want owner_approval_required", out["reason"])
	}
	if v := ownerPolicyVersion(t, h, owner); v != 1 {
		t.Fatalf("policy version = %d, want 1: the proposal is not applied", v)
	}

	// The owner approves: the proposal is applied.
	code, out = ownerApprove(t, e, h, owner, id, "gracie")
	if code != 200 {
		t.Fatalf("gracie approves: %d %v", code, out)
	}
	if out["state"] != "applied" {
		t.Fatalf("state = %v, want applied", out["state"])
	}
	if v := ownerPolicyVersion(t, h, owner); v != 2 {
		t.Fatalf("policy version = %d, want 2", v)
	}
}

// TestOwnerAllowRuleNarrowNeedsNoOwner: a proposal that only narrows an
// allow rule needs no owner: it takes less away than the policy in force.
func TestOwnerAllowRuleNarrowNeedsNoOwner(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, ownerAllowPolicyText, "")
	h := e.env.srv.Routes()
	member := e.cookie(t, h, "alice")

	// The draft drops a command and shortens the duration.
	text := strings.Replace(ownerAllowPolicyText, `["uptime", "whoami"]`, `["uptime"]`, 1)
	text = strings.Replace(text, `max_ttl = "30m"`, `max_ttl = "10m"`, 1)
	code, out := rolesPropose(t, h, e.cookie(t, h, "bob"), text, "narrow the allow rule")
	if code != 201 {
		t.Fatalf("proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)

	// A member who is not an owner applies it: no owner is needed.
	code, out = ownerApprove(t, e, h, member, id, "alice")
	if code != 200 {
		t.Fatalf("alice approves: %d %v", code, out)
	}
	if out["state"] != "applied" {
		t.Fatalf("state = %v, want applied", out["state"])
	}
	if _, ok := out["reason"]; ok {
		t.Fatalf("reason = %v, want none", out["reason"])
	}
	if v := ownerPolicyVersion(t, h, member); v != 2 {
		t.Fatalf("policy version = %d, want 2", v)
	}
}

// TestOwnerHarmlessRulesChangeNeedsNoOwnerButPeopleAlwaysDoes: a Rules
// change that makes access neither easier nor weaker is applied on the
// ordinary quorum, with no owner. A change to the People text, even one as
// harmless as the description of a team, always waits for an owner.
func TestOwnerHarmlessRulesChangeNeedsNoOwnerButPeopleAlwaysDoes(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, ownerPolicyText, "")
	h := e.env.srv.Routes()
	member := e.cookie(t, h, "alice")

	// Rules: a description on the rule.
	text := strings.Replace(ownerPolicyText, `rule "web-access" {`, "rule \"web-access\" {\n  description = \"a change\"", 1)
	code, out := rolesPropose(t, h, e.cookie(t, h, "bob"), text, "describe the rule")
	if code != 201 {
		t.Fatalf("proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)
	list := ownerProposals(t, h, member)
	if len(list) != 1 {
		t.Fatalf("proposals = %v, want 1", list)
	}
	if _, ok := list[0]["reason"]; ok {
		t.Fatalf("reason = %v, want none", list[0]["reason"])
	}
	if list[0]["owner_needed"] != false {
		t.Fatalf("owner_needed = %v, want false", list[0]["owner_needed"])
	}
	code, out = ownerApprove(t, e, h, member, id, "alice")
	if code != 200 || out["state"] != "applied" {
		t.Fatalf("alice approves a harmless rules change: %d %v, want applied", code, out)
	}
	if v := ownerPolicyVersion(t, h, member); v != 2 {
		t.Fatalf("policy version = %d, want 2", v)
	}

	// People: a description on the team.
	people := strings.Replace(ownerPolicyText, `group "ops" {`, "group \"ops\" {\n  description = \"a change\"", 1)
	code, out = proposePeopleOfLegacy(t, h, e.cookie(t, h, "bob"), people, "describe the team")
	if code != 201 {
		t.Fatalf("people proposal: %d %v, want 201", code, out)
	}
	pid, _ := out["id"].(string)
	code, out = ownerApprove(t, e, h, member, pid, "alice")
	if code != 200 || out["state"] != "pending" || out["reason"] != "owner_approval_required" {
		t.Fatalf("alice approves a people change: %d %v, want pending owner_approval_required", code, out)
	}
	if v := ownerPolicyVersion(t, h, member); v != 2 {
		t.Fatalf("policy version = %d, want 2: not applied without an owner", v)
	}
	code, out = ownerApprove(t, e, h, e.cookie(t, h, "gracie"), pid, "gracie")
	if code != 200 || out["state"] != "applied" {
		t.Fatalf("the owner approves: %d %v, want applied", code, out)
	}
}

// TestOwnerOwnerWhoIsNotAPolicyApprover: when no owner is a member of
// settings.policy_approvers, the ordinary quorum applies and the owner's
// signature is added on top of it: the owner may
// approve a proposal that needs an owner's signature even though the
// policy-approver check does not apply to them, and their signature does
// not count towards the quorum.
func TestOwnerOwnerWhoIsNotAPolicyApprover(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, ownerOwnerNotApproverPolicyText, "")
	h := e.env.srv.Routes()
	owner := e.cookie(t, h, "gracie")
	alice := e.cookie(t, h, "alice")
	bob := e.cookie(t, h, "bob")

	// A proposal that adds an allow rule needs an owner's signature.
	// Any policy approver may propose it.
	draft := ownerOwnerNotApproverPolicyText + `
rule "web-allow" {
  decision = "allow"
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl = "10m"
}
`
	code, out := rolesPropose(t, h, alice, draft, "add an allow rule")
	if code != 201 {
		t.Fatalf("proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)

	// The owner is not a policy approver, but their signature is the one
	// the proposal waits for: the approval is recorded. It does not count
	// towards the quorum of two, so the proposal is still pending.
	code, out = ownerApprove(t, e, h, owner, id, "gracie")
	if code != 200 {
		t.Fatalf("the owner approves: %d %v, want 200", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("state = %v, want pending: the quorum is not met yet", out["state"])
	}
	if _, ok := out["reason"]; ok {
		t.Fatalf("reason = %v, want none: the owner has signed", out["reason"])
	}
	if v := ownerPolicyVersion(t, h, owner); v != 1 {
		t.Fatalf("policy version = %d, want 1: the proposal is not applied", v)
	}

	// One policy approver is not the quorum of two.
	code, out = ownerApprove(t, e, h, alice, id, "alice")
	if code != 200 {
		t.Fatalf("alice approves: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("state = %v, want pending: the quorum is not met yet", out["state"])
	}

	// The second policy approver signs: the quorum and the owner's
	// signature are both there, so the proposal is applied.
	code, out = ownerApprove(t, e, h, bob, id, "bob")
	if code != 200 {
		t.Fatalf("bob approves: %d %v", code, out)
	}
	if out["state"] != "applied" {
		t.Fatalf("state = %v, want applied", out["state"])
	}
	if v := ownerPolicyVersion(t, h, owner); v != 2 {
		t.Fatalf("policy version = %d, want 2", v)
	}
}

// TestOwnerTwoPersonRefusesSelfApproval: with the two-person rule on, the
// person who created the proposal cannot approve it: the approval is
// refused with 403 own_proposal and is not recorded.
func TestOwnerTwoPersonRefusesSelfApproval(t *testing.T) {
	t.Parallel()
	text := strings.Replace(ownerPolicyText, "two_person      = false", "two_person      = true", 1)
	e := rolesSetup(t, text, "")
	h := e.env.srv.Routes()
	bob := e.cookie(t, h, "bob")

	newText := strings.Replace(text, `members = ["gracie", "alice", "bob"]`, `members = ["gracie", "alice", "bob", "carol"]`, 1)
	code, out := proposePeopleOfLegacy(t, h, bob, newText, "add carol")
	if code != 201 {
		t.Fatalf("proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)

	// bob proposed it, so bob cannot approve it.
	code, out = ownerApprove(t, e, h, bob, id, "bob")
	if code != 403 {
		t.Fatalf("bob approves his own proposal: %d %v, want 403", code, out)
	}
	if out["error"] != "own_proposal" {
		t.Fatalf("error = %v, want own_proposal", out["error"])
	}

	// The approval was not recorded.
	list := ownerProposals(t, h, bob)
	if len(list) != 1 {
		t.Fatalf("proposals = %v, want 1", list)
	}
	approvals, _ := list[0]["approvals"].([]any)
	if len(approvals) != 0 {
		t.Fatalf("approvals = %v, want none", approvals)
	}

	// Somebody else may approve it: alice's approval meets the quorum of
	// one, but the proposal adds a member to an approver group, so it
	// waits for the signature of an owner.
	code, out = ownerApprove(t, e, h, e.cookie(t, h, "alice"), id, "alice")
	if code != 200 {
		t.Fatalf("alice approves: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("state = %v, want pending", out["state"])
	}
	if out["reason"] != "owner_approval_required" {
		t.Fatalf("reason = %v, want owner_approval_required", out["reason"])
	}

	// The owner (gracie) signs: the proposal is applied.
	code, out = ownerApprove(t, e, h, e.cookie(t, h, "gracie"), id, "gracie")
	if code != 200 {
		t.Fatalf("gracie approves: %d %v", code, out)
	}
	if out["state"] != "applied" {
		t.Fatalf("state = %v, want applied", out["state"])
	}
}

// TestOwnerTwoPersonOffAllowsSelfApproval: with the two-person rule off,
// the proposer may approve their own proposal, as before.
func TestOwnerTwoPersonOffAllowsSelfApproval(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, ownerPolicyText, "")
	h := e.env.srv.Routes()
	bob := e.cookie(t, h, "bob")

	text := strings.Replace(ownerPolicyText, `members = ["gracie", "alice", "bob"]`, `members = ["gracie", "alice", "bob", "carol"]`, 1)
	code, out := proposePeopleOfLegacy(t, h, bob, text, "add carol")
	if code != 201 {
		t.Fatalf("proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)

	// The proposer may approve his own proposal: the approval is
	// recorded, but the proposal adds a member to an approver group, so
	// it waits for the signature of an owner.
	code, out = ownerApprove(t, e, h, bob, id, "bob")
	if code != 200 {
		t.Fatalf("bob approves his own proposal: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("state = %v, want pending", out["state"])
	}
	if out["reason"] != "owner_approval_required" {
		t.Fatalf("reason = %v, want owner_approval_required", out["reason"])
	}

	// The owner (gracie) signs: the proposal is applied.
	code, out = ownerApprove(t, e, h, e.cookie(t, h, "gracie"), id, "gracie")
	if code != 200 {
		t.Fatalf("gracie approves: %d %v", code, out)
	}
	if out["state"] != "applied" {
		t.Fatalf("state = %v, want applied", out["state"])
	}
}

// TestOwnerBootstrapException: while the policy in force has no roles
// block, the bootstrap person may create and approve the one proposal that
// names them the owner: it is applied on that single approval, without the
// quorum, the owner signature and the two-person rule.
func TestOwnerBootstrapException(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, ownerNoRolesPolicyText, "")
	h := e.env.srv.Routes()
	bootstrap := e.cookie(t, h, "gracie")

	text := strings.Replace(ownerNoRolesPolicyText, "settings {", "roles {\n  owners = [\"gracie\"]\n}\n\nsettings {", 1)
	code, out := proposePeopleOfLegacy(t, h, bootstrap, text, "name the owner")
	if code != 201 {
		t.Fatalf("bootstrap proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)

	// The single approval of the bootstrap person applies it: the quorum
	// is two, the two-person rule is on, and there is no owner to sign.
	code, out = ownerApprove(t, e, h, bootstrap, id, "gracie")
	if code != 200 {
		t.Fatalf("the bootstrap person approves: %d %v", code, out)
	}
	if out["state"] != "applied" {
		t.Fatalf("state = %v, want applied", out["state"])
	}
	if v := ownerPolicyVersion(t, h, bootstrap); v != 2 {
		t.Fatalf("policy version = %d, want 2", v)
	}
	// The bootstrap person is now the owner.
	if got := e.env.srv.RoleOfForTest("gracie"); got != "owner" {
		t.Errorf("gracie role = %q, want owner", got)
	}
}

// TestOwnerBootstrapExceptionIsForTheBootstrapProposalOnly: nothing else
// gets the exception. Another person may not create the proposal that names
// the owner, and the bootstrap person's own proposal that names somebody
// else the owner waits for an owner like any other proposal.
func TestOwnerBootstrapExceptionIsForTheBootstrapProposalOnly(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, ownerNoRolesPolicyText, "")
	h := e.env.srv.Routes()
	bootstrap := e.cookie(t, h, "gracie")

	// The proposal that names the owner: only the bootstrap person may
	// create it.
	text := strings.Replace(ownerNoRolesPolicyText, "settings {", "roles {\n  owners = [\"gracie\"]\n}\n\nsettings {", 1)
	code, out := proposePeopleOfLegacy(t, h, e.cookie(t, h, "alice"), text, "name the owner")
	if code != 403 {
		t.Fatalf("alice proposes the roles: %d %v, want 403", code, out)
	}
	if out["error"] != "not_an_owner" {
		t.Fatalf("error = %v, want not_an_owner", out["error"])
	}

	// The bootstrap person may create a proposal that names somebody else
	// the owner, but it is not the bootstrap proposal: it waits for an
	// owner like any other proposal that changes the roles.
	other := strings.Replace(ownerNoRolesPolicyText, "settings {", "roles {\n  owners = [\"alice\"]\n}\n\nsettings {", 1)
	code, out = proposePeopleOfLegacy(t, h, bootstrap, other, "name alice the owner")
	if code != 201 {
		t.Fatalf("proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)

	// The two-person rule is on, so the bootstrap person may not approve
	// their own proposal.
	code, out = ownerApprove(t, e, h, bootstrap, id, "gracie")
	if code != 403 {
		t.Fatalf("the bootstrap person approves their own proposal: %d %v, want 403", code, out)
	}
	if out["error"] != "own_proposal" {
		t.Fatalf("error = %v, want own_proposal", out["error"])
	}

	// alice approves it: it is recorded, but the proposal waits for an
	// owner: there is none.
	code, out = ownerApprove(t, e, h, e.cookie(t, h, "alice"), id, "alice")
	if code != 200 {
		t.Fatalf("alice approves: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("state = %v, want pending", out["state"])
	}
	if out["reason"] != "owner_approval_required" {
		t.Fatalf("reason = %v, want owner_approval_required", out["reason"])
	}
	if v := ownerPolicyVersion(t, h, bootstrap); v != 1 {
		t.Fatalf("policy version = %d, want 1: the proposal is not applied", v)
	}
}

// TestOwnerDenyRuleRemovalNeedsAnOwner: the deny rules guard the allow
// rules, so a proposal that removes a deny rule while the draft keeps an
// allow rule waits for an owner's signature: it can let the
// allow rule pre-approve more.
func TestOwnerDenyRuleRemovalNeedsAnOwner(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, ownerAllowDenyPolicyText, "")
	h := e.env.srv.Routes()
	owner := e.cookie(t, h, "gracie")
	member := e.cookie(t, h, "alice")

	// The draft drops the deny rule and keeps the allow rule.
	text := strings.Replace(ownerAllowDenyPolicyText, `
rule "no-delete" {
  decision = "deny"
  agents   = ["assistant"]
  ssh {
    hosts  = ["web1"]
    logins = ["root"]
  }
}
`, "", 1)
	if text == ownerAllowDenyPolicyText {
		t.Fatal("the deny rule was not removed from the draft")
	}
	code, out := rolesPropose(t, h, e.cookie(t, h, "bob"), text, "drop the deny rule")
	if code != 201 {
		t.Fatalf("proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)

	// A member who is not an owner approves: the proposal waits.
	code, out = ownerApprove(t, e, h, member, id, "alice")
	if code != 200 {
		t.Fatalf("alice approves: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("state = %v, want pending", out["state"])
	}
	if out["reason"] != "owner_approval_required" {
		t.Fatalf("reason = %v, want owner_approval_required", out["reason"])
	}
	if v := ownerPolicyVersion(t, h, owner); v != 1 {
		t.Fatalf("policy version = %d, want 1: the proposal is not applied", v)
	}

	// The owner approves: the proposal is applied.
	code, out = ownerApprove(t, e, h, owner, id, "gracie")
	if code != 200 {
		t.Fatalf("gracie approves: %d %v", code, out)
	}
	if out["state"] != "applied" {
		t.Fatalf("state = %v, want applied", out["state"])
	}
	if v := ownerPolicyVersion(t, h, owner); v != 2 {
		t.Fatalf("policy version = %d, want 2", v)
	}
}

// TestOwnerAddingADenyRuleNeedsNoOwner: a deny rule that the draft adds
// takes away, so it needs no owner's signature.
func TestOwnerAddingADenyRuleNeedsNoOwner(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, ownerAllowPolicyText, "")
	h := e.env.srv.Routes()
	member := e.cookie(t, h, "alice")

	text := ownerAllowPolicyText + `
rule "no-delete" {
  decision = "deny"
  agents   = ["assistant"]
  ssh {
    hosts  = ["web1"]
    logins = ["root"]
  }
}
`
	code, out := rolesPropose(t, h, e.cookie(t, h, "bob"), text, "deny the delete")
	if code != 201 {
		t.Fatalf("proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)

	// A member who is not an owner applies it: no owner is needed.
	code, out = ownerApprove(t, e, h, member, id, "alice")
	if code != 200 {
		t.Fatalf("alice approves: %d %v", code, out)
	}
	if out["state"] != "applied" {
		t.Fatalf("state = %v, want applied", out["state"])
	}
	if _, ok := out["reason"]; ok {
		t.Fatalf("reason = %v, want none", out["reason"])
	}
	if v := ownerPolicyVersion(t, h, member); v != 2 {
		t.Fatalf("policy version = %d, want 2", v)
	}
}

// TestOwnerSplitRuleLoweringApprovalsNeedsAnOwner: a proposal that splits
// an approve rule in two and asks for less in one of the parts waits for an
// owner's signature: the rule of the policy in force governs the
// requests of both parts, and the name of a rule is a label, so the name the
// first part keeps must not hide the lowering of the bar.
func TestOwnerSplitRuleLoweringApprovalsNeedsAnOwner(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, ownerWideRulePolicyText, "")
	h := e.env.srv.Routes()
	owner := e.cookie(t, h, "gracie")
	member := e.cookie(t, h, "alice")

	// The draft splits the rule: the first part keeps the name and the
	// login "deploy", the second part is a new rule for the login
	// "readonly" and asks for one approval instead of two.
	text := strings.Replace(ownerWideRulePolicyText, `logins   = ["deploy", "readonly"]`, `logins   = ["deploy"]`, 1)
	text += `
rule "web-access-2" {
  agents = ["*"]
  ssh {
    hosts    = ["web1"]
    logins   = ["readonly"]
    commands = ["uptime"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`
	if text == ownerWideRulePolicyText {
		t.Fatal("the draft did not split the rule")
	}
	code, out := rolesPropose(t, h, e.cookie(t, h, "bob"), text, "split the rule")
	if code != 201 {
		t.Fatalf("proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)

	// A member who is not an owner approves: the proposal waits.
	code, out = ownerApprove(t, e, h, member, id, "alice")
	if code != 200 {
		t.Fatalf("alice approves: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("state = %v, want pending", out["state"])
	}
	if out["reason"] != "owner_approval_required" {
		t.Fatalf("reason = %v, want owner_approval_required", out["reason"])
	}
	if v := ownerPolicyVersion(t, h, owner); v != 1 {
		t.Fatalf("policy version = %d, want 1: the proposal is not applied", v)
	}

	// The owner approves: the proposal is applied.
	code, out = ownerApprove(t, e, h, owner, id, "gracie")
	if code != 200 {
		t.Fatalf("gracie approves: %d %v", code, out)
	}
	if out["state"] != "applied" {
		t.Fatalf("state = %v, want applied", out["state"])
	}
	if v := ownerPolicyVersion(t, h, owner); v != 2 {
		t.Fatalf("policy version = %d, want 2", v)
	}
}

// TestOwnerRenamedRuleLoweringApprovalsNeedsAnOwner: a proposal that
// renames an approve rule and lowers its approvals waits for an owner's
// signature: the name of a rule is a label, so a rename does not
// hide a lowering of the bar.
func TestOwnerRenamedRuleLoweringApprovalsNeedsAnOwner(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, ownerTwoApprovalPolicyText, "")
	h := e.env.srv.Routes()
	owner := e.cookie(t, h, "gracie")
	member := e.cookie(t, h, "alice")

	// The draft renames the rule and asks for one approval instead of two.
	text := strings.Replace(ownerTwoApprovalPolicyText, `rule "web-access"`, `rule "web-access-2"`, 1)
	text = strings.Replace(text, "  approvals = 2\n", "  approvals = 1\n", 1)
	if text == ownerTwoApprovalPolicyText {
		t.Fatal("the draft did not rename the rule")
	}
	code, out := rolesPropose(t, h, e.cookie(t, h, "bob"), text, "rename the rule")
	if code != 201 {
		t.Fatalf("proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)

	// A member who is not an owner approves: the proposal waits.
	code, out = ownerApprove(t, e, h, member, id, "alice")
	if code != 200 {
		t.Fatalf("alice approves: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("state = %v, want pending", out["state"])
	}
	if out["reason"] != "owner_approval_required" {
		t.Fatalf("reason = %v, want owner_approval_required", out["reason"])
	}
	if v := ownerPolicyVersion(t, h, owner); v != 1 {
		t.Fatalf("policy version = %d, want 1: the proposal is not applied", v)
	}

	// The owner approves: the proposal is applied.
	code, out = ownerApprove(t, e, h, owner, id, "gracie")
	if code != 200 {
		t.Fatalf("gracie approves: %d %v", code, out)
	}
	if out["state"] != "applied" {
		t.Fatalf("state = %v, want applied", out["state"])
	}
	if v := ownerPolicyVersion(t, h, owner); v != 2 {
		t.Fatalf("policy version = %d, want 2", v)
	}
}
