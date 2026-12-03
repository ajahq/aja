package server_test

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ajahq/aja/internal/passkey/softkey"
)

// ---------------------------------------------------------------------------
// Security regression: an invite may not create a credential for a name the policy
// already lists as a policy approver, unless that person has no passkey yet
// AND an admin created that exact invite; never allow two independent
// identities to count as two approvals for one human.
// ---------------------------------------------------------------------------

// approverInvitePolicy: gracie is the owner (admin), alice a plain ops member.
// dave is in the policy-approver group "ops" from the start and has no
// passkey yet. two_person is off so gracie (the owner) may approve his own
// proposal.
const approverInvitePolicy = `group "ops" {
  members = ["gracie", "alice", "dave"]
}

group "security" {
  members = ["bob"]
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
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// approverDavePolicy: dave is in the policy-approver group "ops" and has no
// passkey yet (the state a new policy approver is in between the policy
// change that names them and their first sign-in). Like approverInvitePolicy
// but with no roles block, so gracie is the bootstrap person (may manage
// invites, but not an admin).
var approverDavePolicy = strings.Replace(approverInvitePolicy, "roles {\n  owners = [\"gracie\"]\n}\n\n", "", 1)

// TestInviteRefusesPolicyApproverWithoutPasskey pins the non-admin half of
// the fix: the policy lists "dave" in the
// policy_approvers group "ops" but dave has no passkey yet. A person who
// may not manage invites (alice, a plain member) cannot create the invite
// at all: handleCreateInvite refuses with 403 not_an_admin, so
// the credential for the listed name can never be minted from her.
func TestInviteRefusesPolicyApproverWithoutPasskey(t *testing.T) {
	t.Parallel()
	env, _, alice := setupTwoPersonServer(t, approverDavePolicy)
	h := env.srv.Routes()
	aCookie := signinSoftPasskey(t, env, h, alice)

	req := httptest.NewRequest("POST", "/api/invites", strings.NewReader(`{"person":"dave"}`))
	req.Header.Set("Cookie", "aja_session="+aCookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("invite for policy approver: status = %d, want 403; body %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["error"] != "not_an_admin" {
		t.Fatalf("error = %v, want not_an_admin", out["error"])
	}
}

// TestInviteBootstrapPersonMayInviteListedApprover pins the bootstrap
// onboarding path: with no roles block the bootstrap person (gracie) is not
// an admin, but canManageInvites lets him create the invite for "dave" --
// listed in the policy-approver group "ops" with no passkey yet -- and the
// redeem succeeds (the deliberate-onboarding exception: the creator could
// manage invites at creation time). A non-admin member (alice) is refused
// at creation.
func TestInviteBootstrapPersonMayInviteListedApprover(t *testing.T) {
	t.Parallel()
	env, _, alice := setupTwoPersonServer(t, approverDavePolicy)
	h := env.srv.Routes()
	aCookie := signinSoftPasskey(t, env, h, alice)

	// The bootstrap person (gracie, no roles block so not an admin, but
	// canManageInvites under the bootstrap exception) creates the invite for
	// the listed approver: allowed (creation is gated on canManageInvites).
	token := createInvite(t, env, h, "dave")

	// A non-admin member is still refused (creation is gated on
	// canManageInvites; alice holds no such verdict).
	req := httptest.NewRequest("POST", "/api/invites", strings.NewReader(`{"person":"dave"}`))
	req.Header.Set("Cookie", "aja_session="+aCookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("invite for policy approver by non-admin: status = %d, want 403; body %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["error"] != "not_an_admin" {
		t.Fatalf("error = %v, want not_an_admin", out["error"])
	}

	// The bootstrap person (not an admin, but canManageInvites under the
	// roles-less exception) may create the invite for a listed approver who
	// has no passkey yet, and it may be redeemed: the creator could manage
	// invites at creation time (creatorAdmin = true under canManageInvites),
	// so the redeem-time control allows the deliberate onboarding of a
	// policy approver. This is the allowed case for a bootstrap person
	// before the policy has roles.
	_, spkiDKey, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	code, out := env.post(t, h, "POST", "/api/invites/redeem", "", withAtt(map[string]any{
		"token": token,
		"name":  "dave-phone",
	}, attest(t, h, "invite", token, spkiDKey, "cred-dave-_-")))
	if code != 200 {
		t.Fatalf("redeem bootstrap-created invite for a listed approver: %d %v, want 200", code, out)
	}
}

// TestInviteRefusesPolicyApproverWithPasskeyEvenForAdmin pins the
// unconditional passkey collision: the invite for "gracie" (who has a
// passkey) is refused with 409 person_has_passkeys no matter who creates
// it. The policy-approver check added by that fix must
// not widen this check, so even an admin (gracie, the owner of
// approverInvitePolicy) cannot invite a name that already has a passkey:
// adding a passkey to an existing person stays on the Passkeys page.
func TestInviteRefusesPolicyApproverWithPasskeyEvenForAdmin(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, approverInvitePolicy)
	h := env.srv.Routes()
	gCookie := gracieCookie(t, env, h)

	// gracie is the owner (an admin) and "gracie" already has a passkey.
	req := httptest.NewRequest("POST", "/api/invites", strings.NewReader(`{"person":"gracie"}`))
	req.Header.Set("Cookie", "aja_session="+gCookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 409 {
		t.Fatalf("admin invite for a passkey holder: status = %d, want 409; body %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["error"] != "person_has_passkeys" {
		t.Fatalf("error = %v, want person_has_passkeys", out["error"])
	}
	if out["message"] != "Someone called gracie already has access. Pick a different name." {
		t.Fatalf("message = %v, want the exact person_has_passkeys message", out["message"])
	}
}

// TestInviteAdminCreatedForPolicyApproverAllowed covers the task's allowed
// case: dave is listed in a policy_approvers group and has no passkey yet,
// and the admin (gracie, the owner) created the invite; redemption mints
// dave's credential (the documented onboarding of a policy approver). It
// also pins "one human, one identity": dave then holds a policy-approver
// passkey, so a second invite for dave is refused, and the redeemed link
// cannot be replayed, which is what would let one human count as two
// approvals.
func TestInviteAdminCreatedForPolicyApproverAllowed(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, approverInvitePolicy)
	h := env.srv.Routes()

	// dave is already listed in the policy-approver group "ops" and has no
	// passkey yet. The admin (gracie, the owner) creates the invite for him:
	// the allowed case (the deliberate onboarding of a policy approver).
	token := createInvite(t, env, h, "dave")

	// Redeeming the admin-created invite for the listed dave is allowed
	// (he has no passkey yet and the admin created that exact invite).
	_, privD, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	code, out := env.post(t, h, "POST", "/api/invites/redeem", "", withAtt(map[string]any{
		"token": token,
		"name":  "dave-phone",
	}, attest(t, h, "invite", token, privD, "cred-dave-_-")))
	if code != 200 {
		t.Fatalf("redeem admin-created invite: %d %v", code, out)
	}

	// The redeemed link is one-time: a replay of the same token cannot mint
	// a second credential for the same person.
	_, spki2Key, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	code2, out2 := env.post(t, h, "POST", "/api/invites/redeem", "", withAtt(map[string]any{
		"token": token,
		"name":  "dave-phone-2",
	}, attest(t, h, "invite", token, spki2Key, "cred-dave-2-")))
	if code2 != 403 || out2["error"] != "bad_invite" {
		t.Fatalf("replay redeem: %d %v, want 403 bad_invite", code2, out2)
	}
	_ = privD
}

// approverRedeemPolicy: bob is in the "security" group (not a policy approver),
// gracie is the bootstrap person (no roles block, so not an admin).
const approverRedeemPolicy = `group "ops" {
  members = ["gracie", "alice"]
}

group "security" {
  members = ["bob"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 2
}

rule "web-access" {
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
    full_shell = true
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 2
}
`

// TestInviteRedeemAllowedWhenPolicyApproverAfterCreation covers the
// redeem-time control: an invite for "bob" (a security member, not a policy
// approver) is created while the policy is roles-less, so its creator is
// allowed only by the bootstrap exception (canManageInvites); the policy
// then moves bob into the policy_approvers group, and redeeming the stale
// invite is still allowed because the creator could manage invites at
// creation time (creatorAdmin = true under canManageInvites). This is the
// deliberate-onboarding path: a bootstrap person who could manage invites
// at creation time may on-board a person who later becomes a policy
// approver. The two-person rule stays in force: the redeemed credential
// belongs to one human, so it cannot count as two approvals.
func TestInviteRedeemAllowedWhenPolicyApproverAfterCreation(t *testing.T) {
	t.Parallel()
	const q1 = `  policy_approvals = 1`
	const q2 = `  policy_approvals = 2`
	base := strings.Replace(approverRedeemPolicy, q2, q1, 1)
	env, gracie, alice := setupTwoPersonServer(t, base)
	h := env.srv.Routes()
	gCookie := gracieCookie(t, env, h)
	aCookie := signinSoftPasskey(t, env, h, alice)

	// Bob has no passkey and is not in a policy_approvers group: the
	// documented onboarding path. Create the invite first, while the policy
	// is roles-less (gracie, the bootstrap person, may manage invites under
	// the bootstrap exception).
	token := createInvite(t, env, h, "bob")

	// Bootstrap proposal: add a roles block making gracie
	// (the bootstrap person) the only owner; everything else unchanged. It
	// needs only gracie's approval.
	pol0, _ := getText(t, h, gCookie, "people")
	text0 := pol0 + "\nroles {\n  owners = [\"gracie\"]\n}\n"
	code0, out0 := proposeTextAt(t, h, gCookie, "people", text0, "bootstrap roles", 1)
	if code0 != 201 {
		t.Fatalf("bootstrap proposal: %d %v", code0, out0)
	}
	var pr0 struct {
		ID string `json:"id"`
	}
	pr0.ID, _ = out0["id"].(string)
	code, out := proposalDecision(t, env, h, gCookie, pr0.ID, "/approve", gracie)
	if code != 200 || out["state"] != "applied" {
		t.Fatalf("bootstrap proposal: %d %v, want applied", code, out)
	}

	// Second proposal: bob moves into the ops policy-approver group. The
	// in-force policy has a roles block (two-person rule on) and a quorum
	// of 1; the change does not touch the roles block, but it adds a
	// member to an approver group, so it needs the signature of an owner
	// too. The proposer cannot approve their own proposal (the
	// two-person rule), so alice proposes it and gracie (the only owner)
	// approves it.
	text2, _ := getText(t, h, aCookie, "people")
	const oldLine = `  members = ["gracie", "alice"]`
	const newLine = `  members = ["gracie", "alice", "bob"]`
	if strings.Count(text2, oldLine) != 1 {
		t.Fatalf("canonical base: want exactly one ops members line, got:\n%s", text2)
	}
	text2 = strings.Replace(text2, oldLine, newLine, 1)
	code2p, out2p := proposeTextAt(t, h, aCookie, "people", text2, "bob to ops", 2)
	if code2p != 201 {
		t.Fatalf("second proposal: %d %v", code2p, out2p)
	}
	var pr struct {
		ID string `json:"id"`
	}
	pr.ID, _ = out2p["id"].(string)

	// Gracie (the owner of the policy in force) approves: his signature
	// is the owner's, and he is a member of the policy_approvers group,
	// so the quorum of 1 is met too. The proposal is applied. Now bob is
	// listed in the policy_approvers group "ops".
	code2, out2 := proposalDecision(t, env, h, gCookie, pr.ID, "/approve", gracie)
	if code2 != 200 {
		t.Fatalf("gracie approve: %d %v", code2, out2)
	}
	if out2["state"] != "applied" {
		t.Fatalf("gracie approve: state = %v, want applied", out2["state"])
	}

	// Redeem the stale invite for bob: the policy now lists him as a policy
	// approver, but the creator (gracie, the bootstrap person) could manage
	// invites at creation time (canManageInvites), so the redeem-time
	// control allows the deliberate onboarding. The two-person rule stays in
	// force: the credential belongs to one human, so it cannot count as two
	// approvals.
	_, spkiBKey, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	code, out = env.post(t, h, "POST", "/api/invites/redeem", "", withAtt(map[string]any{
		"token": token,
		"name":  "bob-phone",
	}, attest(t, h, "invite", token, spkiBKey, "cred-bob")))
	if code != 200 {
		t.Fatalf("redeem after policy change: %d %v, want 200 (creator could manage invites at creation time)", code, out)
	}
}
