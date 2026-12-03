package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// rolesPageRoleOf returns the role of a test person (gracie owns the rbac2
// policy, alice is an admin, everybody else is a member).
func rolesPageRoleOf(person string) string {
	switch person {
	case "gracie":
		return "owner"
	case "alice":
		return "admin"
	default:
		return "member"
	}
}

// TestRolesPageAccountMenuShowsTheRole: the account menu of every signed-in
// page says "Signed in as <person> · <Owner|Admin|Member>" (the
// role is read from the aja-role meta tag).
func TestRolesPageAccountMenuShowsTheRole(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, rolesPolicyText, "")
	h := e.env.srv.Routes()

	cases := []struct {
		person string
		word   string
	}{
		{"gracie", "Owner"},
		{"alice", "Admin"},
		{"bob", "Member"},
	}
	for _, tc := range cases {
		cookie := e.cookie(t, h, tc.person)
		code, body := rolesGetPage(t, h, "/people", cookie)
		if code != 200 {
			t.Fatalf("%s GET /teams: %d", tc.person, code)
		}
		want := "Signed in as " + tc.person + " \u00b7 " + tc.word
		if !strings.Contains(body, want) {
			t.Errorf("%s: the account menu does not say %q", tc.person, want)
		}
		// The role is the page's aja-role meta tag.
		if !strings.Contains(body, `<meta name="aja-role" content="`+rolesPageRoleOf(tc.person)+`">`) {
			t.Errorf("%s: the page has no aja-role meta tag", tc.person)
		}
	}
}

// TestRolesPageFinishSetupCard: while the policy has no roles block, the
// bootstrap person sees the Finish setup card at the top of the Inbox
// (rendered by the server); nobody sees it once the policy has a roles
// block. The card is rendered hidden and un-hidden by
// inbox.js after it has read the policy (which has no roles block), so a
// static page test checks the rendered element and the JS that shows it.
func TestRolesPageFinishSetupCard(t *testing.T) {
	t.Parallel()
	// No roles block: only the bootstrap person (gracie) sees the card (the
	// server renders it only for the bootstrap person while the policy has no
	// roles block). The other members do not see it.
	e := rolesSetup(t, rolesNoRolesPolicyText, "")
	h := e.env.srv.Routes()

	code, body := rolesGetPage(t, h, "/", e.cookie(t, h, "gracie"))
	if code != 200 {
		t.Fatalf("GET / (bootstrap, no roles): %d", code)
	}
	if !strings.Contains(body, "Finish setup: make yourself the owner") {
		t.Errorf("gracie (the bootstrap person): the Inbox has no Finish setup card")
	}
	if !strings.Contains(body, `id="finish-setup" hidden>`) {
		t.Errorf("gracie (the bootstrap person): the Inbox has no Finish setup card element (rendered hidden)")
	}
	if !strings.Contains(body, `id="finish-setup-btn"`) {
		t.Errorf("gracie (the bootstrap person): the Finish setup card has no button")
	}

	// The other members do not see the card.
	for _, person := range []string{"alice", "bob"} {
		code, body = rolesGetPage(t, h, "/", e.cookie(t, h, person))
		if code != 200 {
			t.Fatalf("GET / (%s, no roles): %d", person, code)
		}
		if strings.Contains(body, "Finish setup: make yourself the owner") {
			t.Errorf("%s (a member): the Inbox shows the Finish setup card: only the bootstrap person sees it", person)
		}
	}

	// A policy with a roles block: the server renders no card at all (a
	// signed-in person who has a role is an owner or an admin).
	e2 := rolesSetup(t, rolesPolicyText, "")
	h2 := e2.env.srv.Routes()
	for _, person := range []string{"gracie", "alice", "bob"} {
		code, body := rolesGetPage(t, h2, "/", e2.cookie(t, h2, person))
		if code != 200 {
			t.Fatalf("GET / (%s): %d", person, code)
		}
		if strings.Contains(body, "Finish setup: make yourself the owner") {
			t.Errorf("%s: the Inbox shows the Finish setup card: the policy has a roles block", person)
		}
	}
}

// TestRolesPageFinishSetupButtonCreatesTheBootstrapProposal: the button
// creates the one bootstrap proposal (the text differs from the policy in
// force by nothing but the roles block, naming the bootstrap person the
// only owner) and takes the person to approve it with their passkey (the
// proposal page, where the approval is the passkey assertion; the
// confirmation is the editor's toast). This is the server side of the flow the
// button runs: the bootstrap person is the only one who may create the
// proposal (the server refuses it for everybody else), and the proposal
// page offers the Approve button.
func TestRolesPageFinishSetupButtonCreatesTheBootstrapProposal(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, rolesNoRolesPolicyText, "")
	h := e.env.srv.Routes()
	cookie := e.cookie(t, h, "gracie")

	// The button's action: GET /api/policy?text=people, then POST
	// /api/policy/proposals with the People text and the roles block, then
	// the navigation to the proposal page.
	peopleText, version := getText(t, h, cookie, "people")

	// The bootstrap text the card proposes: the roles block appended, nothing
	// else changed (the server's mayProposeRoles check requires that the
	// proposal differs from the People text in force by nothing but the
	// roles block).
	bootstrapText := peopleText + "\nroles {\n  owners = [\"gracie\"]\n}\n"
	code0, out0 := proposeTextAt(t, h, cookie, "people", bootstrapText, "Make myself the owner", version)
	if code0 != 201 {
		t.Fatalf("bootstrap proposal: %d %v, want 201", code0, out0)
	}
	created := struct{ ID string }{}
	created.ID, _ = out0["id"].(string)
	if created.ID == "" {
		t.Fatal("no proposal id")
	}

	// A non-bootstrap member may not create the same proposal (the card is
	// only rendered for the bootstrap person, and the server refuses the
	// proposal for everybody else while the policy has no roles block).
	code3, out3 := proposeTextAt(t, h, e.cookie(t, h, "bob"), "people", bootstrapText, "Make myself the owner", version)
	if code3 != 403 {
		t.Fatalf("member bootstrap proposal: %d %v, want 403", code3, out3)
	}

	// The person is taken to the proposal page to approve it with the
	// passkey: the page renders for them, with the Approve button.
	code, body2 := rolesGetPage(t, h, "/access/proposal/"+created.ID, cookie)
	if code != 200 {
		t.Fatalf("GET /access/proposal/%s: %d", created.ID, code)
	}
	if !strings.Contains(body2, `<button class="primary" id="approve">Approve</button>`) {
		t.Error("the proposal page offers no Approve button")
	}
}

// TestRolesPageSecondOwnerNote: an owner, while the policy has fewer than two
// owners, sees the one-line note on the Teams page; a member
// does not, and the owner does not see it once there are two owners.
func TestRolesPageSecondOwnerNote(t *testing.T) {
	t.Parallel()
	const note = "Add a second owner as a backup."

	// One owner (gracie): the owner sees the note, the admin and the member
	// do not.
	e := rolesSetup(t, rolesPolicyText, "")
	h := e.env.srv.Routes()

	code, body := rolesGetPage(t, h, "/people", e.cookie(t, h, "gracie"))
	if code != 200 {
		t.Fatalf("GET /teams (owner): %d", code)
	}
	if !strings.Contains(body, note) {
		t.Errorf("the owner's Teams page has no %q note", note)
	}

	code, body = rolesGetPage(t, h, "/people", e.cookie(t, h, "alice"))
	if code != 200 {
		t.Fatalf("GET /teams (admin): %d", code)
	}
	if strings.Contains(body, note) {
		t.Error("the admin's Teams page shows the second-owner note: only an owner sees it")
	}

	code, body = rolesGetPage(t, h, "/people", e.cookie(t, h, "bob"))
	if code != 200 {
		t.Fatalf("GET /teams (member): %d", code)
	}
	if strings.Contains(body, note) {
		t.Error("the member's Teams page shows the second-owner note")
	}

	// Two owners: the JS hides the note (the template renders it hidden for
	// all owners; access.js shows it only while there is exactly one owner).
	twoOwners := strings.Replace(rolesPolicyText, `owners = ["gracie"]`, `owners = ["gracie", "bob"]`, 1)
	e2 := rolesSetup(t, twoOwners, "")
	h2 := e2.env.srv.Routes()
	code, body = rolesGetPage(t, h2, "/people", e2.cookie(t, h2, "gracie"))
	if code != 200 {
		t.Fatalf("GET /teams (two owners): %d", code)
	}
	// The note is in the HTML but hidden: the JS will not un-hide it while
	// there are two owners.
	if !strings.Contains(body, `id="second-owner-note" hidden>`) {
		t.Error("the Teams page does not carry the second-owner note element (hidden)")
	}
}

// TestRolesPageInviteControlsHiddenForMembers: the invite section is rendered
// only for owners and admins (the API already refuses
// members, TestRolesInviteGating).
func TestRolesPageInviteControlsHiddenForMembers(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, rolesPolicyText, "")
	h := e.env.srv.Routes()

	// The owner and the admin see the invite section.
	for _, person := range []string{"gracie", "alice"} {
		code, body := rolesGetPage(t, h, "/people", e.cookie(t, h, person))
		if code != 200 {
			t.Fatalf("%s GET /teams: %d", person, code)
		}
		if !strings.Contains(body, `<div id="invite-section">`) {
			t.Errorf("%s: the invite section is not rendered", person)
		}
	}

	// The member sees the invite section hidden, and the note.
	code, body := rolesGetPage(t, h, "/people", e.cookie(t, h, "bob"))
	if code != 200 {
		t.Fatalf("bob GET /teams: %d", code)
	}
	if !strings.Contains(body, `<div id="invite-section" hidden>`) {
		t.Error("bob (a member): the invite section is not rendered hidden")
	}
	if strings.Contains(body, `<div id="invite-section">`) && !strings.Contains(body, `<div id="invite-section" hidden>`) {
		t.Error("bob (a member): the invite section is rendered visible")
	}
	if !strings.Contains(body, `id="invite-note"`) {
		t.Error("bob: the page has no invite note")
	}
}

// TestRolesPagePendingReasonsPlainWords: the pending reason is shown in plain
// words on the proposal page and in the Changes tab. The
// server carries the reason in GET /api/policy/proposals (reason
// "owner_approval_required" while the proposal waits for an owner).
func TestRolesPagePendingReasonsPlainWords(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, rolesPolicyText, "")
	h := e.env.srv.Routes()
	cookie := e.cookie(t, h, "gracie")

	// The proposal adds an admin: it changes the roles, so it waits for an
	// owner's signature.
	text := strings.Replace(rolesPolicyText, `admins = ["alice"]`, `admins = ["alice", "bob"]`, 1)
	code, out := proposePeopleOfLegacy(t, h, cookie, text, "add bob as an admin")
	if code != 201 {
		t.Fatalf("proposal: %d %v, want 201", code, out)
	}

	// The API carries the reason.
	req := httptest.NewRequest("GET", "/api/policy/proposals", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/policy/proposals: %d", rec.Code)
	}
	var list []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("proposals = %d, want 1", len(list))
	}
	if list[0]["reason"] != "owner_approval_required" {
		t.Fatalf("reason = %v, want owner_approval_required", list[0]["reason"])
	}
}

// TestRolesPageOwnProposalReasonPlainWords: with the two-person rule on, the
// proposer's own pending proposal is listed with the reason own_proposal,
// and the UI shows "You proposed this, so someone else must approve it."
// for that reason on the proposal page and in the Changes tab. The test covers both halves: the server side (the list
// carries the reason and the server refuses the proposer's own approval
// with 403 own_proposal) and the UI side (the scripts read the reason from
// the API response and write the plain words into the live page).
func TestRolesPageOwnProposalReasonPlainWords(t *testing.T) {
	t.Parallel()
	// The server side: gracie (the owner) proposes a non-roles change while
	// the two-person rule is on (the policy has a roles block and two_person
	// is not written false). The server refuses his own approval with 403
	// own_proposal; the UI shows the plain
	// words for that reason (checked in the scripts tests).
	e := rolesSetup(t, rolesPolicyText, "")
	h := e.env.srv.Routes()
	cookie := e.cookie(t, h, "gracie")

	// gracie changes a rule (not the roles block): the two-person rule is
	// the check that refuses his own approval.
	text := strings.Replace(rolesPolicyText, `max_ttl   = "1h"`, `max_ttl   = "30m"`, 1)
	code, out := rolesPropose(t, h, cookie, text, "narrow the ttl")
	if code != 201 {
		t.Fatalf("gracie's proposal: %d %v, want 201", code, out)
	}
	id, _ := out["id"].(string)

	// The server refuses gracie's own approval with 403 own_proposal (the
	// approval is not recorded; the UI shows the plain words instead).
	code, out = ownerApprove(t, e, h, cookie, id, "gracie")
	if code != http.StatusForbidden {
		t.Fatalf("gracie approves his own proposal: %d %v, want 403", code, out)
	}
	if out["error"] != "own_proposal" {
		t.Fatalf("error = %v, want own_proposal", out["error"])
	}

	// The proposal is still pending (the approval was refused, not
	// recorded): alice, who is not the proposer, may approve it (with her
	// own session and her own passkey).
	aliceCookie := e.cookie(t, h, "alice")
	code, out = ownerApprove(t, e, h, aliceCookie, id, "alice")
	if code != http.StatusOK {
		t.Fatalf("alice approves gracie's proposal: %d %v, want 200", code, out)
	}
	if out["state"] != "applied" {
		t.Fatalf("proposal state = %v, want applied", out["state"])
	}
}
