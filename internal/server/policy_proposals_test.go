package server_test

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/server"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Policy proposal, invite and governance state tests: one state per
// proposal, an apply that supersedes the other open proposals, invites that
// expire and are judged by their creator's authority now.

// smcProposalList returns the ids in GET /api/policy/proposals.
func smcProposalList(t *testing.T, h http.Handler, cookie string) []string {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/policy/proposals", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var list []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("proposal list: %v: %s", err, rec.Body.String())
	}
	var ids []string
	for _, p := range list {
		ids = append(ids, p["id"].(string))
	}
	return ids
}

func smcContains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// TestAppliedSupersedesOtherProposals: after one proposal is applied,
// the others made against the old version are superseded: not listed as
// pending, reported superseded, and an approval is refused without being
// recorded.
func TestAppliedSupersedesOtherProposals(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)
	p1 := createProposal(t, env, h, cookie, "first")
	p2 := createProposal(t, env, h, cookie, "second")
	if ids := smcProposalList(t, h, cookie); !smcContains(ids, p1) || !smcContains(ids, p2) {
		t.Fatalf("both proposals are pending before the apply: %v", ids)
	}
	if code, out := approveProposal(t, env, h, cookie, p1); code != 200 || out["state"] != "applied" {
		t.Fatalf("approve first: %d %v", code, out)
	}

	if ids := smcProposalList(t, h, cookie); smcContains(ids, p2) {
		t.Errorf("the superseded proposal is still listed as pending: %v", ids)
	}
	if code, out := proposalStateGet(t, h, cookie, p2); code != 200 || out["state"] != "superseded" {
		t.Errorf("state of the other proposal: %d %v, want superseded", code, out)
	}
	if code, out := approveProposal(t, env, h, cookie, p2); code != 409 || out["error"] != "stale" {
		t.Errorf("approving the superseded proposal: %d %v, want 409 stale", code, out)
	}
	recorded := hasAuditEvent(t, readAuditEvents(t, env), "proposal_approval_recorded", func(ev map[string]any) bool {
		return ev["id"] == p2
	})
	if recorded {
		t.Error("an approval of a superseded proposal was recorded before the base version check")
	}
	if code, out := proposalStateGet(t, h, cookie, p1); code != 200 || out["state"] != "applied" {
		t.Errorf("state of the applied proposal: %d %v", code, out)
	}
}

// TestProposalStates: expired, denied and apply_failed are told apart,
// and ended records are pruned.
func TestProposalStates(t *testing.T) {
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)
	reg := gracieKey(t, env)

	failed := createProposal(t, env, h, cookie, "will fail")
	server.SetApplyStepHookForTest(t, func(step string) error {
		if step == "version_file" {
			return fmt.Errorf("injected: write failed")
		}
		return nil
	})
	if code, out := approveProposal(t, env, h, cookie, failed); code != 500 {
		t.Fatalf("apply with a failing write: %d %v, want 500", code, out)
	}
	server.SetApplyStepHookForTest(t, nil)
	if code, out := proposalStateGet(t, h, cookie, failed); code != 200 || out["state"] != "apply_failed" {
		t.Errorf("state after a failed apply: %d %v, want apply_failed", code, out)
	}
	if ids := smcProposalList(t, h, cookie); smcContains(ids, failed) {
		t.Errorf("a failed proposal is listed as pending: %v", ids)
	}

	denied := createProposal(t, env, h, cookie, "will be denied")
	if code, out := proposalDecision(t, env, h, cookie, denied, "/deny", reg); code != 200 {
		t.Fatalf("deny: %d %v", code, out)
	}
	if code, out := proposalStateGet(t, h, cookie, denied); code != 200 || out["state"] != "denied" {
		t.Errorf("denied: %d %v", code, out)
	}

	expiring := createProposal(t, env, h, cookie, "will expire")
	env.srv.SetNow(func() time.Time { return time.Now().Add(2 * time.Hour) })
	defer env.srv.SetNow(func() time.Time { return time.Now() })
	cookie = gracieCookie(t, env, h)
	if code, out := proposalStateGet(t, h, cookie, expiring); code != 200 || out["state"] != "expired" {
		t.Errorf("expired: %d %v", code, out)
	}
	if ids := smcProposalList(t, h, cookie); len(ids) != 0 {
		t.Errorf("pending list after the expiry: %v, want none", ids)
	}

	// Ended records are dropped after a day: a proposal made then finds the
	// three above gone.
	env.srv.SetNow(func() time.Time { return time.Now().Add(28 * time.Hour) })
	cookie = gracieCookie(t, env, h)
	if n := env.srv.ProposalCountForTest(); n != 3 {
		t.Fatalf("records before the prune: %d, want 3", n)
	}
	_ = createProposal(t, env, h, cookie, "fresh")
	if n := env.srv.ProposalCountForTest(); n != 1 {
		t.Errorf("records after a day and a new proposal: %d, want 1", n)
	}
	if code, _ := proposalStateGet(t, h, cookie, denied); code != 404 {
		t.Errorf("a pruned proposal answers %d, want 404", code)
	}
}

// TestApplyHistoryAndRestoreFail: a history write that fails with the
// policy file not restored leaves the policy store out of step with memory;
// the apply answers an error and no further apply is accepted until a
// restart has reconciled the files.
func TestApplyHistoryAndRestoreFail(t *testing.T) {
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)
	first := createProposal(t, env, h, cookie, "first")
	server.SetApplyStepHookForTest(t, func(step string) error {
		if step == "history" || step == "policy_file_restore" {
			return fmt.Errorf("injected: %s failed", step)
		}
		return nil
	})
	if code, out := approveProposal(t, env, h, cookie, first); code != 500 {
		t.Fatalf("apply with history and restore failing: %d %v, want 500", code, out)
	}
	server.SetApplyStepHookForTest(t, nil)
	second := createProposal(t, env, h, cookie, "second")
	if code, out := approveProposal(t, env, h, cookie, second); code != 500 {
		t.Fatalf("apply after the double failure: %d %v, want it refused", code, out)
	}
	if code, out := proposalStateGet(t, h, cookie, second); code != 200 || out["state"] != "apply_failed" {
		t.Errorf("state of the refused proposal: %d %v, want apply_failed", code, out)
	}
}

// TestProposalPageDiffsAgainstCanonical: the signer's page diffs the
// proposal text against the canonical text of the policy in force (the text
// the server's own diff uses), not against the raw file with its comments.
func TestProposalPageDiffsAgainstCanonical(t *testing.T) {
	runNode(t, `
const mk = () => ({ textContent: "", className: "", hidden: false, value: "", disabled: false, children: [], _l: {},
  get firstChild() { return this.children[0] || null; },
  appendChild(c) { this.children.push(c); return c; },
  removeChild(c) { this.children.splice(this.children.indexOf(c), 1); },
  classList: { add() {}, remove() {} }, addEventListener(e, f) { this._l[e] = f; }, setAttribute() {}, focus() {} });
const els = {};
for (const id of ["proposal-chip","approvals-who","approvals-line","actions","actions-spacer","countdown-row","countdown-deadline","proposal-id","proposal-headline","proposal-by","proposal-when","proposal-summary-line","proposal-diff","proposal-diffstat","cannot-approve","result","approve","deny"]) { els[id] = mk(); }
globalThis.document = { getElementById: (id) => els[id] || null, querySelector: () => null, createElement: () => mk(), createTextNode: (t) => ({ textContent: t }), addEventListener: (e, f) => { if (e === "DOMContentLoaded") globalThis.__ready = f; } };
globalThis.window = { location: { href: "" }, ajaShow() {} };
globalThis.aja = { el: (id) => els[id] || null };
globalThis.meta = (k) => (k === "id" ? "prop-1" : k === "credential_ids" ? "[]" : "");
globalThis.friendlyErrorText = (e) => String(e);
globalThis.fmtWhen = (x) => String(x);
globalThis.fmtWhenTitle = (x) => String(x);
globalThis.fmtCountdown = (x) => String(x);
globalThis.plural = (n, a, b) => (n === 1 ? a : b);
globalThis.setInterval = () => 0;
const canonical = 'group "ops" {\n  members = ["gracie"]\n}\n';
const raw = '# a comment the canonical form drops\n' + canonical;
const prop = { version: "aja-poc/policy/1", id: "prop-1", base_version: 3, text: canonical + '# nothing else\n'.slice(0, 0), proposed_by: "gracie", summary: "s", created_at: 1, approval_expires_at: 9999999999 };
globalThis.fetch = (u) => {
  u = String(u);
  const ok = (body) => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(body) });
  if (u === "/api/policy?text=rules") return ok({ version: 3, text: raw, canonical });
  if (u === "/api/policy/proposals") return ok([{ id: "prop-1", approvals: [], need: 1, can_approve: true, approval_expires_at: 9999999999 }]);
  if (u === "/api/policy/proposals/prop-1/grant") {
    const b = new TextEncoder().encode(JSON.stringify(prop));
    return Promise.resolve({ ok: true, status: 200, arrayBuffer: () => Promise.resolve(b.buffer) });
  }
  throw new Error("unmocked " + u);
};
`+srcProposalJS+`
__ready();
await new Promise((r) => setTimeout(r, 150));
const stat = els["proposal-diffstat"].textContent;
if (stat !== "+0 −0") {
  throw new Error("chip " + els["proposal-chip"].textContent + " result " + els["result"].textContent + " diffstat = " + JSON.stringify(stat) + ": the proposal was diffed against the raw file, want +0 −0 against the canonical text");
}
`)
}

// TestBootstrapDraftRules: the bootstrap person may create a roles
// proposal only when it changes nothing but the roles (the shared
// "nothing else changed" test), and only the proposal that names them the
// sole owner is the bootstrap proposal they may apply alone.
func TestBootstrapDraftRules(t *testing.T) {
	t.Parallel()
	env, keys := setupAuthorityServer(t, authorityBootstrapPolicy, []string{"gracie", "dave"}, nil)
	h := env.srv.Routes()
	cookie := signinSoftPasskey(t, env, h, keys["gracie"])
	raw, _ := getText(t, h, cookie, "people")
	propose := func(text string) (int, string, string) {
		code, out := proposeText(t, h, cookie, "people", text, "roles")
		e, _ := out["error"].(string)
		if errs := rolesErrorCodes(out); e == "" && len(errs) > 0 {
			e = errs[0]
		}
		id, _ := out["id"].(string)
		return code, e, id
	}
	// Roles plus another change: refused at creation.
	other := strings.Replace(raw, `team "ops" {`, "team \"ops\" {\n  description = \"changed\"", 1) + "\nroles {\n  owners = [\"gracie\"]\n}\n"
	if other == raw {
		t.Fatal("the team was not changed")
	}
	if code, e, _ := propose(other); code != http.StatusBadRequest || e != "owner_first" {
		t.Errorf("roles with another change: %d %q, want 400 owner_first", code, e)
	}
	// Roles naming somebody else: created, but not the bootstrap proposal.
	code, e, id := propose(raw + "\nroles {\n  owners = [\"gracie\", \"dave\"]\n}\n")
	if code != http.StatusCreated {
		t.Fatalf("roles naming a second owner: %d %q, want 201", code, e)
	}
	if env.srv.BootstrapApprovalForTest(id, "gracie") {
		t.Error("a draft naming a second owner counts as the bootstrap proposal")
	}
	code, e, id = propose(raw + "\nroles {\n  owners = [\"gracie\"]\n}\n")
	if code != http.StatusCreated {
		t.Fatalf("the bootstrap proposal: %d %q, want 201", code, e)
	}
	if !env.srv.BootstrapApprovalForTest(id, "gracie") {
		t.Error("the bootstrap proposal is not recognised as one")
	}
}

// TestPolicyModelCarriesOwners: GET /api/policy answers the owners in the
// compiled model, so the Teams page does not parse them out of the text.
func TestPolicyModelCarriesOwners(t *testing.T) {
	t.Parallel()
	env, keys := setupAuthorityServer(t, authorityPolicy, []string{"gracie"}, nil)
	h := env.srv.Routes()
	cookie := signinSoftPasskey(t, env, h, keys["gracie"])
	var pol struct {
		Model struct {
			Roles *struct {
				Owners []string `json:"owners"`
			} `json:"roles"`
		} `json:"model"`
	}
	if err := json.Unmarshal(getPolicyJSON(t, h, cookie), &pol); err != nil {
		t.Fatal(err)
	}
	if pol.Model.Roles == nil || len(pol.Model.Roles.Owners) != 2 {
		t.Fatalf("model.roles = %+v, want the two owners", pol.Model.Roles)
	}
}

// Decisions whose signature check overlaps another change: what the
// decision rests on is checked again under the lock.

// TestProposalAppliedInFlight: a decision whose signature check overlaps
// the final approval that applies the same proposal is answered 409 with the
// real state, and records and audits nothing.
func TestProposalAppliedInFlight(t *testing.T) {
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)
	id := createProposal(t, env, h, cookie, "in flight")
	server.SetDecisionGapHookForTest(t, func(kind string) {
		if kind == "proposal" {
			if err := env.srv.ApplyStoredProposalForTest(id, []string{"alice"}); err != nil {
				t.Errorf("concurrent apply: %v", err)
			}
		}
	})
	code, out := approveProposal(t, env, h, cookie, id)
	if code != http.StatusConflict || out["error"] != "stale" || out["state"] != "applied" {
		t.Fatalf("decision overlapping the apply: %d %v, want 409 stale applied", code, out)
	}
	if hasAuditEvent(t, readAuditEvents(t, env), "proposal_approval_recorded", func(ev map[string]any) bool { return ev["id"] == id }) {
		t.Error("an approval was recorded on an already applied proposal")
	}
}

// TestProposalPasskeyRemovedInFlight: a passkey removed while its
// assertion was being verified no longer decides.
func TestProposalPasskeyRemovedInFlight(t *testing.T) {
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)
	id := createProposal(t, env, h, cookie, "key removed")
	server.SetDecisionGapHookForTest(t, func(kind string) {
		if kind == "proposal" {
			env.srv.RemovePasskeyForTest("cred-gracie-")
		}
	})
	if code, out := approveProposal(t, env, h, cookie, id); code != http.StatusForbidden || out["error"] != "unknown_credential" {
		t.Fatalf("decision with a removed passkey: %d %v, want 403 unknown_credential", code, out)
	}
	if code, out := proposalStateGet(t, h, cookie, id); code != 200 || out["state"] != "pending" {
		t.Errorf("proposal after the refused decision: %d %v, want pending", code, out)
	}
}

// Review fixes: worker names across a supervisor's live charters, the
// worker-to-charter lookup, and the session and passkey re-check of
// proposal and charter decisions.

// A passkey whose key was replaced while its assertion was verified, or a
// session ended meanwhile, no longer decides a proposal.
func TestProposalDecisionRechecks(t *testing.T) {
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)
	id := createProposal(t, env, h, cookie, "recheck")
	server.SetDecisionGapHookForTest(t, func(kind string) {
		if kind == "proposal" {
			env.srv.ReplacePasskeyKeyForTest("cred-gracie-", "AAAA")
		}
	})
	if code, out := approveProposal(t, env, h, cookie, id); code != http.StatusForbidden || out["error"] != "unknown_credential" {
		t.Fatalf("replaced key: %d %v, want 403 unknown_credential", code, out)
	}

	env2, _, _ := setupTwoPersonServer(t, "")
	h2 := env2.srv.Routes()
	cookie2 := gracieCookie(t, env2, h2)
	id2 := createProposal(t, env2, h2, cookie2, "recheck two")
	server.SetDecisionGapHookForTest(t, func(kind string) {
		if kind == "proposal" {
			env2.srv.DropSessionsForTest()
		}
	})
	if code, out := approveProposal(t, env2, h2, cookie2, id2); code != http.StatusUnauthorized {
		t.Fatalf("ended session: %d %v, want 401", code, out)
	}
	if code, out := proposalStateGet(t, h2, gracieCookie(t, env2, h2), id2); code != 200 || out["state"] != "pending" {
		t.Errorf("proposal after the refused decision: %d %v, want pending", code, out)
	}
}

func proposalStateGet(t *testing.T, h http.Handler, cookie, id string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/policy/proposals/"+id, nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// TestProposalStateEndpoint: a proposal that is pending, denied or applied
// has its own state, so a page can tell the three apart; an unknown id is 404.
func TestProposalStateEndpoint(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)
	reg := gracieKey(t, env)

	grab := func(id string) [32]byte {
		req := httptest.NewRequest("GET", "/api/policy/proposals/"+id+"/grant", nil)
		req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return sha256.Sum256(rec.Body.Bytes())
	}

	idDeny := createProposal(t, env, h, cookie, "state-deny")
	if c, o := proposalStateGet(t, h, cookie, idDeny); c != 200 || o["state"] != "pending" {
		t.Fatalf("pending: %d %v", c, o)
	}
	d := grab(idDeny)
	if c, o := denyPostAssertion(t, h, "/api/policy/proposals/"+idDeny+"/deny", cookie,
		buildAssertionChallenge(t, reg, reg.credID, grant.DenyChallenge(d[:]))); c != 200 {
		t.Fatalf("deny: %d %v", c, o)
	}
	c, o := proposalStateGet(t, h, cookie, idDeny)
	if c != 200 || o["state"] != "denied" || o["denied_by"] != "gracie" {
		t.Fatalf("denied: %d %v, want state denied by gracie", c, o)
	}

	idOK := createProposal(t, env, h, cookie, "state-apply")
	d = grab(idOK)
	if c, o := denyPostAssertion(t, h, "/api/policy/proposals/"+idOK+"/approve", cookie,
		buildAssertionChallenge(t, reg, reg.credID, d[:])); c != 200 {
		t.Fatalf("approve: %d %v", c, o)
	}
	if c, o := proposalStateGet(t, h, cookie, idOK); c != 200 || o["state"] != "applied" {
		t.Fatalf("applied: %d %v", c, o)
	}

	if c, _ := proposalStateGet(t, h, cookie, "nope"); c != 404 {
		t.Fatalf("unknown id: %d, want 404", c)
	}
}

// TestProposalPageShowsDenied: the proposal page asks the server how a closed
// proposal ended and shows DENIED, not APPLIED, with who denied it.
func TestProposalPageShowsDenied(t *testing.T) {
	t.Parallel()
	runNode(t, `
const mk = () => ({ textContent: "", className: "", hidden: false, value: "", disabled: false, children: [], _l: {},
  get firstChild() { return this.children[0] || null; },
  appendChild(c) { this.children.push(c); return c; },
  removeChild(c) { this.children.splice(this.children.indexOf(c), 1); },
  classList: { add() {}, remove() {} }, addEventListener(e, f) { this._l[e] = f; }, setAttribute() {}, focus() {} });
const els = {};
for (const id of ["proposal-chip","approvals-who","approvals-line","actions","actions-spacer","countdown-row","proposal-id","proposal-headline","cannot-approve","result","approve","deny"]) { els[id] = mk(); }
globalThis.document = { getElementById: (id) => els[id] || null, createElement: () => mk(), createTextNode: (t) => ({ textContent: t }), addEventListener: (e, f) => { if (e === "DOMContentLoaded") globalThis.__ready = f; } };
globalThis.window = { location: { href: "" }, ajaShow() {} };
globalThis.aja = { el: (id) => els[id] || null };
globalThis.meta = (k) => (k === "id" ? "prop-1" : k === "credential_ids" ? "[]" : "");
globalThis.setInterval = () => 0;
globalThis.fetch = (u) => {
  u = String(u);
  const ok = (body) => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(body) });
  if (u.indexOf("/api/policy?text=") === 0) return ok({ text: "" });
  if (u === "/api/policy/proposals") return ok([]);
  if (u === "/api/policy/proposals/prop-1") return ok({ id: "prop-1", state: "denied", denied_by: "alice" });
  throw new Error("unmocked " + u);
};
`+srcProposalJS+`
__ready();
await new Promise((r) => setTimeout(r, 100));
if (els["proposal-chip"].textContent !== "denied" || els["proposal-chip"].className.indexOf("chip-denied") < 0) {
  throw new Error("chip = " + els["proposal-chip"].textContent + " / " + els["proposal-chip"].className);
}
if (els["approvals-who"].textContent !== "Denied by alice") {
  throw new Error("who = " + els["approvals-who"].textContent);
}
`)
}

// TestPolicyProposalApprove: a policy approver proposes a change; the
// proposal grant is verified through the same passkey code path as requests;
// approval applies it (version bumps, policy file + history written,
// /api/policy and /api/policy/history reflect it).
func TestPolicyProposalApprove(t *testing.T) {
	t.Parallel()
	env, gracie, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	// /api/policy/check accepts the proposed text.
	text := makeProposalText(t, h, cookie, "check-ok")
	req := httptest.NewRequest("POST", "/api/policy/check", strings.NewReader(`{"text":`+jsonQuote(text)+`}`))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("check: %d %s", rec.Code, rec.Body.String())
	}
	var chk struct {
		OK      bool     `json:"ok"`
		Text    string   `json:"text"`
		Summary []string `json:"summary"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &chk)
	if !chk.OK {
		t.Fatalf("check failed: %s", rec.Body.String())
	}
	// The response carries the canonical text and the plain-English summary
	// lines; the checked text is the proposed policy.
	if chk.Text == "" {
		t.Fatalf("check text is empty: %s", rec.Body.String())
	}
	if len(chk.Summary) == 0 {
		t.Fatalf("check summary is empty: %s", rec.Body.String())
	}
	found := false
	for _, line := range chk.Summary {
		if line == "Team ops has members gracie and alice." {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("check summary does not mention the team: %v", chk.Summary)
	}
	if !strings.Contains(chk.Text, "check-ok") {
		t.Fatalf("the checked Rules text does not hold the change: %s", chk.Text)
	}

	// Create the proposal (base v1) and approve it → applied, version 2.
	id := createProposal(t, env, h, cookie, "the-change")
	code, out := approveProposal(t, env, h, cookie, id)
	if code != 200 {
		t.Fatalf("approve proposal: %d %v", code, out)
	}
	if out["state"] != "applied" || out["version"] != float64(2) {
		t.Fatalf("applied = %v, want applied v2", out)
	}

	// /api/policy shows version 2 and the new text.
	req2 := httptest.NewRequest("GET", "/api/policy", nil)
	req2.Header.Set("Cookie", "aja_session="+cookie)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	var pol struct {
		Version int    `json:"version"`
		Text    string `json:"text"`
	}
	_ = json.Unmarshal(rec2.Body.Bytes(), &pol)
	if pol.Version != 2 || !strings.Contains(pol.Text, "the-change") {
		t.Fatalf("policy after apply: v%d text has the-change=%v", pol.Version, strings.Contains(pol.Text, "the-change"))
	}

	// History lists one entry (v2) and serves the version text.
	req3 := httptest.NewRequest("GET", "/api/policy/history", nil)
	req3.Header.Set("Cookie", "aja_session="+cookie)
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	var hist []map[string]any
	_ = json.Unmarshal(rec3.Body.Bytes(), &hist)
	if len(hist) != 1 || hist[0]["version"] != float64(2) {
		t.Fatalf("history = %v", hist)
	}
	req4 := httptest.NewRequest("GET", "/api/policy/history/2", nil)
	req4.Header.Set("Cookie", "aja_session="+cookie)
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req4)
	var hv struct {
		Version int    `json:"version"`
		Text    string `json:"text"`
	}
	_ = json.Unmarshal(rec4.Body.Bytes(), &hv)
	if hv.Version != 2 || !strings.Contains(hv.Text, "the-change") {
		t.Fatalf("history/2 = %+v", hv)
	}

	// On disk: policy_file and the history version file are written.
	pf, err := os.ReadFile(policyFileOf(t, env))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pf), "the-change") {
		t.Fatal("policy_file not updated on disk")
	}
	hf, err := os.ReadFile(filepath.Join(filepath.Dir(policyFileOf(t, env)), "policy-history", "000002.aja"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(hf), "the-change") {
		t.Fatal("history 000002.aja not written")
	}
	_ = gracie
}

// TestPolicyProposalStale: a proposal created at version 1 whose base_version
// is no longer current when its final approval is checked is rejected as
// 409 stale.
func TestPolicyProposalStale(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	// P1 (base v1) is applied → version 2.
	p1 := createProposal(t, env, h, cookie, "apply-one")
	code, out := approveProposal(t, env, h, cookie, p1)
	if code != 200 || out["state"] != "applied" {
		t.Fatalf("apply P1: %d %v", code, out)
	}

	// P2 (base v2) stays pending; P3 (base v2) is applied → version 3.
	p2 := createProposal(t, env, h, cookie, "pending-two")
	p3 := createProposal(t, env, h, cookie, "apply-three")
	code, out = approveProposal(t, env, h, cookie, p3)
	if code != 200 || out["state"] != "applied" {
		t.Fatalf("apply P3: %d %v", code, out)
	}

	// P2's base_version (2) is no longer current (3): final approval → 409 stale.
	code, out = approveProposal(t, env, h, cookie, p2)
	if code != 409 {
		t.Fatalf("P2 final approval: %d %v, want 409", code, out)
	}
	if out["error"] != "stale" {
		t.Fatalf("error = %v, want stale", out["error"])
	}
}

// TestPolicyProposalDeny: an eligible policy approver denies a proposal; it
// is no longer approvable (409 stale) and no longer listed.
func TestPolicyProposalDeny(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	id := createProposal(t, env, h, cookie, "to-be-denied")
	code, out := proposalDecision(t, env, h, cookie, id, "/deny", gracieKey(t, env))
	if code != 200 || out["state"] != "denied" {
		t.Fatalf("deny: %d %v", code, out)
	}

	// A denied proposal is stale: further approval → 409 stale.
	code, out = proposalDecision(t, env, h, cookie, id, "/approve", gracieKey(t, env))
	if code != 409 || out["error"] != "stale" {
		t.Fatalf("approve after deny: %d %v, want 409 stale", code, out)
	}

	// Not listed anymore.
	req := httptest.NewRequest("GET", "/api/policy/proposals", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var list []map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list) != 0 {
		t.Fatalf("proposals after deny = %v, want empty", list)
	}
}

// TestPolicyProposalOwnPasskey: the approver decides with their own passkey
// only. A session of person A (gracie) with a valid assertion from person B's
// (alice's) passkey is refused (403 not_your_passkey) and records nothing:
// no approval is recorded and the audit log holds no proposal_denied or
// proposal_approval_recorded event for the proposal.
func TestPolicyProposalOwnPasskey(t *testing.T) {
	t.Parallel()
	env, _, alice := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	gracie := gracieKey(t, env)
	cookie := gracieCookie(t, env, h)

	// gracie proposes a change.
	id := createProposal(t, env, h, cookie, "own-passkey")

	// gracie's session with alice's (valid) passkey: refused, and the same
	// for deny.
	for _, path := range []string{"/approve", "/deny"} {
		code, out := proposalDecision(t, env, h, cookie, id, path, alice)
		if code != 403 || out["error"] != "not_your_passkey" {
			t.Fatalf("proposal %s with another person's passkey: %d %v, want 403 not_your_passkey", path, code, out)
		}
	}

	// Nothing was recorded: the audit log holds no proposal decision event.
	for _, ev := range readAuditFile(t, env) {
		if ev.Event == "proposal_approval_recorded" || ev.Event == "proposal_denied" {
			t.Errorf("audit log holds %s after the refused decision", ev.Event)
		}
	}

	// gracie with their own passkey: the approval is recorded, and the
	// decider is gracie (the passkey owner).
	code, out := proposalDecision(t, env, h, cookie, id, "/approve", gracie)
	if code != 200 {
		t.Fatalf("approve by gracie: %d %v", code, out)
	}
}

// TestPendingRequestsCancelledOnPolicyChange: applying a policy proposal
// cancels every pending request (state cancelled, error policy_changed).
func TestPendingRequestsCancelledOnPolicyChange(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)

	// Apply a proposal → the pending request is cancelled.
	applyPolicyText(t, env, h, cookie, testPolicyTwoTeams()+testDenyWeb1Rule)

	st := env.get(t, h, id)
	if st["state"] != "cancelled" {
		t.Fatalf("state = %v, want cancelled", st["state"])
	}
	if st["error"] != "policy_changed" {
		t.Fatalf("error = %v, want policy_changed", st["error"])
	}
}

// TestProposalPageServed: the /access/proposal/{id} page renders for a
// policy approver and carries the proposal id in a meta
// tag (the proposal page with the diff and Approve/Deny).
func TestProposalPageServed(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)
	id := createProposal(t, env, h, cookie, "page-served")

	req := httptest.NewRequest("GET", "/access/proposal/"+id, nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /access/proposal/%s: %d", id, rec.Code)
	}
	body, _ := io.ReadAll(rec.Body)
	text := string(body)
	if !strings.Contains(text, `<meta name="aja-id" content="`+id+`">`) {
		t.Error("proposal page does not carry the proposal id in a meta tag")
	}
	if !strings.Contains(text, "aja-person") {
		t.Error("proposal page does not carry the person in a meta tag")
	}
}

// TestProposalPageRequiresSignIn: a signed-out GET of the proposal page
// redirects to /signin (like the other authed pages).
func TestProposalPageRequiresSignIn(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()

	req := httptest.NewRequest("GET", "/access/proposal/pol_abc", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("GET /access/proposal/pol_abc (signed out): %d, want 302", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, "/signin") {
		t.Fatalf("Location = %q, want /signin", loc)
	}
	if !strings.Contains(loc, "/access/proposal/pol_abc") {
		t.Errorf("Location %q does not carry the proposal path as the next", loc)
	}
}

// TestProposalListAlreadyApproved: the proposal list carries the viewer's
// already-approved flag after they sign it, and the proposal page stays
// reachable while pending ("You already approved").
func TestProposalListAlreadyApproved(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)
	id := createProposal(t, env, h, cookie, "already")

	// Before approval: gracie can approve and has not yet approved.
	req := httptest.NewRequest("GET", "/api/policy/proposals", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("list proposals: %d", rec.Code)
	}
	var list []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("expected 1 proposal, got %d", len(list))
	}
	if list[0]["can_approve"] != true {
		t.Errorf("can_approve = %v, want true", list[0]["can_approve"])
	}
	if list[0]["already_approved"] != false {
		t.Errorf("already_approved = %v, want false", list[0]["already_approved"])
	}

	// Approve it; the list now records the approval and the flag flips.
	code, _ := approveProposal(t, env, h, cookie, id)
	if code != 200 {
		t.Fatalf("approve: %d", code)
	}
	req2 := httptest.NewRequest("GET", "/api/policy/proposals", nil)
	req2.Header.Set("Cookie", "aja_session="+cookie)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("list proposals (after): %d", rec2.Code)
	}
	var list2 []map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &list2); err != nil {
		t.Fatal(err)
	}
	// The proposal is applied on the final approval, so it is no longer in
	// the pending list.
	if len(list2) != 0 {
		t.Errorf("expected no pending proposals after approval, got %d", len(list2))
	}
}

// TestPolicyCheckEmojiRoundTrip: an emoji-bearing description in the policy
// the page uses survives the server's /api/policy/check round trip
// (bug 2: the client showed the emoji corrupted as \xff\x98\x80, and the
// summary said everything was removed). The test loads the policy JSON the
// page uses (GET /api/policy), puts an emoji description on the ops group of
// that policy, and sends it to POST /api/policy/check the same way the page's
// Check button does: {"text": <canonical text>} (the page's editor holds the
// text, and the model is only sent when the model editor is dirty). The
// canonical text and the plain-English summary in the response must keep the
// emoji verbatim — no \xff bytes, no U+FFFD replacement, nothing "removed".
func TestPolicyCheckEmojiRoundTrip(t *testing.T) {
	t.Parallel()
	const emoji = "smile \U0001F600" // 😀 (UTF-8 F0 9F 98 80)
	env, _, _ := setupTwoPersonServer(t, strings.Replace(testPolicyTwoTeams(), "settings {", "roles {\n  owners = [\"gracie\"]\n}\n\nsettings {\n  two_person = false", 1))
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	// Load the policy JSON the page uses (GET /api/policy).
	req0 := httptest.NewRequest("GET", "/api/policy", nil)
	req0.Header.Set("Cookie", "aja_session="+cookie)
	rec0 := httptest.NewRecorder()
	h.ServeHTTP(rec0, req0)
	if rec0.Code != 200 {
		t.Fatalf("get policy: %d %s", rec0.Code, rec0.Body.String())
	}
	var pol struct {
		Model map[string]any `json:"model"`
	}
	if err := json.Unmarshal(rec0.Body.Bytes(), &pol); err != nil {
		t.Fatal(err)
	}
	if pol.Model == nil {
		t.Fatalf("no model in /api/policy: %s", rec0.Body.String())
	}

	// Put the emoji description on the ops team of the People text and
	// check it like the page's Check button does ({"text_name": "people",
	// "text": ...}).
	people, _ := getText(t, h, cookie, "people")
	text := strings.Replace(people, `team "ops" {`,
		`team "ops" {
  description = "`+emoji+`"`, 1)
	if text == people {
		t.Fatalf("no ops team in the People text:\n%s", people)
	}
	req := httptest.NewRequest("POST", "/api/policy/check", strings.NewReader(`{"text_name":"people","text":`+mustJSONString(t, text)+`}`))
	req.Header.Set("Cookie", "aja_session="+cookie)
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("check: %d %s", rec.Code, rec.Body.String())
	}
	var chk struct {
		OK      bool     `json:"ok"`
		Text    string   `json:"text"`
		Summary []string `json:"summary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &chk); err != nil {
		t.Fatal(err)
	}
	if !chk.OK {
		t.Fatalf("check failed: %s", rec.Body.String())
	}
	// The check response must not corrupt the emoji into the \xff\x98\x80
	// bytes (bug 2): a 0xff byte is invalid UTF-8 and never appears in a
	// valid emoji round trip, and U+FFFD means the emoji was replaced, not
	// preserved.
	if strings.Contains(chk.Text, "\xff") {
		t.Fatalf("check text contains a 0xff byte (emoji corrupted): %q", chk.Text)
	}
	if !strings.Contains(chk.Text, emoji) {
		t.Fatalf("check text lost the emoji: %q", chk.Text)
	}
	found := false
	for _, line := range chk.Summary {
		if strings.Contains(line, emoji) {
			found = true
		}
	}
	if !found {
		t.Fatalf("check summary lost the emoji: %q", chk.Summary)
	}
}

// TestStaleRuleNotDropped: a request with two requirements (two matching
// rules) is submitted. The second rule is removed from the policy file
// (without a proposal, so the version does not change). The approver of the
// first requirement approves; the request stays pending because the stored
// requirements still include the removed rule (fail closed).
func TestStaleRuleNotDropped(t *testing.T) {
	t.Parallel()
	env, gracie, alice := setupTwoPersonServer(t, testPolicyTwoRules())
	h := env.srv.Routes()

	// Submit a request matching both rules.
	code, out := createRequest(t, env, h, nil)
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	gb, hdr := getGrant(t, env, h, id)
	if hdr != "pending" {
		t.Fatalf("X-Aja-State = %q", hdr)
	}
	var g struct {
		Rules []string `json:"rules"`
	}
	if err := json.Unmarshal(gb, &g); err != nil {
		t.Fatal(err)
	}
	if len(g.Rules) != 2 {
		t.Fatalf("rules = %v, want 2 rules", g.Rules)
	}

	// Remove the second rule from the policy file. The in-memory policy
	// state is unchanged (version still 1), but the current policy no
	// longer has the extra-check rule.
	if err := os.WriteFile(env.rulesPath(), []byte(server.RulesTextForTest(testPolicyOneRule())), 0600); err != nil {
		t.Fatal(err)
	}

	// gracie (ops) approves: satisfies web-access only; still pending
	// because the stored requirements still include extra-check (security).
	a1 := buildAssertion(t, gracie, "cred-gracie-", gb)
	code, out = env.post(t, h, "POST", "/api/requests/"+id+"/approve", "", a1)
	if code != 200 {
		t.Fatalf("gracie approve: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("after gracie state = %v, want pending", out["state"])
	}
	// The requirements response should show extra-check with have=0.
	reqs, _ := out["requirements"].([]any)
	if len(reqs) != 2 {
		t.Fatalf("requirements = %v, want 2", reqs)
	}

	// alice (ops) approves: still pending (extra-check needs security).
	a2 := buildAssertion(t, alice, "cred-alice_-", gb)
	code, out = env.post(t, h, "POST", "/api/requests/"+id+"/approve", "", a2)
	if code != 200 {
		t.Fatalf("alice approve: %d %v", code, out)
	}
	if out["state"] != "pending" {
		t.Fatalf("after alice state = %v, want pending (extra-check unsatisfied)", out["state"])
	}
}
