package server_test

import (
	_ "embed"
	"testing"
)

// proposalPageHarness is the proposal page (/access/proposal/prop-1) on the
// shared node DOM (refreshDom): its elements, a fake server (P) that answers
// the policy, the pending list, the stored proposal bytes, the end state and
// the history, and the passkey ceremony. The test changes P between polls.
const proposalPageHarness = refreshDom + `
for (const id of ["proposal-chip", "approvals-who", "approvals-line", "actions",
                  "actions-spacer", "countdown-row", "countdown-deadline",
                  "proposal-id", "proposal-headline", "proposal-by",
                  "proposal-summary-line", "proposal-when", "proposal-diff",
                  "proposal-diffstat", "proposal-label-notes", "cannot-approve",
                  "proposal-text-line", "proposal-owner", "proposal-widenings",
                  "result", "approve", "deny"]) {
  globalThis.__els[id] = mkEl("div");
}
globalThis.aja = { el: (id) => globalThis.__els[id] || null };
globalThis.meta = (k) => (k === "id" ? "prop-1" : k === "credential_ids" ? "[]" : k === "person" ? "gracie" : "");
globalThis.signinNext = () => "/access/proposal/prop-1";

const P = {
  list: [{ id: "prop-1", approvals: [], need: 2, can_approve: true, already_approved: false }],
  signed: {},
  texts: { rules: "a\nb\n", people: "p\nq\n", targets: "t\n" },
  version: 3,
  fetched: [],
  state: { state: "applied" },
  stateStatus: 200,
  failList: false,
  posted: [],
  postResult: { ok: true, out: { state: "pending" } },
};
globalThis.P = P;
globalThis.__listFetches = 0;
globalThis.fetch = (url) => {
  const u = String(url);
  const json = (body, status) => Promise.resolve({
    ok: (status || 200) < 400, status: status || 200,
    json: () => Promise.resolve(body),
  });
  if (u.indexOf("/api/policy?text=") === 0) {
    const name = u.slice("/api/policy?text=".length);
    P.fetched.push(name);
    return json({ version: P.version, canonical: P.texts[name] });
  }
  if (u === "/api/policy/proposals") {
    globalThis.__listFetches++;
    return P.failList ? Promise.reject(new Error("down")) : json(JSON.parse(JSON.stringify(P.list)));
  }
  if (u === "/api/policy/proposals/prop-1/grant") {
    const bytes = new TextEncoder().encode(JSON.stringify(Object.assign({
      id: "prop-1", base_version: 3, text: "a\nc\n", proposed_by: "alice",
      summary: "change b to c", created_at: 1700000000, approval_expires_at: 4102444800,
    }, P.signed)));
    return Promise.resolve({ ok: true, status: 200, arrayBuffer: () => Promise.resolve(bytes.buffer) });
  }
  if (u === "/api/policy/proposals/prop-1") { return json(P.state, P.stateStatus); }
  if (u.indexOf("/api/policy/history") === 0) { return json([]); }
  return Promise.reject(new Error("unmocked url: " + u));
};
globalThis.getPasskey = () => Promise.resolve({ id: "cred-1_-" });
globalThis.denyChallenge = (d) => Promise.resolve(d.buffer);
globalThis.postAssertion = (path) => { P.posted.push(path); return Promise.resolve(P.postResult); };
`

func proposalPageNode(t *testing.T, script string) {
	t.Helper()
	runNode(t, proposalPageHarness+srcProposalJS+`
__domReady();
await wait();
const chip = () => document.getElementById("proposal-chip");
const who = () => document.getElementById("approvals-who").textContent;
const line = () => document.getElementById("approvals-line").textContent;
`+script)
}

// TestProposalPagePolls: while the proposal is pending the page re-reads the
// pending list every 3 s, only while the tab is visible; a failed poll makes
// the next one wait; when the proposal leaves the pending list the page
// shows how it ended and stops polling.
func TestProposalPagePolls(t *testing.T) {
	t.Parallel()
	proposalPageNode(t, `
if (__pollActive() !== 1) { throw new Error("the page does not poll every 3 s"); }
if (line() !== "0 of 2") { throw new Error("first load: " + line()); }
const poll = __poll();

// Hidden tab: no request.
document.visibilityState = "hidden";
let before = __listFetches;
poll(); await wait();
if (__listFetches !== before) { throw new Error("polled while the tab is hidden"); }

// Visible tab: the new approvals show.
document.visibilityState = "visible";
P.list[0].approvals = ["alice"];
poll(); await wait();
if (line() !== "1 of 2" || who() !== "Approved by alice") { throw new Error("poll did not render: " + line() + " / " + who()); }

// A failed poll keeps the page and the next tick is skipped, the one after polls.
P.failList = true;
poll(); await wait();
if (line() !== "1 of 2") { throw new Error("a failed poll changed the page"); }
P.failList = false;
before = __listFetches;
poll(); await wait();
if (__listFetches !== before) { throw new Error("the tick after a failure was not skipped"); }
poll(); await wait();
if (__listFetches !== before + 1) { throw new Error("polling did not resume"); }

// The proposal leaves the pending list: the page shows the end and stops.
P.list = [];
poll(); await wait();
if (chip().textContent !== "applied") { throw new Error("chip: " + chip().textContent); }
if (__pollActive() !== 0) { throw new Error("still polling after the proposal ended"); }
`)
}

// TestProposalPageAfterApprove: after a successful approve the page re-reads
// the proposal and shows its new state (still pending with the approvals, or
// applied), and it keeps polling until the proposal is terminal.
func TestProposalPageAfterApprove(t *testing.T) {
	t.Parallel()
	proposalPageNode(t, `
// The approval is recorded but a second one is needed: still pending.
P.list[0].approvals = ["gracie"];
P.list[0].already_approved = true;
__click("approve"); await wait();
if (P.posted[0] !== "/api/policy/proposals/prop-1/approve") { throw new Error("posted " + P.posted); }
if (chip().textContent !== "pending") { throw new Error("chip after approve: " + chip().textContent); }
if (line() !== "1 of 2" || who() !== "Approved by gracie") { throw new Error("progress: " + line() + " / " + who()); }
if (!document.getElementById("actions").hidden) { throw new Error("the decision bar is still shown"); }
if (__pollActive() !== 1) { throw new Error("stopped polling after the viewer decided"); }

// The second approver applies it: the next poll shows it ended and stops.
P.list = [];
__poll()(); await wait();
if (chip().textContent !== "applied") { throw new Error("chip at the end: " + chip().textContent); }
if (__pollActive() !== 0) { throw new Error("still polling after the proposal was applied"); }
`)
	proposalPageNode(t, `
// The approval applied the proposal: the server's answer and the empty list
// both say applied, the page does not stay on PENDING.
P.list = [];
P.postResult = { ok: true, out: { state: "applied" } };
__click("approve"); await wait();
if (chip().textContent !== "applied") { throw new Error("chip: " + chip().textContent); }
`)
}

// TestProposalPageShowsPlainPendingReasons: a proposal that waits for an
// owner, or that the viewer proposed under the two-person rule, says so in
// plain words instead of a code.
func TestProposalPageShowsPlainPendingReasons(t *testing.T) {
	t.Parallel()
	proposalPageNode(t, `
P.list[0].reason = "owner_approval_required";
__poll()(); await wait();
if (who() !== "Needs an owner's approval") { throw new Error("owner reason: " + who()); }
P.list[0].reason = "own_proposal";
__poll()(); await wait();
if (who() !== "You proposed this, so someone else must approve it.") { throw new Error("own reason: " + who()); }
`)
}

// TestProposalPageNotAvailableAfterRestart: open proposals are kept in memory
// only, so the server answers 404 for one that was open at a restart: the
// page says so instead of showing empty rows.
func TestProposalPageNotAvailableAfterRestart(t *testing.T) {
	t.Parallel()
	runNode(t, proposalPageHarness+`
P.list = [];
P.stateStatus = 404;
P.state = { error: "not_found" };
`+srcProposalJS+`
__domReady();
await wait();
const h = document.getElementById("proposal-headline").textContent;
if (h.indexOf("This proposal is not available") !== 0) { throw new Error("headline: " + h); }
if (document.getElementById("proposal-chip").textContent !== "closed") { throw new Error("chip"); }
`)
}

// TestProposalPageRoutesByTextName: the page reads the text in force of the
// text that the signed document names, shows which text changes and the model
// version it was checked against, lists why an owner must sign and what the
// patterns cover, and builds the diff from the signed bytes against that text.
func TestProposalPageRoutesByTextName(t *testing.T) {
	t.Parallel()
	runNode(t, proposalPageHarness+`
P.signed = { text_name: "people", text: "p\nr\n" };
P.list[0].text_name = "people";
P.list[0].owner_needed = true;
P.list[0].widenings = ["A change to the People text always needs an owner.", "Team \"ops\" gains the member \"bob\", and the team approves."];
P.list[0].meaning = ['Rule "ci" covers 2 agents now (a, b); it will also cover any agent that gets the label ci later.'];
`+srcProposalJS+`
__domReady();
await wait();
if (P.fetched.join(",") !== "people") { throw new Error("fetched " + P.fetched); }
const diff = document.getElementById("proposal-diff");
const text = JSON.stringify(diff.children.map((c) => c.children.map((x) => x.textContent)));
if (text.indexOf("q") < 0 || text.indexOf("r") < 0) { throw new Error("diff is not the people text against the signed text: " + text); }
if (document.getElementById("proposal-headline").textContent !== "alice proposes a change to the People text: change b to c") {
  throw new Error("headline: " + document.getElementById("proposal-headline").textContent);
}
if (document.getElementById("proposal-text-line").textContent !== "People text, checked against model v3") {
  throw new Error("text line: " + document.getElementById("proposal-text-line").textContent);
}
const w = document.getElementById("proposal-widenings").children.map((c) => c.textContent);
if (w.length !== 2 || w[0] !== "A change to the People text always needs an owner." || document.getElementById("proposal-owner").hidden) {
  throw new Error("widenings: " + JSON.stringify(w));
}
const m = document.getElementById("proposal-label-notes").children.map((c) => c.textContent);
if (m.length !== 1 || m[0].indexOf("covers 2 agents now") < 0 || m[0].indexOf("will also cover any agent that gets the label ci") < 0) {
  throw new Error("meaning: " + JSON.stringify(m));
}
`)
	// The list entry names another text than the signed bytes: the text the
	// bytes name is the one that is read again, and the diff uses it.
	runNode(t, proposalPageHarness+`
P.signed = { text_name: "targets", text: "t\nu\n" };
P.list[0].text_name = "rules";
`+srcProposalJS+`
__domReady();
await wait();
if (P.fetched.join(",") !== "rules,targets") { throw new Error("fetched " + P.fetched); }
if (document.getElementById("proposal-text-line").textContent !== "Targets text, checked against model v3") { throw new Error("text line"); }
`)
}

// TestProposalPageSaysTheModelMovedOn: a proposal that was checked against an
// older model is void. The page says so in plain words, from the signed
// version and the version in force, and shows the server's message when the
// approval is refused.
func TestProposalPageSaysTheModelMovedOn(t *testing.T) {
	t.Parallel()
	proposalPageNode(t, `
// Loaded with the model at v3 and the proposal checked against v3: no message.
if (document.getElementById("result").textContent !== "") { throw new Error("a message on a current proposal"); }
`)
	runNode(t, proposalPageHarness+`
P.version = 5;
`+srcProposalJS+`
__domReady();
await wait();
const r = document.getElementById("result");
if (r.hidden || r.textContent !== "This proposal was checked against model v3. The model is now v5. Propose the change again.") {
  throw new Error("void message: " + r.textContent);
}
`)
	proposalPageNode(t, `
P.postResult = { ok: false, error: "stale", out: { error: "stale", state: "superseded", message: "This proposal was checked against model v3. The model is now v4. Propose the change again." } };
__click("approve"); await wait();
const r = document.getElementById("result");
if (r.textContent !== "This proposal was checked against model v3. The model is now v4. Propose the change again.") { throw new Error("server message: " + r.textContent); }
`)
}
