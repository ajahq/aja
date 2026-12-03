package server_test

import (
	_ "embed"
	"regexp"
	"strings"
	"testing"
)

// agentsPageNode runs the real agents.js on the DOM (homeDom +
// uiteamsHelpers, as TestUITeamsAgentsTable does). The fake server answers
// /api/me with meJSON and /api/agents with listJSON, and records every URL
// fetched in __urls.
func agentsPageNode(t *testing.T, meJSON, listJSON, script string) {
	t.Helper()
	runNode(t, homeDom+uiteamsHelpers+`
for (const id of ["agents-list", "agents-error", "waiting-section", "waiting-owner-note", "waiting-empty", "waiting-list", "enrollments-error"]) {
  globalThis.__els[id] = mkEl("div");
}
globalThis.__els["waiting-owner-note"].hidden = true;
globalThis.aja = { el: (id) => globalThis.__els[id] || null };
globalThis.history = { replaceState() {} };
window.location.search = "";
window.location.pathname = "/agents";
window.location.hash = "";
document.querySelectorAll = () => [];
globalThis.__urls = [];
globalThis.fetch = (url) => {
  const u = String(url);
  __urls.push(u);
  const ok = (body) => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(body) });
  if (u === "/api/me") { return ok(`+meJSON+`); }
  if (u.indexOf("/api/agents?show=") === 0) { return ok(`+listJSON+`); }
  return ok([]);
};
`+harnessAgentsJS+`
__domReady();
await pause();
await pause();
`+script)
}

// TestAgentsListSaysWhyAnAgentIsInactive: an agent the server suspended for
// being unused says "Suspended automatically after N days without use", with
// N from the list answer; an agent a person suspended does not say that.
func TestAgentsListSaysWhyAnAgentIsInactive(t *testing.T) {
	t.Parallel()
	agentsPageNode(t, `{ is_owner: true }`, `{
  show: "inactive", inactive_days: 45,
  agents: [
    { name: "idle", display_name: "idle", source: "enrolled", inactive: true, cause: "inactivity", status: { state: "suspended", reason: "unused", by: "aja", at: 1700000000 } },
    { name: "paused", display_name: "paused", source: "enrolled", inactive: true, cause: "suspended", status: { state: "suspended", reason: "tidy up", by: "gracie", at: 1700000000 } },
  ],
}`, `
const trs = all(document.getElementById("agents-list")).filter((n) => n.tagName === "TBODY")[0].children;
const note = (i) => trs[i].children[0].textContent;
if (note(0).indexOf("Suspended automatically after 45 days without use") === -1) { throw new Error("idle: " + note(0)); }
if (note(1).indexOf("Suspended automatically") !== -1) { throw new Error("a person's suspension reads as automatic: " + note(1)); }
`)
}

// TestAgentsWaitingTabByRole: a member sees "An owner approves new agents."
// and no list, and the enrollments API is never called (it answers 403 to
// members); an owner's page fetches the enrollments and lists them.
func TestAgentsWaitingTabByRole(t *testing.T) {
	t.Parallel()
	agentsPageNode(t, `{ is_owner: false }`, `{ show: "active", agents: [] }`, `
if (__urls.indexOf("/api/agents/enrollments") !== -1) { throw new Error("a member's page called the enrollments API"); }
if (document.getElementById("waiting-owner-note").hidden) { throw new Error("the owner note is hidden from a member"); }
if (document.getElementById("waiting-section").hidden) { throw new Error("the Waiting to join section is hidden from a member"); }
if (document.getElementById("waiting-list").children.length !== 0) { throw new Error("a member sees a list"); }
`)
	agentsPageNode(t, `{ is_owner: true }`, `{ show: "active", agents: [] }`, `
if (__urls.indexOf("/api/agents/enrollments") === -1) { throw new Error("an owner's page did not fetch the enrollments"); }
`)
}

// TestAgentsPageCarriesTheOwnerNote: the served Agents page has the element
// agents.js shows for members, with the sentence in it.
func TestAgentsPageCarriesTheOwnerNote(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	page := settingsSignedInPage(t, env, env.srv.Routes(), "/agents")
	for _, want := range []string{`id="waiting-owner-note"`, "An owner approves new agents."} {
		if !strings.Contains(page, want) {
			t.Errorf("the Agents page lacks %q", want)
		}
	}
}

// agentPageNode runs the real agent.js (/agents/builder) on the shared node
// DOM (refreshDom). Any element id the page asks for exists (aja.el creates it,
// and finds elements the script itself created by id). The fake server
// answers /api/me with the given JSON, the agent with agentJSON, and records
// every POST/PUT in __calls and answers __reply (default 200 {}).
func agentPageNode(t *testing.T, meJSON, agentJSON, script string) {
	t.Helper()
	runNode(t, refreshDom+`
{
  const create = document.createElement;
  document.createElement = (n) => { const e = create(n); e.focus = () => {}; return e; };
}
globalThis.aja = {
  el: (id) => globalThis.__els[id] || globalThis.__all.find((e) => e.id === id) || (globalThis.__els[id] = document.createElement("div")),
  toastError: (e) => { throw e; },
  instChip: (inst) => {
    if (!inst) { return null; }
    const e = document.createElement("span");
    e.className = "inst-tag";
    e.textContent = " \u00b7 " + inst.slice(-4);
    return e;
  },
};
globalThis.meta = (k) => (k === "name" ? "builder" : k === "role" ? "owner" : k === "credential_ids" ? "[]" : "");
globalThis.fmtClock = (s) => String(s);
globalThis.__calls = [];
globalThis.__reply = { status: 200, body: {} };
globalThis.__me = `+meJSON+`;
globalThis.__agent = `+agentJSON+`;
globalThis.fetch = (url, opts) => {
  const u = String(url);
  const json = (b, status) => Promise.resolve({ ok: (status || 200) < 400, status: status || 200, json: () => Promise.resolve(JSON.parse(JSON.stringify(b))) });
  if (opts && opts.method && opts.method !== "GET") {
    __calls.push({ url: u, method: opts.method, body: opts.body ? JSON.parse(opts.body) : null });
    return json(__reply.body, __reply.status);
  }
  if (u === "/api/me") { return json(__me); }
  if (u === "/api/agents/builder") { return json(__agent); }
  return Promise.reject(new Error("unmocked url: " + u));
};
`+srcAgentJS+`
__domReady();
await wait();
const buttons = () => aja.el("agent-actions").querySelectorAll("button");
const button = (label) => buttons().find((b) => b.textContent === label);
const tap = (b) => { if (!b) { throw new Error("no button"); } b.listeners.click[0]({ currentTarget: b }); };
`+script)
}

const agentPageActive = `{ name: "builder", display_name: "", source: "enrolled", status: { state: "active" }, labels: [] }`
const agentPageAdmin = `{ can_manage_agents: true, can_approve_agents: false }`

// TestAgentPageRename: Rename opens an inline row with the current name,
// Save and Cancel; Save PUTs the new display name and then shows it with the
// result shown and the action buttons back; Cancel closes the row without a call.
func TestAgentPageRename(t *testing.T) {
	t.Parallel()
	agentPageNode(t, agentPageAdmin, agentPageActive, `
tap(button("Rename"));
const result = aja.el("agent-result");
const row = result.querySelectorAll("div").find((d) => d.id === "agent-rename-row");
if (!row) { throw new Error("no rename row in the result area"); }
const labels = row.querySelectorAll("button").map((b) => b.textContent).sort().join();
if (labels !== "Cancel,Save") { throw new Error("rename buttons: " + labels); }
const input = result.querySelectorAll("input")[0];
if (input.value !== "builder") { throw new Error("the input does not start from the current name: " + input.value); }
if (button("Suspend") && !button("Suspend").disabled) { throw new Error("other actions stay enabled during the rename"); }

// Cancel: no call, row gone, actions usable again.
row.querySelectorAll("button").find((b) => b.textContent === "Cancel").listeners.click[0]();
if (__calls.length !== 0) { throw new Error("Cancel called the server"); }
if (button("Suspend").disabled) { throw new Error("actions stay disabled after Cancel"); }

// Save.
tap(button("Rename"));
const input2 = aja.el("agent-result").querySelectorAll("input")[0];
input2.value = "  Build Bot ";
const save = aja.el("agent-result").querySelectorAll("button").find((b) => b.textContent === "Save");
save.listeners.click[0]();
await wait();
if (__calls.length !== 1 || __calls[0].method !== "PUT" || __calls[0].url !== "/api/agents/builder/display-name" || __calls[0].body.display_name !== "Build Bot") {
  throw new Error("rename call: " + JSON.stringify(__calls));
}
if (aja.el("agent-result").textContent.indexOf("Renamed to Build Bot.") === -1) { throw new Error("result: " + aja.el("agent-result").textContent); }
if (aja.el("agent-title").textContent !== "Build Bot") { throw new Error("title: " + aja.el("agent-title").textContent); }
if (button("Suspend").disabled) { throw new Error("actions stay disabled after a rename"); }
`)
}

// TestAgentPageSuspendSendsTheOptionalReason: Suspend asks "Suspend builder?"
// with an optional reason field; Yes POSTs the typed reason, or an empty
// body when none was typed, and a second tap while the request is in flight
// does not send a second request.
func TestAgentPageSuspendSendsTheOptionalReason(t *testing.T) {
	t.Parallel()
	agentPageNode(t, agentPageAdmin, agentPageActive, `
tap(button("Suspend"));
const reason = aja.el("agent-suspend-reason");
if (reason.placeholder !== "Reason (optional)") { throw new Error("no optional reason field"); }
if (__calls.length !== 0) { throw new Error("Suspend asked nothing before the call"); }
reason.value = " clean-up ";
const yes = aja.el("agent-confirm-yes");
tap(yes); tap(yes);
await wait();
if (__calls.length !== 1) { throw new Error("calls: " + JSON.stringify(__calls)); }
if (__calls[0].url !== "/api/agents/builder/suspend" || __calls[0].body.reason !== "clean-up") { throw new Error("call: " + JSON.stringify(__calls[0])); }
`)
	agentPageNode(t, agentPageAdmin, agentPageActive, `
// A reason longer than the server accepts is refused on the page, with no call.
tap(button("Suspend"));
aja.el("agent-suspend-reason").value = "x".repeat(201);
tap(aja.el("agent-confirm-yes"));
await wait();
if (__calls.length !== 0) { throw new Error("a too long reason was sent"); }
if (aja.el("agent-result").textContent.indexOf("at most 200 characters") === -1) { throw new Error("no explanation: " + aja.el("agent-result").textContent); }
`)
	agentPageNode(t, agentPageAdmin, agentPageActive, `
tap(button("Suspend"));
tap(aja.el("agent-confirm-yes"));
await wait();
if (__calls.length !== 1 || JSON.stringify(__calls[0].body) !== "{}") { throw new Error("no-reason call: " + JSON.stringify(__calls)); }
`)
}

// TestAgentPageActionsFollowTheViewersRights: the buttons come from what
// /api/me says the viewer may do, not from the role tag: an admin who may
// manage agents sees Suspend, Rename and Remove but not Resume; only a
// viewer who may approve agents gets Resume for a suspended agent; a viewer
// with neither sees no buttons.
func TestAgentPageActionsFollowTheViewersRights(t *testing.T) {
	t.Parallel()
	agentPageNode(t, agentPageAdmin, agentPageActive, `
const names = buttons().map((b) => b.textContent).join();
if (names !== "Suspend,Rename,Remove") { throw new Error("admin buttons: " + names); }
`)
	agentPageNode(t, `{ can_manage_agents: false, can_approve_agents: false }`, agentPageActive, `
if (buttons().length !== 0) { throw new Error("a viewer with no rights sees buttons: " + buttons().map((b) => b.textContent)); }
`)
	suspended := `{ name: "builder", source: "enrolled", status: { state: "suspended", by: "gracie" }, labels: [] }`
	agentPageNode(t, agentPageAdmin, suspended, `
if (button("Resume")) { throw new Error("Resume offered to a viewer who may not approve agents"); }
`)
	agentPageNode(t, `{ can_manage_agents: true, can_approve_agents: true }`, suspended, `
if (!button("Resume")) { throw new Error("Resume missing for a viewer who may approve agents"); }
`)
}

// TestAgentPageShowsTheIncarnationTag: the page title carries the chip of the
// agent's incarnation next to its name; an agent with no incarnation has none.
func TestAgentPageShowsTheIncarnationTag(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ inst, want string }{{"enrolled:enr_abcdef3f9k", "3f9k"}, {"", ""}} {
		agentPageNode(t, agentPageAdmin,
			`{ name: "builder", display_name: "", source: "enrolled", agent_inst: "`+c.inst+`", status: { state: "active" }, labels: [] }`, `
const title = aja.el("agent-title");
// The mock keeps the name in _text while a child is attached.
if (title._text !== "builder") { throw new Error("title: " + title._text); }
const want = `+"`"+c.want+"`"+`;
const chips = title.querySelectorAll(".inst-tag");
if (want === "") {
  if (chips.length !== 0) { throw new Error("unexpected tag: " + title.textContent); }
} else if (chips.length !== 1 || chips[0].textContent.indexOf(want) === -1) {
  throw new Error("tag missing: " + title.textContent);
}
`)
	}
}

// TestAgentPagesNoNativeDialogs: agent.js and agents.js use no native dialogs
// (confirm/prompt/alert): the in-page confirm steps replace them.
func TestAgentPagesNoNativeDialogs(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	for _, path := range []string{"/static/agent.js", "/static/agents.js"} {
		js := fetchStaticBody(t, h, path)
		if regexp.MustCompile(`(?m)^\s*(confirm|prompt|alert)\(`).MatchString(js) {
			t.Errorf("%s calls a native dialog", path)
		}
	}
}

// TestWaitingTabPointsToMakeYourselfOwner: with no roles block, the bootstrap
// person's Agents page carries the "no owner yet" note with a link to the
// Inbox card, and agents.js shows it in place of "An owner approves new
// agents."; once a roles block exists the note is not in the page.
func TestWaitingTabPointsToMakeYourselfOwner(t *testing.T) {
	env := setupServer(t)
	h := env.srv.Routes()
	page := settingsSignedInPage(t, env, h, "/agents")
	for _, want := range []string{
		`id="waiting-setup-note"`,
		`There is no owner yet. <a href="/">Make yourself the owner</a> to approve new agents.`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("no-owner Agents page lacks %q", want)
		}
	}

	// With an owner in the policy the note is not rendered.
	e := setupSite(t, nil)
	if code, _, raw := e.req(t, e.ownerC, "GET", "/agents", nil); code != 200 || strings.Contains(string(raw), "waiting-setup-note") {
		t.Errorf("Agents page with an owner: %d, setup note present: %v", code, strings.Contains(string(raw), "waiting-setup-note"))
	}
}
