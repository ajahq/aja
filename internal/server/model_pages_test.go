package server_test

import (
	_ "embed"
	"net/http/httptest"
	"strings"
	"testing"
)

// modelPageHarness is the People page or the Targets page on the shared node
// DOM (refreshDom): its elements and a fake server (S) that answers the text in
// force, the check, the proposals and records what the page posts.
func modelPageHarness(textName string) string {
	return refreshDom + `
for (const id of ["teams-list", "teams-error", "targets-list", "targets-error", "edit-text",
                  "edit-errors", "review", "review-version", "review-owner", "review-widenings",
                  "review-meaning-wrap", "review-meaning", "review-diff", "propose-summary",
                  "propose-btn", "propose-result", "check-btn", "edit-review-btn",
                  "show-technical-details", "proposals-list", "proposals-error",
                  "add-ssh-host",
                  "sshf-name", "sshf-name-error", "sshf-address", "sshf-address-error",
                  "sshf-port", "sshf-port-error", "sshf-key", "sshf-key-error",
                  "sshf-logins", "sshf-logins-error", "sshf-add", "sshf-cancel"]) {
  globalThis.__els[id] = mkEl("div");
}
// The form card starts closed. The page reads and writes the hidden flag of
// the card; the test sees the same values, so the harness keeps the flag in
// an own field of the card, not in the shared data property of the mock.
globalThis.__els["ssh-host-form"] = mkEl("div");
globalThis.__els["ssh-host-form"].hidden = true;
globalThis.__els["sshf-port"].value = "22";
globalThis.__els["sshf-address"].placeholder = "192.0.2.10";
globalThis.__els["sshf-port"].type = "number";
globalThis.__els["propose-summary"].focus = function () {};
const root = mkEl("div");
root.attrs["data-text-name"] = "` + textName + `";
globalThis.__els["model-page"] = root;
globalThis.aja = { el: (id) => globalThis.__els[id] || null };
globalThis.window.ajaHistoryText = "";

const S = {
  version: 7,
  canonical: "",
  model: {},
  check: { ok: true, errors: [], text: "T\n", widenings: [], meaning: [], diff: [{ op: "=", text: "a" }, { op: "+", text: "b" }] },
  checkStatus: 200,
  proposals: [],
  posted: [],
  created: { status: 201, body: { id: "pol_x" } },
};
globalThis.S = S;
globalThis.fetch = (url, opts) => {
  const u = String(url);
  const json = (body, status) => Promise.resolve({
    ok: (status || 200) < 400, status: status || 200,
    json: () => Promise.resolve(body),
  });
  if (opts && opts.method === "POST") {
    S.posted.push({ url: u, body: JSON.parse(opts.body) });
    if (u === "/api/policy/check") { return json(S.check, S.checkStatus); }
    if (u === "/api/policy/proposals") { return json(S.created.body, S.created.status); }
  }
  if (u === "/api/policy?text=` + textName + `") {
    return json({ version: S.version, canonical: S.canonical, text: S.canonical, model: S.model });
  }
  if (u === "/api/policy/proposals") { return json(S.proposals); }
  if (u.indexOf("/api/targets/k8s/") === 0 && u.slice(-16) === "/operator-values") {
    S.fetched = (S.fetched || []).concat([u]);
    const r = S.operatorValues || { status: 200, text: "" };
    return Promise.resolve({ ok: r.status < 400, status: r.status, text: () => Promise.resolve(r.text) });
  }
  return Promise.reject(new Error("unmocked url: " + u));
};
`
}

// modelPageSource is the page script the harness runs: the real util.js
// before modelpage.js, as the page loads it (the harness's bare aja stub
// is replaced on load).
func modelPageSource() string {
	return srcUtilJS + "\n" + srcModelPageJS
}

func modelPageNode(t *testing.T, textName, script string) {
	t.Helper()
	runNode(t, modelPageHarness(textName)+"\n"+modelPageSource()+`
__domReady();
await wait();
`+script)
}

// TestPeoplePageShowsTeamsOwnersAndGovernance: the People page shows the
// teams, the owners and who approves a change to each text, and tells the
// History list that it shows the People text.
func TestPeoplePageShowsTeamsOwnersAndGovernance(t *testing.T) {
	t.Parallel()
	runNode(t, modelPageHarness("people")+"\n"+modelPageSource()+`
S.canonical = "roles {}\n";
S.model = {
  roles: { owners: ["gracie"], admins: ["alice"] },
  teams: [{ name: "ops", description: "Operators", members: ["gracie", "alice"], agents: [] }],
  governance: { rules_approvers: ["ops"], rules_approvals: 1, targets_approvers: ["ops"], targets_approvals: 2, people_approvers: ["ops"], people_approvals: 1 },
};
`+`__domReady();
await wait();
const list = globalThis.__els["teams-list"];
const text = list.textContent;
for (const want of ["ops", "Operators", "gracie, alice", "Owners: gracie.", "Admins: alice.",
    "A change to the Targets text needs 2 approvals from ops.",
    "A change to the People text needs 1 approval from ops. It also needs an owner."]) {
  if (text.indexOf(want) < 0) { throw new Error("missing " + JSON.stringify(want) + " in " + text); }
}
if (globalThis.window.ajaHistoryText !== "people") { throw new Error("history text: " + window.ajaHistoryText); }
if (globalThis.__els["edit-text"].value !== "roles {}\n") { throw new Error("the editor does not hold the text in force"); }
`)
}

// TestTargetsPageShowsHostsClustersAccounts: the Targets page lists what aja
// may reach.
func TestTargetsPageShowsHostsClustersAccounts(t *testing.T) {
	t.Parallel()
	runNode(t, modelPageHarness("targets")+"\n"+modelPageSource()+`
S.model = {
  ssh_hosts: [{ name: "web1", address: "10.0.0.5:22", logins: ["deploy"] }],
  clusters: [{ name: "prod", api: "https://10.0.0.1:6443", mode: "operator", namespaces: [{ name: "apps" }] }],
  aws_accounts: [{ name: "sandbox", id: "123456789012", roles: [{ name: "reader" }] }],
  limits: { ssh_max_ttl: 7200, k8s_max_ttl: 1800 },
};
`+`__domReady();
await wait();
const text = globalThis.__els["targets-list"].textContent;
for (const want of ["web1", "10.0.0.5:22", "deploy", "prod", "operator", "apps", "sandbox", "123456789012", "reader",
    "TTL limits: ssh 2 h, Kubernetes 30 min."]) {
  if (text.indexOf(want) < 0) { throw new Error("missing " + JSON.stringify(want) + " in " + text); }
}
if (globalThis.window.ajaHistoryText !== "targets") { throw new Error("history text"); }
`)
}

// TestTargetsPageShowsOperatorTrustValues: an operator-mode cluster has a panel
// with the YAML of its trust values and a Copy button; a direct-mode cluster
// has none; a refused read says so and leaves the button off.
func TestTargetsPageShowsOperatorTrustValues(t *testing.T) {
	t.Parallel()
	runNode(t, modelPageHarness("targets")+"\n"+modelPageSource()+`
S.model = {
  clusters: [
    { name: "prod", api: "https://10.0.0.1:6443", mode: "operator", namespaces: [] },
    { name: "lab", api: "https://10.0.0.2:6443", mode: "direct", namespaces: [] },
  ],
};
S.operatorValues = { status: 200, text: "trust:\n  cluster: \"prod\"\n" };
let copied = null;
Object.defineProperty(globalThis, "navigator", { configurable: true, value: { clipboard: { writeText: (t) => { copied = t; return Promise.resolve(); } } } });
`+`__domReady();
await wait();
if (JSON.stringify(S.fetched) !== JSON.stringify(["/api/targets/k8s/prod/operator-values"])) { throw new Error("fetched " + JSON.stringify(S.fetched)); }
const list = globalThis.__els["targets-list"];
const text = list.textContent;
for (const want of ["Operator trust values: prod", "trust:\n  cluster: \"prod\"\n", "Copy"]) {
  if (text.indexOf(want) < 0) { throw new Error("missing " + JSON.stringify(want) + " in " + text); }
}
if (text.indexOf("Operator trust values: lab") >= 0) { throw new Error("a direct-mode cluster has a panel"); }
const btn = list.querySelectorAll("button")[0];
if (!btn || btn.disabled) { throw new Error("the Copy button is not ready"); }
btn.listeners.click[0]();
await wait();
if (copied !== "trust:\n  cluster: \"prod\"\n") { throw new Error("copied " + JSON.stringify(copied)); }
`)
	runNode(t, modelPageHarness("targets")+"\n"+modelPageSource()+`
S.model = { clusters: [{ name: "prod", api: "https://10.0.0.1:6443", mode: "operator", namespaces: [] }] };
S.operatorValues = { status: 403, text: "" };
`+`__domReady();
await wait();
const list = globalThis.__els["targets-list"];
if (list.textContent.indexOf("could not be read") < 0) { throw new Error("no message: " + list.textContent); }
const btn = list.querySelectorAll("button")[0];
if (!btn || !btn.disabled) { throw new Error("the Copy button works without text"); }
`)
}

// modelPageJumpSpy spies the textarea's focus and setSelectionRange, so the
// tests can read where a click on an error position moved the cursor.
const modelPageJumpSpy = `
globalThis.__els["edit-text"].focus = function () { this.focusCalled = true; };
globalThis.__els["edit-text"].setSelectionRange = function (a, b) { this.selStart = a; this.selEnd = b; };
`

// TestModelPageCheckShowsTextLineColCodeAndMessage: a compile error names the
// text, the line, the column, the code and the message.
func TestModelPageCheckShowsTextLineColCodeAndMessage(t *testing.T) {
	t.Parallel()
	modelPageNode(t, "targets", modelPageJumpSpy+`
globalThis.__els["edit-text"].value = "x";
S.check = { ok: false, errors: [{ text: "targets", line: 3, col: 5, code: "unknown_item", message: "unknown block foo" },
                               { text: "rules", line: 0, col: 0, code: "exceeds_connector", message: "host web9 is not configured" },
                               { text: "people", line: 1, col: 2, code: "unknown_item", message: "unknown block bar" }] };
__click("check-btn"); await wait();
const p = S.posted[0];
if (p.url !== "/api/policy/check" || p.body.text_name !== "targets" || p.body.text !== "x") { throw new Error("posted " + JSON.stringify(p)); }
const box = globalThis.__els["edit-errors"];
// The count line, then the first error only: the other two stay hidden
// behind "Show all 3".
const count = box.children.find((c) => c.className === "err-count");
if (!count || count.textContent !== "3 errors. The first:") { throw new Error("count: " + (count && count.textContent)); }
const first = box.children.find((c) => c.className === "err-line");
if (!first) { throw new Error("no first error line"); }
if (first.textContent.indexOf("targets:3:5") < 0 || first.textContent.indexOf("unknown block foo") < 0 || first.textContent.indexOf("(unknown_item)") < 0) { throw new Error("first error: " + first.textContent); }
// The other two errors are not visible: they are in the hidden rest.
const rest = box.children.find((c) => c.className === "err-rest");
if (!rest || !rest.hidden) { throw new Error("the rest is missing or visible"); }
if (rest.textContent.indexOf("host web9 is not configured") < 0 || rest.textContent.indexOf("unknown block bar") < 0) {
  throw new Error("the rest: " + rest.textContent);
}
if (box.textContent.replace(rest.textContent, "").indexOf("host web9 is not configured") >= 0) { throw new Error("the other errors are shown: " + box.textContent); }
// The position of the first error still jumps to the text.
const pos = first.children.find((c) => c.className === "err-pos mono");
if (!pos) { throw new Error("no clickable position"); }
pos.listeners.click[0]();
await wait();
if (globalThis.__els["edit-text"].focusCalled !== true) { throw new Error("jump did not focus the editor"); }
if (box.hidden) { throw new Error("errors hidden"); }
`)
}

// TestModelPageReviewListsWhyAnOwnerMustSignAndProposes: Review shows the
// model version, each widening in plain words, what the patterns cover and the
// diff; Propose sends the text name, the checked text and the base version,
// and opens the proposal page.
func TestModelPageReviewListsWhyAnOwnerMustSignAndProposes(t *testing.T) {
	t.Parallel()
	modelPageNode(t, "people", `
globalThis.__els["edit-text"].value = "x";
S.check = { ok: true, errors: [], text: "CANON\n", owner_needed: true,
  widenings: ["A change to the People text always needs an owner.", "The owner list changes: it adds \"bob\"."],
  meaning: ["Rule \"ci\" covers 2 agents now (a, b); it will also cover any agent that gets the label ci later."],
  diff: [{ op: "=", text: "a" }, { op: "+", text: "b" }] };
__click("edit-review-btn"); await wait();
if (globalThis.__els["review"].hidden) { throw new Error("review hidden"); }
if (globalThis.__els["review-version"].textContent !== "v7") { throw new Error("version " + globalThis.__els["review-version"].textContent); }
const w = globalThis.__els["review-widenings"].children.map((c) => c.textContent);
if (w.length !== 2 || w[1] !== 'The owner list changes: it adds "bob".') { throw new Error("widenings " + JSON.stringify(w)); }
if (globalThis.__els["review-owner"].hidden) { throw new Error("owner block hidden"); }
const m = globalThis.__els["review-meaning"].children.map((c) => c.textContent);
if (m.length !== 1 || m[0].indexOf("will also cover any agent that gets the label ci later") < 0) { throw new Error("meaning " + JSON.stringify(m)); }
if (globalThis.__els["review-diff"].children.length !== 2) { throw new Error("diff"); }

// A proposal needs a summary.
__click("propose-btn"); await wait();
if (S.posted.filter((p) => p.url === "/api/policy/proposals").length !== 0) { throw new Error("proposed without a summary"); }
globalThis.__els["propose-summary"].value = "Add bob as an owner";
__click("propose-btn"); await wait();
const q = S.posted.filter((p) => p.url === "/api/policy/proposals")[0];
if (!q || q.body.text_name !== "people" || q.body.text !== "CANON\n" || q.body.base_version !== 7 || q.body.summary !== "Add bob as an owner") {
  throw new Error("proposal body " + JSON.stringify(q));
}
if (window.location.href !== "/access/proposal/pol_x") { throw new Error("href " + window.location.href); }
`)
	// With nothing to list, the owner block and the meaning block stay hidden.
	modelPageNode(t, "targets", `
globalThis.__els["edit-text"].value = "x";
__click("edit-review-btn"); await wait();
if (!globalThis.__els["review-owner"].hidden || !globalThis.__els["review-meaning-wrap"].hidden) { throw new Error("empty blocks are shown"); }
`)
}

// TestModelPageProposalErrorsAndPendingList: a refused proposal shows its
// errors; the Changes tab lists only the pending proposals of this text.
func TestModelPageProposalErrorsAndPendingList(t *testing.T) {
	t.Parallel()
	runNode(t, modelPageHarness("targets")+"\n"+modelPageSource()+`
S.proposals = [
  { id: "p1", text_name: "targets", proposed_by: "alice", summary: "Add web2", approvals: [], need: 1, owner_needed: true, base_version: 7 },
  { id: "p2", text_name: "people", proposed_by: "bob", summary: "Add a team", approvals: [], need: 1, base_version: 7 },
];
`+`__domReady();
await wait();
const list = globalThis.__els["proposals-list"];
const text = list.textContent;
if (text.indexOf("Add web2") < 0 || text.indexOf("Add a team") >= 0) { throw new Error("list: " + text); }
if (text.indexOf("Needs an owner's approval") < 0 || text.indexOf("checked against model v7") < 0) { throw new Error("card: " + text); }
globalThis.__els["edit-text"].value = "x";
S.check = { ok: true, errors: [], text: "C\n", widenings: [], meaning: [], diff: [] };
S.created = { status: 400, body: { errors: [{ text: "targets", line: 2, col: 1, code: "exceeds_connector", message: "bad" }] } };
__click("edit-review-btn"); await wait();
globalThis.__els["propose-summary"].value = "s";
__click("propose-btn"); await wait();
const r = globalThis.__els["propose-result"].textContent;
const resBox = globalThis.__els["propose-result"];
const resLine = resBox.children.find((c) => c.className === "err-line");
if (!resLine || resLine.textContent.indexOf("targets:2:1") < 0 || resLine.textContent.indexOf("bad") < 0) { throw new Error("result: " + resBox.textContent); }
if (resBox.children.find((c) => c.className === "err-count")) { throw new Error("one error shows a count line"); }
if (resBox.children.find((c) => c.tagName === "BUTTON")) { throw new Error("one error shows a button"); }
if (strings(window.location.href)) { throw new Error("navigated"); }
function strings(h) { return h.indexOf("/access/proposal/") === 0; }
`)
}

// modelPagesPolicy: gracie (owner) and alice approve; bob is a member who
// approves nothing.
const modelPagesPolicy = `group "ops" {
  members = ["gracie", "alice"]
}

group "readers" {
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
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// sshfGoodFields fills the add-host form with a valid host.
const sshfGoodFields = `
globalThis.__els["sshf-name"].value = "host-a";
globalThis.__els["sshf-address"].value = "192.0.2.240";
globalThis.__els["sshf-port"].value = "22";
globalThis.__els["sshf-key"].value = "host-a ssh-ed25519 AAAAC3Nz";
globalThis.__els["sshf-logins"].value = "agentic, root, agentic";
`

// to a signed-in person; the editor tab is there for an approver of the text
// only; the old /teams link goes to /people and keeps its query.
func TestPeopleAndTargetsPages(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, modelPagesPolicy, "")
	h := e.env.srv.Routes()

	for _, path := range []string{"/people", "/targets"} {
		req := httptest.NewRequest("GET", path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 302 || !strings.HasPrefix(rec.Header().Get("Location"), "/signin?next="+path) {
			t.Errorf("signed out GET %s: %d %q, want the sign-in page", path, rec.Code, rec.Header().Get("Location"))
		}
	}
	req := httptest.NewRequest("GET", "/teams?x=1", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 302 || rec.Header().Get("Location") != "/people?x=1" {
		t.Errorf("GET /teams: %d %q, want a redirect to /people?x=1", rec.Code, rec.Header().Get("Location"))
	}

	cases := []struct {
		path, person string
		editor       bool
		want         []string
		form         bool
	}{
		{"/people", "gracie", true, []string{`<h1>People</h1>`, `data-text-name="people"`, `id="tabbtn-teams"`, `id="tabbtn-edit"`, `id="tabbtn-changes"`, `id="edit-text"`, `/static/modelpage.js`, `/static/people.js`},
			false},
		{"/people", "bob", false, []string{`<h1>People</h1>`, `id="tabbtn-teams"`, `id="tabbtn-changes"`}, false},
		{"/targets", "alice", true, []string{`<h1>Targets</h1>`, `data-text-name="targets"`, `id="tabbtn-targets"`, `id="tabbtn-edit"`, `id="edit-text"`, `/static/modelpage.js`,
			`<button type="button" class="secondary" id="add-ssh-host">+ Add SSH host</button>`, `id="ssh-host-form"`,
			`id="sshf-name"`, `id="sshf-address"`, `id="sshf-port"`, `id="sshf-key"`, `id="sshf-logins"`, `id="sshf-add"`, `id="sshf-cancel"`},
			true},
		{"/targets", "bob", false, []string{`<h1>Targets</h1>`, `id="tabbtn-changes"`}, false},
	}
	for _, c := range cases {
		code, body := rolesGetPage(t, h, c.path, e.cookie(t, h, c.person))
		if code != 200 {
			t.Errorf("%s GET %s: %d", c.person, c.path, code)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(body, w) {
				t.Errorf("%s GET %s: the page has no %s", c.person, c.path, w)
			}
		}
		if got := strings.Contains(body, `id="edit-text"`); got != c.editor {
			t.Errorf("%s GET %s: editor shown = %v, want %v", c.person, c.path, got, c.editor)
		}
		// The add-host form belongs to the Targets editor only: the People page
		// shows no part of it.
		if got := strings.Contains(body, `add-ssh-host`); got != c.form {
			t.Errorf("%s GET %s: add-host form shown = %v, want %v", c.person, c.path, got, c.form)
		}
		// The menu names the two pages and carries their counts.
		for _, w := range []string{`href="/people"`, `href="/targets"`, `data-attention="people"`, `data-attention="targets"`} {
			if !strings.Contains(body, w) {
				t.Errorf("%s GET %s: the menu has no %s", c.person, c.path, w)
			}
		}
		if strings.Contains(body, `href="/teams"`) {
			t.Errorf("%s GET %s: the menu still links to /teams", c.person, c.path)
		}
	}
}

// modelpage.js exposes sshHostBlock on the window for the test; the scripts
// below only wait for the page to set up before reading it.
const sshHostHarness = `
`

// TestSshHostBlockWritesTheExactBlock: the valid fields of the form become
// the ssh_host block of the Targets text, word for word.
func TestSshHostBlockWritesTheExactBlock(t *testing.T) {
	t.Parallel()
	modelPageNode(t, "targets", `
`+sshHostHarness+`
__domReady();
await wait();
const out = window.ajaSshHostBlock({
  name: "host-a",
  address: "192.0.2.240",
  port: "22",
  key: "host-a ssh-ed25519 AAAAC3Nz",
  logins: "agentic, root, agentic",
});
const want = 'ssh_host "host-a" {\n  address   = "192.0.2.240:22"\n  host_keys = ["ssh-ed25519 AAAAC3Nz"]\n  logins    = ["agentic", "root"]\n}';
if (!out.ok || out.text !== want) {
  throw new Error("block: " + JSON.stringify(out));
}
`)
}

// TestSshHostBlockValidationMessages: every validation message is returned
// for its case, with its field.
func TestSshHostBlockValidationMessages(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, broken, field, message string
	}{
		{"name missing", `{ name: "" }`, "name", "Name is required."},
		{"name bad chars", `{ name: "bad name" }`, "name", "Name may only use letters, digits, dot, underscore and hyphen."},
		{"name already in the text", `{ name: "web1" }`, "name", "There is already a host called web1."},
		{"address missing", `{ address: "" }`, "address", "Address is required."},
		{"address with a port", `{ address: "192.0.2.240:22" }`, "address", "Put the port in the Port field."},
		{"port not a number", `{ port: "22a" }`, "port", "Port must be a number from 1 to 65535."},
		{"port out of range", `{ port: "65536" }`, "port", "Port must be a number from 1 to 65535."},
		{"no host key", `{ key: "# a comment" }`, "key", "Paste at least one host key."},
		{"host key not a key", `{ key: "not a key" }`, "key", "This does not look like a host key: not a key"},
		{"no logins", `{ logins: "" }`, "logins", "Add at least one login."},
		{"login not a name", `{ logins: "dep/loy" }`, "logins", "Not a valid login: dep/loy"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			modelPageNode(t, "targets", `
`+sshHostHarness+`
__domReady();
await wait();
if (`+c.broken+`.name === "web1") {
  globalThis.__els["edit-text"].value = 'ssh_host "web1" {\n  address   = "10.0.0.5:22"\n  host_keys = ["ssh-ed25519 K"]\n  logins    = ["deploy"]\n}\n';
}
const out = window.ajaSshHostBlock({
  name: "host-a",
  address: "192.0.2.240",
  port: "22",
  key: "host-a ssh-ed25519 AAAAC3Nz",
  logins: "agentic",
  ...`+c.broken+`
});
if (out.ok) { throw new Error("expected errors: " + JSON.stringify(out)); }
const mine = out.errors.filter((e) => e.field === "`+c.field+`");
if (mine.length === 0 || mine[0].message !== "`+c.message+`") {
  throw new Error("no " + JSON.stringify("`+c.field+`") + " error: " + JSON.stringify(out.errors));
}
`)
		})
	}
}

// TestSshHostBlockAcceptsBothKeyLineForms: a two-field line is kept as is; a
// three-field ssh-keyscan line loses its host.
func TestSshHostBlockAcceptsBothKeyLineForms(t *testing.T) {
	t.Parallel()
	modelPageNode(t, "targets", `
`+sshHostHarness+`
__domReady();
await wait();
const two = window.ajaSshHostBlock({ name: "n0", address: "10.0.0.1", port: "22",
  key: "ssh-ed25519 AAAA", logins: "a" });
if (!two.ok || two.text.indexOf('host_keys = ["ssh-ed25519 AAAA"]') < 0) {
  throw new Error("two fields: " + JSON.stringify(two));
}
const three = window.ajaSshHostBlock({ name: "n1", address: "10.0.0.1", port: "22",
  key: "10.0.0.1 ssh-ed25519 BBBB", logins: "a" });
if (!three.ok || three.text.indexOf('host_keys = ["ssh-ed25519 BBBB"]') < 0) {
  throw new Error("three fields: " + JSON.stringify(three));
}
`)
}

// TestSshHostFormAddToText: "Add to text" appends the block after a blank
// line, runs the same Check as the Check button, and closes and clears the
// form; with invalid fields it shows the errors under the fields and
// changes the text not at all.
func TestSshHostFormAddToText(t *testing.T) {
	t.Parallel()
	modelPageNode(t, "targets", `S.canonical = 'ssh_host "web1" {\n  address   = "10.0.0.5:22"\n  host_keys = ["ssh-ed25519 K"]\n  logins    = ["deploy"]\n}\n';
`+sshfGoodFields+`
__domReady();
await wait();
if (globalThis.__els["ssh-host-form"].hidden !== true) { throw new Error("the form is not closed"); }
__click("add-ssh-host"); await wait();
if (globalThis.__els["ssh-host-form"].hidden !== false) { throw new Error("the form did not open, state=" + JSON.stringify(window.ajaSshFormState) + " adds=" + window.__adds); }
window.__adds = (globalThis.__els["sshf-add"].listeners.click || []).length;
__click("sshf-add"); await wait();
const want = globalThis.__els["edit-text"].value;
const block = 'ssh_host "host-a" {\n  address   = "192.0.2.240:22"\n  host_keys = ["ssh-ed25519 AAAAC3Nz"]\n  logins    = ["agentic", "root"]\n}';
if (!want.endsWith("\n\n" + block)) { throw new Error("the block is not appended after a blank line: " + JSON.stringify(want)); }
// The form is closed and cleared, the port back at 22.
if (globalThis.__els["ssh-host-form"].hidden !== true) { throw new Error("the form is still open"); }
if (globalThis.__els["sshf-name"].value !== "" || globalThis.__els["sshf-key"].value !== "" ||
    globalThis.__els["sshf-logins"].value !== "" || globalThis.__els["sshf-port"].value !== "22") {
  throw new Error("the form is not cleared");
}
// The same Check as the Check button ran: it posts the new text.
const checks = S.posted.filter((p) => p.url === "/api/policy/check");
if (checks.length !== 1 || checks[0].body.text !== want) {
  throw new Error("the check did not run on the new text: " + JSON.stringify(checks));
}
if (globalThis.__els["edit-errors"].hidden || globalThis.__els["edit-errors"].textContent.indexOf("OK") < 0) {
  throw new Error("the check result is not shown: " + globalThis.__els["edit-errors"].textContent);
}
// Cancel closes and clears the form again.
globalThis.__els["sshf-name"].value = "x";
__click("add-ssh-host"); await wait();
__click("sshf-cancel"); await wait();
if (globalThis.__els["ssh-host-form"].hidden !== true || globalThis.__els["sshf-name"].value !== "") {
  throw new Error("cancel did not close and clear the form");
}
`)
}

// TestSshHostFormInvalidFieldsChangeNothing: the invalid form shows each
// message under its field and leaves the text alone.
func TestSshHostFormInvalidFieldsChangeNothing(t *testing.T) {
	t.Parallel()
	modelPageNode(t, "targets", `S.canonical = "x\n";
`+sshHostHarness+`
__domReady();
await wait();
globalThis.__els["sshf-name"].value = "nuc 0";
globalThis.__els["sshf-port"].value = "70000";
globalThis.__els["sshf-key"].value = "";
globalThis.__els["sshf-logins"].value = "";
__click("add-ssh-host"); await wait();
__click("sshf-add"); await wait();
if (globalThis.__els["edit-text"].value !== "x\n") {
  throw new Error("the text changed: " + JSON.stringify(globalThis.__els["edit-text"].value));
}
if (globalThis.__els["ssh-host-form"].hidden !== false) { throw new Error("the form closed with errors"); }
if (globalThis.__els["sshf-name-error"].textContent !== "Name may only use letters, digits, dot, underscore and hyphen.") {
  throw new Error("name error: " + globalThis.__els["sshf-name-error"].textContent);
}
if (globalThis.__els["sshf-port-error"].textContent !== "Port must be a number from 1 to 65535.") {
  throw new Error("port error: " + globalThis.__els["sshf-port-error"].textContent);
}
if (globalThis.__els["sshf-key-error"].textContent !== "Paste at least one host key.") {
  throw new Error("key error: " + globalThis.__els["sshf-key-error"].textContent);
}
if (globalThis.__els["sshf-logins-error"].textContent !== "Add at least one login.") {
  throw new Error("logins error: " + globalThis.__els["sshf-logins-error"].textContent);
}
if (S.posted.filter((p) => p.url === "/api/policy/check").length !== 0) {
  throw new Error("a check ran with the invalid form");
}
`)
}
