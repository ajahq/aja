package server_test

import (
	"context"
	_ "embed"
	"os/exec"
	"strings"
	"testing"
)

// The dense tables of the console: the Inbox, the History and the Audit
// log are tables. The checks below run the three page scripts in node
// against a small DOM and read the tables they build, and they read the
// stylesheet that draws them: the table itself, the status dot and the
// stacked rows of a phone.

// runNode runs source as an ES module in node and fails the test when node
// fails; the test is skipped when node is not on PATH.
func runNode(t *testing.T, source string) {
	t.Helper()

	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not on PATH")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "--input-type=module", "-")
	cmd.Stdin = strings.NewReader(source)
	var out, errb strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("node failed: %v\nstdout:\n%s\nstderr:\n%s", err, out.String(), errb.String())
	}
}

// tablesDom is a small DOM mock: the elements of the pages, the globals
// app.js gives them (the formatters, the toast) and a fetch that answers
// with the fixtures. The intervals are captured instead of run, so the
// test drives the page itself.
const tablesDom = `
globalThis.__els = {};
globalThis.__all = [];
globalThis.__toasts = [];
globalThis.__counts = {};
globalThis.__badge = 0;

function matchSel(el, sel) {
  const s = String(sel).trim();
  if (s.charAt(0) === ".") {
    return String(el.className || "").split(/\s+/).indexOf(s.slice(1)) !== -1;
  }
  if (s.charAt(0) === "[") {
    return s.slice(1, s.indexOf("]")) in el.attrs;
  }
  return el.tagName === s.toUpperCase();
}

function descendants(el) {
  const out = [];
  (function walk(node) {
    for (const c of node.children || []) {
      out.push(c);
      walk(c);
    }
  })(el);
  return out;
}

function mkEl(tag) {
  const e = {
    tagName: String(tag || "DIV").toUpperCase(),
    className: "",
    _text: "",
    value: "",
    hidden: false,
    disabled: false,
    children: [],
    parent: null,
    attrs: {},
    listeners: {},
    get textContent() {
      if (this.children.length > 0) {
        return this.children.map((c) => c.textContent).join("");
      }
      return this._text;
    },
    set textContent(v) { this._text = String(v); this.children = []; },
    get firstChild() { return this.children[0] || null; },
    appendChild(c) { this.children.push(c); c.parent = this; return c; },
    removeChild(c) {
      const i = this.children.indexOf(c);
      if (i >= 0) { this.children.splice(i, 1); c.parent = null; }
      return c;
    },
    remove() {
      if (this.parent) {
        const i = this.parent.children.indexOf(this);
        if (i >= 0) { this.parent.children.splice(i, 1); }
      }
      this.parent = null;
    },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; },
    removeAttribute(k) { delete this.attrs[k]; },
    classList: {
      add: function () {},
      remove: function () {},
      contains: function (name) {
        return String(this.className || "").split(/\s+/).indexOf(name) !== -1;
      },
    },
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; },
    querySelectorAll(sel) { return descendants(this).filter((el) => matchSel(el, sel)); },
    addEventListener(type, fn) {
      (this.listeners[type] = this.listeners[type] || []).push(fn);
    },
    dispatch(type) {
      for (const fn of this.listeners[type] || []) { fn({ type: type }); }
    },
  };
  globalThis.__all.push(e);
  return e;
}

function mkSelect() {
  const e = mkEl("select");
  const all = mkEl("option");
  all.value = "";
  all.textContent = "All";
  e.options = [all];
  e.remove = function (i) { e.options.splice(i, 1); };
  e.appendChild = function (c) { e.options.push(c); return c; };
  return e;
}

globalThis.document = {
  getElementById: (id) => globalThis.__els[id] || null,
  createElement: (name) => mkEl(name),
  createTextNode: (text) => ({ nodeType: 3, textContent: String(text), parent: null, children: [] }),
  querySelectorAll: (sel) => globalThis.__all.filter((el) => matchSel(el, sel)),
  querySelector: (sel) => globalThis.__all.filter((el) => matchSel(el, sel))[0] || null,
  addEventListener: (ev, fn) => { if (ev === "DOMContentLoaded") globalThis.__domReady = fn; },
  visibilityState: "visible",
};

globalThis.window = {
  ajaShow: function (el, text) { el.textContent = text; el.hidden = !text; },
  location: {
    href: "",
    pathname: "/",
    search: "",
    hash: "",
    replace: function (url) { globalThis.__replaced = url; },
    reload: function () {},
  },
  ajaTabs: { setCount: function (name, n) { globalThis.__counts[name] = n; } },
  matchMedia: function () {
    return { matches: false, addEventListener: function () {}, addListener: function () {} };
  },
  addEventListener: function () {},
  dispatchEvent: function () {},
  MutationObserver: class {
    constructor(fn) { this.fn = fn; }
    observe() {}
  },
};
globalThis.ajaTabs = globalThis.window.ajaTabs;

globalThis.localStorage = {
  getItem: function () { return null; },
  setItem: function () {},
  removeItem: function () {},
};

globalThis.meta = (k) => (k === "person" ? "gracie" : "");
globalThis.plural = (n, one, many) => (n === 1 ? one : many);
globalThis.fmtDuration = (s) => Math.round(s / 60) + " min";
globalThis.fmtWhen = (t) => "today 14:02";
globalThis.fmtWhenFull = (t) => "today 14:02";
globalThis.fmtWhenTitle = (t) => "27 Oct 14:32 (Europe/London)";
globalThis.fmtRelative = (t) => "2 min ago";
globalThis.decidedWhenSpan = (s) => {
  if (!s.decided_at) { return null; }
  const el = document.createElement("span");
  el.className = "muted small";
  el.textContent = fmtWhen(s.decided_at);
  el.title = fmtWhenTitle(s.decided_at);
  return el;
};
globalThis.fmtCountdown = (r) => "4:12";
globalThis.k8sRuleLabel = (rule) => String((rule && rule.resource) || "");
globalThis.scopeLabel = (s) => String(s.login || "") + "@" + String(s.host || "");
globalThis.chipForState = (state) => String(state);
globalThis.stateStatus = (state) => (state === "approved" ? "ok" : state === "pending" ? "warn" : state === "denied" || state === "failed" ? "danger" : "muted");
globalThis.displayState = (state, err) => (state === "failed" && ["agent_suspended", "agent_removed", "charter_revoked", "charter_expired", "charter_ended"].includes(err) ? "revoked" : state);
globalThis.auditEventWords = (c) => String(c || "").replace(/_/g, " ");
globalThis.auditErrorWords = (c) => String(c || "").replace(/_/g, " ");
globalThis.viaCharterChip = function (node) {
  const chip = document.createElement("span");
  chip.className = "chip";
  chip.textContent = "via team-lead permission";
  node.appendChild(chip);
};
globalThis.friendlyErrorText = (code) => String(code || "");
globalThis.setBadgeCount = (n) => { globalThis.__badge = n; };
globalThis.toast = (text) => globalThis.__toasts.push(String(text));
globalThis.toastError = (code) => globalThis.__toasts.push("error: " + String(code));

// The intervals are captured, not run: the test drives the page itself.
globalThis.__intervals = [];
globalThis.setInterval = function (fn, ms) {
  const timer = { fn: fn, ms: ms, active: true };
  globalThis.__intervals.push(timer);
  return timer;
};
globalThis.clearInterval = function (timer) {
  if (timer) { timer.active = false; }
};
globalThis.wait = () => new Promise((r) => setTimeout(r, 30));

// The table of a list: the header cells and the rows of the body.
globalThis.headersOf = (table) => table.querySelectorAll("th").map((th) => th.textContent);
globalThis.rowsOf = (table) => {
  const body = table.querySelector("tbody");
  return body ? body.children : [];
};
globalThis.cellsOf = (row) => row.children;
globalThis.classesOf = (cell) => String(cell.className || "").split(/\s+/);
globalThis.labelOf = (cell) => cell.getAttribute("data-label");
globalThis.statusOf = (cell) => cell.getAttribute("data-status");
globalThis.textOf = (cell) => cell.textContent;
`

// tablesInboxPage is the Inbox page: its elements and the answers of the
// endpoints it reads.
const tablesInboxPage = `
for (const id of ["needs-list", "waiting-list", "recent-list", "standing-list",
                  "charter-waiting-list", "charter-active-list", "needs-empty",
                  "needs-hint", "inbox-error", "charter-waiting-title",
                  "charter-waiting-hint", "charter-active-title", "inbox-side"]) {
  globalThis.__els[id] = mkEl("div");
}
globalThis.__els["inbox-error"].hidden = true;

// A request that waits for a decision, a policy proposal and an agent that
// asked to join.
globalThis.__inbox = {
  pending: [
    {
      id: "req_1",
      agent: "assistant",
      kind: "ssh",
      host: "web1",
      login: "deploy",
      command: "uptime",
      ttl_seconds: 900,
      reason: "check the load",
      state: "pending",
      created_at: 1700000000,
      approval_expires_at: 1700000900,
      risk: "low",
      can_approve: true,
      requirements: [],
      approvals: [],
    },
  ],
  recent: [
    {
      id: "req_2",
      agent: "demo-agent",
      kind: "ssh",
      host: "web1",
      login: "deploy",
      command: "",
      ttl_seconds: 600,
      state: "approved",
      created_at: 1699999000,
      decided_at: 1699999500,
      decided_by: "gracie",
      approvals: [],
    },
  ],
};
globalThis.__proposals = [
  {
    id: "prop_1",
    proposed_by: "gracie",
    summary: "add a rule for prod",
    need: 2,
    approvals: [],
    can_approve: true,
    already_approved: false,
    approval_expires_at: 1700000900,
  },
];
globalThis.__enrollments = [
  {
    id: "enr_1",
    name: "ci-bot",
    description: "runs the nightly checks",
    requested_at: 1700000000,
    can_approve: true,
  },
];

globalThis.fetch = (url) => {
  const u = String(url);
  const copy = (v) => JSON.parse(JSON.stringify(v));
  if (u === "/api/inbox") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(copy(globalThis.__inbox)) });
  }
  if (u === "/api/policy/proposals") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(copy(globalThis.__proposals)) });
  }
  if (u === "/api/agents/enrollments") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(copy(globalThis.__enrollments)) });
  }
  if (u === "/api/standing" || u === "/api/charters") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve([]) });
  }
  if (u === "/api/policy") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ text: "", summary: [], model: { groups: [], rules: [] } }) });
  }
  if (u === "/api/me/notifications") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ ntfy: null }) });
  }
  if (u === "/api/catalog") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ hosts: [], clusters: [] }) });
  }
  if (u === "/api/me") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ person: "gracie", role: "owner", is_admin: true, policy_approver_count: 1 }) });
  }
  return Promise.reject(new Error("unmocked url: " + u));
};
`

// TestInboxListsAreTables: the Inbox shows its lists as dense
// tables: the requests that wait for a decision in one table with the
// columns Agent, Wants, Target, For, Risk and Expires, the decided
// requests in another one. The agent, the target and the command are in
// mono, the risk is a dot and a word, and the rows carry the label the
// narrow screen shows.
func TestInboxListsAreTables(t *testing.T) {
	t.Parallel()
	runNode(t, tablesDom+tablesInboxPage+harnessInboxJS+`
__domReady();
await wait();

const list = document.getElementById("needs-list");
const table = list.querySelector("table");
if (!table) {
  throw new Error("the Inbox does not show a table: " + list.textContent);
}
if (String(table.className).indexOf("data-table") === -1) {
  throw new Error("the table is not a data-table: " + table.className);
}
// The table sits in a box that scrolls sideways. The tab names it, so it
// has no caption of its own.
if (list.querySelector(".data-caption")) {
  throw new Error("the section repeats the tab as a caption");
}
if (!list.querySelector(".data-table-wrap")) {
  throw new Error("the table does not sit in a box that scrolls sideways");
}
const headers = headersOf(table);
const want = ["Agent", "Wants", "Target", "For", "Risk", "Expires"];
for (let i = 0; i < want.length; i++) {
  if (headers[i] !== want[i]) {
    throw new Error("the header " + i + " reads " + headers[i] + ", want " + want[i]);
  }
}
// The rows: the request, the policy proposal and the agent that asked to
// join.
const rows = rowsOf(table);
if (rows.length !== 3) {
  throw new Error("the table has " + rows.length + " rows, want 3");
}

// The request: the agent, the target and the command are in mono.
const request = cellsOf(rows[0]);
if (classesOf(request[0]).indexOf("mono") === -1) {
  throw new Error("the agent cell is not mono: " + request[0].className);
}
if (textOf(request[0]).indexOf("assistant") === -1) {
  throw new Error("the agent cell does not name the agent: " + textOf(request[0]));
}
if (textOf(request[1]).indexOf("uptime") === -1) {
  throw new Error("the wants cell does not show the command: " + textOf(request[1]));
}
if (classesOf(request[1]).indexOf("mono") === -1) {
  throw new Error("the command cell is not mono: " + request[1].className);
}
if (textOf(request[2]) !== "deploy@web1") {
  throw new Error("the target cell reads " + textOf(request[2]));
}
if (classesOf(request[2]).indexOf("mono") === -1) {
  throw new Error("the target cell is not mono: " + request[2].className);
}
if (textOf(request[3]).indexOf("15 min") === -1) {
  throw new Error("the for cell does not show the duration: " + textOf(request[3]));
}
if (textOf(request[1]).indexOf("check the load") === -1) {
  throw new Error("the wants cell does not show the reason: " + textOf(request[1]));
}

// The risk is a dot and a word, never the colour alone.
const risk = request[4];
if (statusOf(risk) !== "ok") {
  throw new Error("the risk cell has the status " + statusOf(risk) + ", want ok");
}
if (textOf(risk).indexOf("low") === -1) {
  throw new Error("the risk cell does not show the word: " + textOf(risk));
}
// The expiry counts down.
if (textOf(request[5]).indexOf("expires in") === -1) {
  throw new Error("the expires cell does not count down: " + textOf(request[5]));
}
// The link to the request.
const links = rows[0].querySelectorAll("a");
if (links.length !== 1 || links[0].href !== "/r/req_1") {
  throw new Error("the row does not link to the request: " + links.length + " links");
}
// Every cell carries the label the narrow screen shows.
for (let i = 0; i < 6; i++) {
  if (!labelOf(request[i])) {
    throw new Error("the cell " + i + " has no data-label");
  }
}

// The policy proposal is a row of the same table.
const proposal = cellsOf(rows[1]);
if (textOf(proposal[1]).indexOf("change policy") === -1) {
  throw new Error("the proposal does not say that it changes the policy: " + textOf(proposal[1]));
}
if (textOf(proposal[3]).indexOf("add a rule for prod") === -1) {
  throw new Error("the proposal does not show its summary: " + textOf(proposal[3]));
}

// The agent that asked to join is a row too.
const enrollment = cellsOf(rows[2]);
if (textOf(enrollment[0]).indexOf("ci-bot") === -1) {
  throw new Error("the row does not name the agent: " + textOf(enrollment[0]));
}
if (textOf(enrollment[1]).indexOf("join as agent") === -1) {
  throw new Error("the row does not say that the agent wants to join: " + textOf(enrollment[1]));
}
if (textOf(enrollment[3]).indexOf("runs the nightly checks") === -1) {
  throw new Error("the row does not show the description: " + textOf(enrollment[3]));
}
const enrollLinks = rows[2].querySelectorAll("a");
if (enrollLinks.length !== 1 || enrollLinks[0].href !== "/agents#waiting") {
  throw new Error("the row does not link to the approval: " + enrollLinks.length + " links");
}

// The decided requests are a table as well.
const recent = document.getElementById("recent-list").querySelector("table");
if (!recent) {
  throw new Error("the Recent list is not a table");
}
const recentHeaders = headersOf(recent);
if (recentHeaders[4] !== "State" || recentHeaders[5] !== "Decided") {
  throw new Error("the Recent table has the headers " + recentHeaders.join(", "));
}
const decided = cellsOf(rowsOf(recent)[0]);
if (statusOf(decided[4]) !== "ok") {
  throw new Error("the state cell has the status " + statusOf(decided[4]) + ", want ok");
}
if (textOf(decided[4]).indexOf("approved") === -1) {
  throw new Error("the state cell does not show the state: " + textOf(decided[4]));
}
`)
}

// tablesHistoryPage is the History page: its elements and the answer of
// the inbox endpoint it reads.
const tablesHistoryPage = `
for (const id of ["history-list", "history-error", "history-from", "history-to",
                  "history-today", "history-7days", "history-30days", "history-all",
                  "history-clear", "tabbtn-requests", "tabbtn-audit",
                  "audit-agent", "audit-person", "audit-q",
                  "audit-list", "audit-more-row", "audit-error", "audit-more",
                  "audit-export-jsonl", "audit-export-csv",
                  "audit-agent-list", "audit-person-list"]) {
  globalThis.__els[id] = mkEl("div");
}
globalThis.__els["audit-event"] = mkSelect();
globalThis.__els["tabbtn-requests"].setAttribute("aria-selected", "true");
globalThis.__els["tabbtn-audit"].setAttribute("aria-selected", "false");

globalThis.__inbox = {
  pending: [],
  recent: [
    {
      id: "req_9",
      agent: "assistant",
      kind: "ssh",
      host: "web1",
      login: "deploy",
      command: "df -h",
      ttl_seconds: 600,
      state: "approved",
      created_at: 1699999000,
      decided_at: 1699999500,
      decided_by: "gracie",
      approvals: [],
    },
  ],
};

globalThis.fetch = (url) => {
  const u = String(url);
  const copy = (v) => JSON.parse(JSON.stringify(v));
  if (u.indexOf("/api/inbox") === 0) {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(copy(globalThis.__inbox)) });
  }
  return Promise.reject(new Error("unmocked url: " + u));
};
`

// TestHistoryListIsATable: the History page shows the decided
// requests as a dense table: the agent, the command and the target in mono,
// the state as a dot and a word.
func TestHistoryListIsATable(t *testing.T) {
	t.Parallel()
	runNode(t, tablesDom+tablesHistoryPage+harnessHistoryJS+`
__domReady();
await wait();

const list = document.getElementById("history-list");
const table = list.querySelector("table");
if (!table) {
  throw new Error("the History page does not show a table: " + list.textContent);
}
if (String(table.className).indexOf("data-table") === -1) {
  throw new Error("the table is not a data-table: " + table.className);
}
const headers = headersOf(table);
const want = ["Agent", "Wants", "Target", "For", "State", "Decided"];
for (let i = 0; i < want.length; i++) {
  if (headers[i] !== want[i]) {
    throw new Error("the header " + i + " reads " + headers[i] + ", want " + want[i]);
  }
}
const rows = rowsOf(table);
if (rows.length !== 1) {
  throw new Error("the table has " + rows.length + " rows, want 1");
}
const cells = cellsOf(rows[0]);
if (classesOf(cells[0]).indexOf("mono") === -1) {
  throw new Error("the agent cell is not mono: " + cells[0].className);
}
if (textOf(cells[1]).indexOf("df -h") === -1) {
  throw new Error("the wants cell does not show the command: " + textOf(cells[1]));
}
if (classesOf(cells[1]).indexOf("mono") === -1) {
  throw new Error("the command cell is not mono: " + cells[1].className);
}
if (textOf(cells[2]) !== "deploy@web1") {
  throw new Error("the target cell reads " + textOf(cells[2]));
}
if (classesOf(cells[2]).indexOf("mono") === -1) {
  throw new Error("the target cell is not mono: " + cells[2].className);
}
if (statusOf(cells[4]) !== "ok") {
  throw new Error("the state cell has the status " + statusOf(cells[4]) + ", want ok");
}
if (textOf(cells[4]).indexOf("approved") === -1) {
  throw new Error("the state cell does not show the state: " + textOf(cells[4]));
}
if (textOf(cells[5]).indexOf("gracie") === -1) {
  throw new Error("the decided cell does not name the approver: " + textOf(cells[5]));
}
const links = rows[0].querySelectorAll("a");
if (links.length !== 1 || links[0].href !== "/r/req_9") {
  throw new Error("the row does not link to the request: " + links.length + " links");
}
`)
}

// tablesAuditPage is the Audit tab: its elements and the answer of the
// audit endpoint.
const tablesAuditPage = `
for (const id of ["audit-list", "audit-more-row", "audit-error", "audit-more",
                  "audit-export-jsonl", "audit-export-csv",
                  "audit-agent-list", "audit-person-list",
                  "audit-agent", "audit-person", "audit-q"]) {
  globalThis.__els[id] = mkEl("div");
}
globalThis.__els["audit-event"] = mkSelect();

globalThis.__events = [
  {
    time: "2026-10-31T13:02:00Z",
    event: "requested",
    kind: "ssh",
    agent: "assistant",
    host: "web1",
    login: "deploy",
    command: "echo hello",
    id: "req_3",
  },
  {
    time: "2026-10-31T13:05:00Z",
    event: "denied",
    kind: "ssh",
    agent: "assistant",
    host: "web1",
    login: "deploy",
    command: "rm -rf /",
    id: "req_4",
    person: "gracie",
    error: "operator_rejected",
  },
];

globalThis.fetch = (url) => {
  const u = String(url);
  if (u.indexOf("/api/audit?") === 0) {
    return Promise.resolve({
      ok: true,
      status: 200,
      json: () => Promise.resolve({ events: globalThis.__events, next_before: null }),
    });
  }
  return Promise.reject(new Error("unmocked url: " + u));
};
`

// TestAuditLogIsATable: the Audit tab shows the log as a dense
// table: the event as a dot and a word, the agent and the scope in mono.
func TestAuditLogIsATable(t *testing.T) {
	t.Parallel()
	runNode(t, tablesDom+tablesAuditPage+harnessAuditJS+`
__domReady();
await wait();

const list = document.getElementById("audit-list");
const table = list.querySelector("table");
if (!table) {
  throw new Error("the Audit tab does not show a table: " + list.textContent);
}
if (String(table.className).indexOf("data-table") === -1) {
  throw new Error("the table is not a data-table: " + table.className);
}
const headers = headersOf(table);
const want = ["When", "Event", "Agent", "Scope", "Who"];
for (let i = 0; i < want.length; i++) {
  if (headers[i] !== want[i]) {
    throw new Error("the header " + i + " reads " + headers[i] + ", want " + want[i]);
  }
}
const rows = rowsOf(table);
if (rows.length !== 2) {
  throw new Error("the table has " + rows.length + " rows, want 2");
}
const first = cellsOf(rows[0]);
if (textOf(first[1]).indexOf("Agent asked") === -1) {
  throw new Error("the event cell does not name the event: " + textOf(first[1]));
}
if (statusOf(first[1]) !== "warn") {
  throw new Error("the event cell has the status " + statusOf(first[1]) + ", want warn");
}
if (textOf(first[2]).indexOf("assistant") === -1) {
  throw new Error("the agent cell does not name the agent: " + textOf(first[2]));
}
if (classesOf(first[2]).indexOf("mono") === -1) {
  throw new Error("the agent cell is not mono: " + first[2].className);
}
if (textOf(first[3]).indexOf("deploy@web1: echo hello") === -1) {
  throw new Error("the scope cell does not show the scope: " + textOf(first[3]));
}
if (classesOf(first[3]).indexOf("mono") === -1) {
  throw new Error("the scope cell is not mono: " + first[3].className);
}
const links = rows[0].querySelectorAll("a");
if (links.length !== 1 || links[0].href !== "/r/req_3") {
  throw new Error("the row does not link to the request: " + links.length + " links");
}

// The second event: the state is a danger and the error is shown.
const second = cellsOf(rows[1]);
if (statusOf(second[1]) !== "danger") {
  throw new Error("the event cell has the status " + statusOf(second[1]) + ", want danger");
}
if (textOf(second[4]).indexOf("gracie") === -1) {
  throw new Error("the who cell does not name the person: " + textOf(second[4]));
}
if (textOf(second[3]).indexOf("operator rejected") === -1) {
  throw new Error("the scope cell does not show the error: " + textOf(second[3]));
}
`)
}

// The rules as a dense table. The tests run the real script
// (static/access.js) in node against the fake DOM of UI-RULEFORM with three
// rules (approve SSH, allow K8s, deny), and read the stylesheet and the
// script as written.

const rulesTableRules = `
globalThis.__policy.model.rules = [
  { name: "poc-ssh", description: "SSH to the poc box", decision: "approve", agents: ["assistant"],
    ssh: { hosts: ["poc"], logins: ["gracie"] }, approvers: ["admins"], approvals: 1, max_ttl: 3600 },
  { name: "lab-pods", decision: "allow",
    k8s: { cluster: "prod", namespaces: ["aja-lab"], resources: ["pods"], verbs: ["get", "list", "delete"] }, max_ttl: 900 },
  { name: "no-root", decision: "deny", agents: ["*"], ssh: { hosts: ["poc"], logins: ["root"] } },
];
globalThis.__policy.summary = [
  "assistant may request SSH to poc as gracie. Needs 1 of admins.",
  "Never allowed: root on poc.",
];
`

// walk6 lists every element below a node; the assertions share it.
const rulesTableHelpers = `
function all(n, out) {
  out = out || [];
  for (const c of (n.children || [])) { out.push(c); all(c, out); }
  return out;
}
function cls(n, name) {
  return String(n.className || "").split(/\s+/).indexOf(name) !== -1;
}
`

// TestRulesTable: three rules render as one table.data-table.rules-table
// with three body rows, a decision chip, the name and the approval summary,
// and an Edit control per row; a row click and the Edit button open the form.
func TestRulesTable(t *testing.T) {
	t.Parallel()
	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+rulesTableRules+rulesTableHelpers+`
__domReady();
await new Promise((r) => setTimeout(r, 100));

const list = document.getElementById("rules-list-access");
const nodes = all(list);
const tables = nodes.filter((n) => n.tagName === "TABLE");
if (tables.length !== 1 || !cls(tables[0], "data-table") || !cls(tables[0], "rules-table")) {
  throw new Error("want one table.data-table.rules-table, got " + tables.length);
}
const heads = nodes.filter((n) => n.tagName === "TH").map((n) => n.textContent);
if (heads.join(",") !== "Rule,Decision,Who,What,Approval,Max,Edit") {
  throw new Error("columns: " + heads.join(","));
}
const tbody = nodes.filter((n) => n.tagName === "TBODY")[0];
const trs = tbody.children;
if (trs.length !== 3) { throw new Error("want 3 rows, got " + trs.length); }
if (nodes.filter((n) => cls(n, "card")).length !== 0) { throw new Error("rules still render as cards"); }

const chips = nodes.filter((n) => cls(n, "status")).map((n) => n.textContent);
if (chips.join(",") !== "approve,allow,deny") { throw new Error("chips: " + chips.join(",")); }
const status = trs.map((tr) => tr.children[1].getAttribute("data-status"));
if (status.join(",") !== "accent,ok,danger") { throw new Error("chip status: " + status.join(",")); }

const text = trs.map((tr) => tr.textContent);
if (text[0].indexOf("poc-ssh") === -1 || text[0].indexOf("1 of admins") === -1) {
  throw new Error("row 0 text: " + text[0]);
}
if (trs[0].children[3].textContent !== "SSH poc · gracie") {
  throw new Error("what 0: " + trs[0].children[3].textContent);
}
if (trs[1].children[3].textContent !== "K8s prod/aja-lab · pods · get,list,delete") {
  throw new Error("what 1: " + trs[1].children[3].textContent);
}
if (trs[0].children[2].textContent !== "assistant" || trs[1].children[2].textContent !== "any agent") {
  throw new Error("who: " + trs[0].children[2].textContent + " / " + trs[1].children[2].textContent);
}
if (trs[1].children[4].textContent !== "—" || trs[2].children[4].textContent !== "—") {
  throw new Error("approval of allow/deny is not a dash");
}
if (trs[0].children[5].textContent !== "1h" || trs[1].children[5].textContent !== "15m") {
  throw new Error("max: " + trs[0].children[5].textContent + " / " + trs[1].children[5].textContent);
}
if (trs[0].title.indexOf("may request SSH to poc") === -1) { throw new Error("no sentence title: " + trs[0].title); }

for (const tr of trs) {
  const btns = all(tr).filter((n) => n.tagName === "BUTTON");
  if (btns.length !== 1 || btns[0].textContent !== "Edit" || !cls(btns[0], "ghost")) {
    throw new Error("each row needs one ghost Edit button");
  }
}

// Button and row both open the edit form (a policy approver sees them).
const btn = all(trs[0]).filter((n) => n.tagName === "BUTTON")[0];
if (btn.hidden) { throw new Error("the Edit button is hidden for an approver"); }
btn.click();
await new Promise((r) => setTimeout(r, 50));
if (document.getElementById("form-title").textContent !== "Edit rule poc-ssh") {
  throw new Error("button: " + document.getElementById("form-title").textContent);
}
trs[2].dispatch("click");
await new Promise((r) => setTimeout(r, 50));
if (document.getElementById("form-title").textContent !== "Edit rule no-root") {
  throw new Error("row: " + document.getElementById("form-title").textContent);
}
`)
}

// UI-TEAMS: the teams, the agents and the people as dense tables
// (table.data-table), as the rules are. The tests run the real scripts in
// node against the fake DOMs of the rule form (access.js) and the home
// page (people.js, agents.js), and read the stylesheet as written.

const uiteamsTeams = `
globalThis.__policy.model.groups = [
  { name: "ops", description: "The operations team", members: ["gracie", "alice", "bob", "carol", "dave"], agents: ["reviewer"] },
  { name: "empty" },
];
globalThis.__policy.summary = ["Team empty."];
`

const uiteamsHelpers = `
const pause = () => new Promise((r) => setTimeout(r, 30));
function all(n, out) {
  out = out || [];
  for (const c of (n.children || [])) { out.push(c); all(c, out); }
  return out;
}
function cls(n, name) {
  return String(n.className || "").split(/\s+/).indexOf(name) !== -1;
}
`

// TestUITeamsTable: two teams render as one table.data-table.teams-table;
// names are mono, the members are cut to three plus "+N", and both the Edit
// button and the row open the team form.
func TestUITeamsTable(t *testing.T) {
	t.Parallel()
	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+uiteamsTeams+uiteamsHelpers+`
__domReady();
await new Promise((r) => setTimeout(r, 100));

const list = document.getElementById("teams-list");
const nodes = all(list);
const tables = nodes.filter((n) => n.tagName === "TABLE");
if (tables.length !== 1 || !cls(tables[0], "data-table") || !cls(tables[0], "teams-table")) {
  throw new Error("want one table.data-table.teams-table, got " + tables.length);
}
const heads = nodes.filter((n) => n.tagName === "TH").map((n) => n.textContent);
if (heads.join(",") !== "Team,People,Agents,Edit") { throw new Error("columns: " + heads.join(",")); }
if (nodes.filter((n) => cls(n, "card")).length !== 0) { throw new Error("teams still render as cards"); }
const trs = nodes.filter((n) => n.tagName === "TBODY")[0].children;
if (trs.length !== 2) { throw new Error("want 2 rows, got " + trs.length); }
if (!cls(trs[0].children[0], "mono") || trs[0].children[0].textContent.indexOf("ops") !== 0) {
  throw new Error("name cell: " + trs[0].children[0].textContent);
}
if (trs[0].children[0].textContent.indexOf("The operations team") === -1) { throw new Error("no description"); }
if (trs[0].children[1].textContent !== "gracie, alice, bob +2") {
  throw new Error("people: " + trs[0].children[1].textContent);
}
if (trs[0].children[1].title !== "gracie, alice, bob, carol, dave") { throw new Error("people title"); }
if (trs[0].children[2].textContent !== "reviewer") { throw new Error("agents: " + trs[0].children[2].textContent); }
if (trs[1].children[1].textContent !== "No members yet") { throw new Error("empty team: " + trs[1].children[1].textContent); }
if (trs[1].children[0].textContent.indexOf("Team empty.") === -1) { throw new Error("no summary line"); }

for (const tr of trs) {
  const btns = all(tr).filter((n) => n.tagName === "BUTTON");
  if (btns.length !== 1 || btns[0].textContent !== "Edit" || !cls(btns[0], "ghost") || btns[0].hidden) {
    throw new Error("each row needs one visible ghost Edit button");
  }
}
all(trs[1]).filter((n) => n.tagName === "BUTTON")[0].click();
await new Promise((r) => setTimeout(r, 50));
if (document.getElementById("form-title").textContent.indexOf("empty") === -1) {
  throw new Error("button: " + document.getElementById("form-title").textContent);
}
trs[0].dispatch("click");
await new Promise((r) => setTimeout(r, 50));
if (document.getElementById("form-title").textContent.indexOf("ops") === -1) {
  throw new Error("row: " + document.getElementById("form-title").textContent);
}
`)
}

// TestUITeamsPeopleTable: people.js renders one row per person with a role
// chip, the sign-in method, the teams and the passkeys.
func TestUITeamsPeopleTable(t *testing.T) {
	t.Parallel()
	runNode(t, homeDom+homePeopleExtra+harnessPeopleJS+uiteamsHelpers+`
const baseFetch = globalThis.fetch;
globalThis.fetch = (url) => {
  if (String(url) === "/api/people") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve([
      { person: "gracie", role: "owner", teams: ["admins", "ops"], passkeys: 2, last_used_at: 1700000000 },
      { person: "sam", role: "member", teams: [], passkeys: 0, last_used_at: 0 },
    ]) });
  }
  return baseFetch(url);
};
__domReady();
await pause();
const nodes = all(document.getElementById("people-list"));
const tables = nodes.filter((n) => n.tagName === "TABLE");
if (tables.length !== 1 || !cls(tables[0], "data-table") || !cls(tables[0], "people-table")) {
  throw new Error("want one table.data-table.people-table");
}
const heads = nodes.filter((n) => n.tagName === "TH").map((n) => n.textContent);
if (heads.join(",") !== "Person,Role,Sign-in,Teams,Passkeys") { throw new Error("columns: " + heads.join(",")); }
const trs = nodes.filter((n) => n.tagName === "TBODY")[0].children;
if (trs.length !== 2) { throw new Error("want 2 rows"); }
if (trs[0].children[0].textContent !== "gracie" || !cls(trs[0].children[0], "mono")) { throw new Error("name"); }
if (trs[0].children[1].textContent !== "owner" || trs[0].children[1].getAttribute("data-status") !== "accent") { throw new Error("role chip"); }
if (trs[1].children[1].textContent !== "member") { throw new Error("member chip"); }
if (trs[0].children[2].textContent !== "passkey" || trs[1].children[2].textContent !== "no passkey yet") { throw new Error("sign-in"); }
if (trs[0].children[3].textContent !== "admins, ops") { throw new Error("teams: " + trs[0].children[3].textContent); }
if (trs[1].children[3].textContent.indexOf("cannot approve anything") === -1) { throw new Error("no-team text"); }
if (trs[0].children[4].textContent !== "2 passkeys · last used 1700000000") { throw new Error("passkeys: " + trs[0].children[4].textContent); }
if (trs[1].children[4].textContent !== "0 passkeys · never used") { throw new Error("never used: " + trs[1].children[4].textContent); }
`)
}

// TestUITeamsAgentsTable: agents.js renders one row per agent of the list
// (GET /api/agents) with the name, a status chip, the source and the last
// seen; the row opens the agent's page (data-href, a link and a click).
func TestUITeamsAgentsTable(t *testing.T) {
	t.Parallel()
	runNode(t, homeDom+uiteamsHelpers+`
for (const id of ["agents-list", "agents-error", "waiting-section", "waiting-owner-note", "waiting-empty", "waiting-list", "enrollments-error"]) {
  globalThis.__els[id] = mkEl("div");
}
globalThis.aja = { el: (id) => globalThis.__els[id] || null };
globalThis.history = { replaceState() {} };
window.location.search = "";
window.location.pathname = "/agents";
window.location.hash = "";
document.querySelectorAll = () => [];
const list = {
  show: "all", inactive_days: 30,
  agents: [
    { name: "assistant", display_name: "Assistant", source: "enrolled", inactive: false, href: "/agents/assistant", status: { state: "active" }, last_seen: "2026-01-02T03:04:05Z" },
    { name: "reviewer", display_name: "reviewer", source: "config", inactive: true, cause: "inactivity", href: "/agents/reviewer", status: { state: "suspended", reason: "inactive", by: "aja", at: 1700000000 } },
    { name: "gone", display_name: "gone", source: "enrolled", inactive: true, cause: "removed", href: "/agents/gone?inst=enrolled%3Aenr_1", status: { state: "removed", by: "gracie", at: 1700000000 } },
  ],
};
globalThis.fetch = (url) => {
  const u = String(url);
  const ok = (body) => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(body) });
  if (u.indexOf("/api/agents?show=") === 0) { return ok(list); }
  return ok([]);
};
`+harnessAgentsJS+`
__domReady();
await pause();
await pause();
const nodes = all(document.getElementById("agents-list"));
const tables = nodes.filter((n) => n.tagName === "TABLE");
if (tables.length !== 1 || !cls(tables[0], "data-table") || !cls(tables[0], "agents-table")) {
  throw new Error("want one table.data-table.agents-table");
}
const heads = nodes.filter((n) => n.tagName === "TH").map((n) => n.textContent);
if (heads.join(",") !== "Agent,Status,Source,Last seen") { throw new Error("columns: " + heads.join(",")); }
const trs = nodes.filter((n) => n.tagName === "TBODY")[0].children;
if (trs.length !== 3) { throw new Error("want 3 rows, got " + trs.length); }
const chips = trs.map((tr) => tr.children[1].textContent).join(",");
if (chips !== "Active,Suspended,Removed") { throw new Error("chips: " + chips); }
const kinds = trs.map((tr) => tr.children[1].getAttribute("data-status")).join(",");
if (kinds !== "ok,danger,danger") { throw new Error("status kinds: " + kinds); }
if (trs[0].getAttribute("data-href") !== "/agents/assistant") { throw new Error("data-href: " + trs[0].getAttribute("data-href")); }
if (trs[2].getAttribute("data-href") !== "/agents/gone?inst=enrolled%3Aenr_1") { throw new Error("removed data-href: " + trs[2].getAttribute("data-href")); }
if (trs[0].children[0].textContent.indexOf("assistant") !== 0 || trs[0].children[0].textContent.indexOf("Assistant") === -1) { throw new Error("name cell"); }
if (trs[0].children[2].textContent !== "enrolled" || trs[1].children[2].textContent !== "config file") { throw new Error("source"); }
if (trs[1].children[0].textContent.indexOf("30 days without use") === -1) { throw new Error("no inactive note"); }
if (trs[2].children[3].textContent !== "—") { throw new Error("last seen dash"); }
trs[1].listeners.click[0]({ target: {} });
if (window.location.href !== "/agents/reviewer") { throw new Error("row click: " + window.location.href); }
`)
}
