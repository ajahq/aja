package server_test

import (
	_ "embed"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The date filters of the History page.
//
// The request list (GET /api/inbox) takes the days to show (since and
// until: whole days in the server's UTC, the until day included) and
// refuses a day it cannot read with 400 bad_date. The filter bar of the
// page offers the days, keeps them in the query string and hands them to
// the audit log, which filters by the same days.

// uidatesInbox fetches GET /api/inbox with the given query and returns
// the status and the decoded answer.
func uidatesInbox(t *testing.T, h http.Handler, cookie, query string) (int, map[string]any) {
	t.Helper()
	path := "/api/inbox"
	if query != "" {
		path += "?" + query
	}
	req := httptest.NewRequest("GET", path, nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out == nil {
		out = map[string]any{}
	}
	return rec.Code, out
}

// uidatesRecentIDs returns the ids of the decided requests in the answer
// of the inbox.
func uidatesRecentIDs(t *testing.T, body map[string]any) []string {
	t.Helper()
	list, _ := body["recent"].([]any)
	out := make([]string, 0, len(list))
	for _, item := range list {
		m, _ := item.(map[string]any)
		id, _ := m["id"].(string)
		out = append(out, id)
	}
	return out
}

// uidatesCreate creates a request and returns its id.
func uidatesCreate(t *testing.T, env *testEnv, h http.Handler) string {
	t.Helper()
	code, out := createRequest(t, env, h, nil)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatal("no id in the create answer")
	}
	return id
}

// uidatesApprove approves the request with the given passkey.
func uidatesApprove(t *testing.T, env *testEnv, h http.Handler, id string, reg *softPasskey) {
	t.Helper()
	grantBytes, _ := getGrant(t, env, h, id)
	code, out := postAssertion(t, env, h, id, "/approve", buildAssertion(t, reg, reg.credID, grantBytes))
	if code != http.StatusOK {
		t.Fatalf("approve: %d %v", code, out)
	}
	if out["state"] != "approved" {
		t.Fatalf("approve: state = %v, want approved", out["state"])
	}
}

// uidatesDecide creates a request and approves it at the given time: the
// decision time is what the date filter looks at.
func uidatesDecide(t *testing.T, env *testEnv, h http.Handler, at time.Time, reg *softPasskey) string {
	t.Helper()
	env.srv.SetNow(func() time.Time { return at })
	t.Cleanup(func() { env.srv.SetNow(time.Now) })
	id := uidatesCreate(t, env, h)
	uidatesApprove(t, env, h, id, reg)
	return id
}

// TestUIDatesInboxFiltersTheDecidedListByDay: the decided list shows
// only the decisions of the days asked for; the pending list is not
// touched.
func TestUIDatesInboxFiltersTheDecidedListByDay(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	// One passkey for the whole test: the bootstrap closes after the
	// first registration.
	reg := registerSoftPasskey(t, env, h, "cred-uidates")

	first := uidatesDecide(t, env, h, time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC), reg)
	second := uidatesDecide(t, env, h, time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC), reg)
	third := uidatesDecide(t, env, h, time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC), reg)
	// A request that waits for a decision: it is in the pending list, not
	// in the decided one.
	pending := uidatesCreate(t, env, h)

	cookie := signinSoftPasskey(t, env, h, reg)

	cases := []struct {
		query string
		want  []string
	}{
		{"", []string{third, second, first}},
		{"since=2026-10-01&until=2026-10-02", []string{second, first}},
		{"since=2026-10-02&until=2026-10-02", []string{second}},
		{"since=2026-10-02", []string{third, second}},
		{"until=2026-10-01", []string{first}},
		{"since=2026-10-03", []string{third}},
		{"since=2026-10-04", nil},
		{"until=2026-09-30", nil},
	}
	for _, c := range cases {
		code, body := uidatesInbox(t, h, cookie, c.query)
		if code != http.StatusOK {
			t.Fatalf("GET /api/inbox?%s: status = %d, want 200", c.query, code)
		}
		got := uidatesRecentIDs(t, body)
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("GET /api/inbox?%s: the decided list is %v, want %v", c.query, got, c.want)
		}
		// The pending request is in the pending list, with and without a
		// range of days.
		pend, _ := body["pending"].([]any)
		found := false
		for _, item := range pend {
			m, _ := item.(map[string]any)
			if id, _ := m["id"].(string); id == pending {
				found = true
			}
		}
		if !found {
			t.Errorf("GET /api/inbox?%s: the pending request is not in the pending list", c.query)
		}
	}
}

// TestUIDatesInboxRefusesABadDate: a day the server cannot read is
// refused with 400 bad_date.
func TestUIDatesInboxRefusesABadDate(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	cookie := signinWithSession(t, env, h)

	for _, query := range []string{
		"since=2026-13-01",
		"since=2026-10-32",
		"since=yesterday",
		"since=2026-10-01T00:00:00Z",
		"since=2026-1-1",
		"until=2026-02-30",
		"until=not-a-day",
		"until=2026-10-02T00:00:00Z",
	} {
		code, body := uidatesInbox(t, h, cookie, query)
		if code != http.StatusBadRequest {
			t.Errorf("GET /api/inbox?%s: status = %d, want 400", query, code)
			continue
		}
		if body["error"] != "bad_date" {
			t.Errorf("GET /api/inbox?%s: error = %v, want bad_date", query, body["error"])
		}
	}
}

// uidatesDom is a small DOM mock: the elements of the History page, the
// globals app.js gives the page and the spies the test reads (the
// fetched URLs, the URL of the page and the events of the window). The
// clock is fixed, so the quick buttons always mean the same days.
const uidatesDom = `
globalThis.__els = {};
globalThis.__windowEvents = {};
globalThis.__fetches = [];
globalThis.__url = "";
globalThis.__domReady = [];
globalThis.__auditPages = 0;
globalThis.__auditEvents = [
  {
    time: "2026-10-31T09:00:00Z",
    event: "requested",
    id: "req_1",
    agent: "assistant",
    kind: "ssh",
    host: "web1",
    login: "deploy",
    command: "echo hello",
    ttl_seconds: 600,
    person: "gracie",
  },
  {
    time: "2026-10-31T09:05:00Z",
    event: "approved",
    id: "req_1",
    agent: "assistant",
    kind: "ssh",
    host: "web1",
    login: "deploy",
    command: "echo hello",
    ttl_seconds: 600,
    person: "gracie",
    credential_name: "phone",
  },
];

class FakeEvent {
  constructor(type, opts) {
    this.type = type;
    this.detail = (opts && opts.detail) || null;
  }
}
globalThis.CustomEvent = FakeEvent;

const RealDate = Date;
globalThis.FAKE_NOW = new RealDate("2026-10-31T12:00:00Z");
globalThis.Date = class extends RealDate {
  constructor(...args) {
    if (args.length === 0) {
      super(globalThis.FAKE_NOW.getTime());
    } else {
      super(...args);
    }
  }
  static now() {
    return globalThis.FAKE_NOW.getTime();
  }
};

globalThis.matchSel = function (el, sel) {
  const s = String(sel).trim();
  if (s.charAt(0) === ".") {
    return String(el.className || "").split(/\s+/).indexOf(s.slice(1)) !== -1;
  }
  if (s.charAt(0) === "[") {
    return s.slice(1, s.indexOf("]")) in el.attrs;
  }
  return el.tagName === s.toUpperCase();
};

globalThis.descendants = function (el) {
  const out = [];
  (function walk(node) {
    for (const c of node.children || []) {
      out.push(c);
      walk(c);
    }
  })(el);
  return out;
};

globalThis.mkEl = function (tag) {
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
    get innerHTML() { return this._text; },
    set innerHTML(v) { this._text = String(v); this.children = []; },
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
    addEventListener(type, fn) {
      (this.listeners[type] = this.listeners[type] || []).push(fn);
    },
    dispatch(type) {
      for (const fn of this.listeners[type] || []) { fn({ type: type }); }
    },
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; },
    querySelectorAll(sel) { return descendants(this).filter((el) => matchSel(el, sel)); },
  };
  return e;
};

globalThis.mkSelect = function () {
  const e = mkEl("select");
  const all = mkEl("option");
  all.value = "";
  all.textContent = "All";
  e.options = [all];
  e.remove = function (i) { e.options.splice(i, 1); };
  e.appendChild = function (c) { e.options.push(c); return c; };
  return e;
};

globalThis.document = {
  getElementById: (id) => globalThis.__els[id] || null,
  createElement: (name) => mkEl(name),
  createTextNode: (text) => ({ nodeType: 3, textContent: String(text), parent: null, children: [] }),
  querySelectorAll: (sel) => {
    const out = [];
    for (const id of Object.keys(globalThis.__els)) {
      if (matchSel(globalThis.__els[id], sel)) { out.push(globalThis.__els[id]); }
    }
    return out;
  },
  querySelector: (sel) => globalThis.document.querySelectorAll(sel)[0] || null,
  addEventListener: (ev, fn) => {
    if (ev === "DOMContentLoaded") { globalThis.__domReady.push(fn); }
  },
  visibilityState: "visible",
};

globalThis.window = {
  ajaShow: function (el, text) { el.textContent = text; el.hidden = !text; },
  location: { href: "", pathname: "/history", search: "", hash: "" },
  addEventListener: (type, fn) => {
    (globalThis.__windowEvents[type] = globalThis.__windowEvents[type] || []).push(fn);
  },
  dispatchEvent: (event) => {
    for (const fn of globalThis.__windowEvents[event.type] || []) { fn(event); }
    return true;
  },
  MutationObserver: class {
    constructor(fn) { globalThis.__observer = fn; }
    observe(el) { globalThis.__observed = el; }
  },
};

globalThis.history = {
  replaceState: function (state, title, url) {
    globalThis.__url = String(url);
    const u = new URL(String(url), "http://aja.test/history");
    globalThis.window.location.pathname = u.pathname;
    globalThis.window.location.search = u.search;
    globalThis.window.location.hash = u.hash;
  },
};

globalThis.fetch = (url) => {
  const u = String(url);
  globalThis.__fetches.push(u);
  if (u.indexOf("/api/inbox") === 0) {
    return Promise.resolve({
      ok: true,
      status: 200,
      json: () => Promise.resolve({ pending: [], recent: [] }),
    });
  }
  if (u.indexOf("/api/audit") === 0) {
    globalThis.__auditPages++;
    const next = globalThis.__auditPages === 1 ? 42 : null;
    return Promise.resolve({
      ok: true,
      status: 200,
      json: () => Promise.resolve({ events: globalThis.__auditEvents, next_before: next }),
    });
  }
  return Promise.reject(new Error("unmocked url: " + u));
};

globalThis.meta = () => "";
globalThis.fmtDuration = (s) => String(s);
globalThis.fmtWhenFull = (ts) => String(ts);
globalThis.fmtWhenTitle = (t) => String(t);
globalThis.fmtRelative = (t) => String(t);
globalThis.fmtCountdown = (r) => String(r);
globalThis.k8sRuleLabel = (rule) => String((rule && rule.resource) || "");
globalThis.scopeLabel = (s) => String(s.login || "") + "@" + String(s.host || "");
globalThis.chipForState = (state) => String(state);
globalThis.stateStatus = (state) => (state === "approved" ? "ok" : state === "pending" ? "warn" : state === "denied" || state === "failed" ? "danger" : "muted");
globalThis.displayState = (state, err) => (state === "failed" && ["agent_suspended", "agent_removed", "charter_revoked", "charter_expired", "charter_ended"].includes(err) ? "revoked" : state);
globalThis.auditEventWords = (c) => String(c || "").replace(/_/g, " ");
globalThis.auditErrorWords = (c) => String(c || "").replace(/_/g, " ");
globalThis.viaCharterChip = (node) => { node.appendChild(document.createTextNode("via")); };
globalThis.toast = () => {};
globalThis.toastError = (code) => { globalThis.__errors = (globalThis.__errors || []).concat([String(code)]); };
// rowsOf returns the rows of the table in a list container.
globalThis.rowsOf = (list) => {
  const body = list.querySelectorAll("tbody")[0];
  return body ? body.children : [];
};
globalThis.wait = () => new Promise((r) => setTimeout(r, 30));
`

// uidatesPage is the History page: its elements, the tab that is
// selected and the answers of the two endpoints.
const uidatesPage = `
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
for (const id of ["audit-filter-event", "audit-filter-agent", "audit-filter-person",
                  "audit-filter-q"]) {
  globalThis.__els[id] = mkEl("div");
  globalThis.__els[id].setAttribute("data-audit-filter", "");
}
`

// TestUIDatesQuickButtonsSetTheInputsAndTheQuery: the quick buttons of
// the bar fill the date fields, the query of the page and the query of
// the request list.
func TestUIDatesQuickButtonsSetTheInputsAndTheQuery(t *testing.T) {
	t.Parallel()
	runNode(t, uidatesDom+uidatesPage+harnessHistoryJS+`
const pad = (n) => String(n).padStart(2, "0");
const dayOf = (d) => d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate());
const now = new Date();
const daysBack = (n) => dayOf(new Date(now.getFullYear(), now.getMonth(), now.getDate() - n));

for (const fn of globalThis.__domReady) { fn(); }
await wait();

const from = document.getElementById("history-from");
const to = document.getElementById("history-to");
const lastInbox = () => {
  const fetches = globalThis.__fetches.filter((u) => u.indexOf("/api/inbox") === 0);
  return fetches[fetches.length - 1];
};

document.getElementById("history-today").dispatch("click");
await wait();
if (from.value !== daysBack(0) || to.value !== daysBack(0)) {
  throw new Error("Today set the fields to " + from.value + " and " + to.value);
}
if (globalThis.__url !== "/history?from=" + daysBack(0) + "&to=" + daysBack(0)) {
  throw new Error("Today wrote the query " + globalThis.__url);
}
if (lastInbox() !== "/api/inbox?since=" + daysBack(0) + "&until=" + daysBack(0)) {
  throw new Error("Today asked for " + lastInbox());
}

document.getElementById("history-7days").dispatch("click");
await wait();
if (from.value !== daysBack(6) || to.value !== daysBack(0)) {
  throw new Error("7 days set the fields to " + from.value + " and " + to.value);
}
if (globalThis.__url !== "/history?from=" + daysBack(6) + "&to=" + daysBack(0)) {
  throw new Error("7 days wrote the query " + globalThis.__url);
}
if (lastInbox() !== "/api/inbox?since=" + daysBack(6) + "&until=" + daysBack(0)) {
  throw new Error("7 days asked for " + lastInbox());
}

document.getElementById("history-30days").dispatch("click");
await wait();
if (from.value !== daysBack(29) || to.value !== daysBack(0)) {
  throw new Error("30 days set the fields to " + from.value + " and " + to.value);
}
if (lastInbox() !== "/api/inbox?since=" + daysBack(29) + "&until=" + daysBack(0)) {
  throw new Error("30 days asked for " + lastInbox());
}

document.getElementById("history-all").dispatch("click");
await wait();
if (from.value !== "" || to.value !== "") {
  throw new Error("All left the fields at " + from.value + " and " + to.value);
}
if (globalThis.__url !== "/history") {
  throw new Error("All wrote the query " + globalThis.__url);
}
if (lastInbox() !== "/api/inbox") {
  throw new Error("All asked for " + lastInbox());
}
`)
}

// TestUIDatesTheAuditTabFollowsTheDates: the audit log is filtered by
// the same days as the request list, and the export links carry them.
func TestUIDatesTheAuditTabFollowsTheDates(t *testing.T) {
	t.Parallel()
	runNode(t, uidatesDom+uidatesPage+harnessHistoryJS+harnessAuditJS+`
const pad = (n) => String(n).padStart(2, "0");
const dayOf = (d) => d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate());
const now = new Date();
const daysBack = (n) => dayOf(new Date(now.getFullYear(), now.getMonth(), now.getDate() - n));

for (const fn of globalThis.__domReady) { fn(); }
await wait();

const lastAudit = () => {
  const fetches = globalThis.__fetches.filter((u) => u.indexOf("/api/audit?") === 0);
  return fetches[fetches.length - 1];
};

document.getElementById("history-7days").dispatch("click");
await wait();

const since = encodeURIComponent(daysBack(6) + "T00:00:00Z");
const until = encodeURIComponent(daysBack(0) + "T23:59:59.999999999Z");
const want = "/api/audit?since=" + since + "&until=" + until + "&limit=100";
if (lastAudit() !== want) {
  throw new Error("the audit log asked for " + lastAudit() + ", want " + want);
}
const link = document.getElementById("audit-export-jsonl").href;
if (link.indexOf("since=" + since) === -1 || link.indexOf("until=" + until) === -1) {
  throw new Error("the export link does not carry the days: " + link);
}
`)
}

// TestUIDatesThePageKeepsTheFilterInTheQuery: a reload of a shared link
// shows the same days: the page reads them from the query string, fills
// the fields and asks for them.
func TestUIDatesThePageKeepsTheFilterInTheQuery(t *testing.T) {
	t.Parallel()
	runNode(t, uidatesDom+uidatesPage+`
globalThis.window.location.search = "?from=2026-10-01&to=2026-10-02";
`+harnessHistoryJS+harnessAuditJS+`
for (const fn of globalThis.__domReady) { fn(); }
await wait();

const from = document.getElementById("history-from");
const to = document.getElementById("history-to");
if (from.value !== "2026-10-01" || to.value !== "2026-10-02") {
  throw new Error("the page filled the fields with " + from.value + " and " + to.value);
}
const inbox = globalThis.__fetches.filter((u) => u.indexOf("/api/inbox") === 0);
if (inbox[inbox.length - 1] !== "/api/inbox?since=2026-10-01&until=2026-10-02") {
  throw new Error("the page asked for " + inbox[inbox.length - 1]);
}
const audit = globalThis.__fetches.filter((u) => u.indexOf("/api/audit?") === 0);
const want = "/api/audit?since=" + encodeURIComponent("2026-10-01T00:00:00Z") +
  "&until=" + encodeURIComponent("2026-10-02T23:59:59.999999999Z") + "&limit=100";
if (audit[audit.length - 1] !== want) {
  throw new Error("the audit log asked for " + audit[audit.length - 1] + ", want " + want);
}
`)
}

// TestUIDatesTheClearButtonEmptiesEveryFilter: the Clear button empties
// the dates of the bar and the fields of the audit tab.
func TestUIDatesTheClearButtonEmptiesEveryFilter(t *testing.T) {
	t.Parallel()
	runNode(t, uidatesDom+uidatesPage+harnessHistoryJS+harnessAuditJS+`
globalThis.window.location.search = "?from=2026-10-01&to=2026-10-02";
for (const fn of globalThis.__domReady) { fn(); }
await wait();

document.getElementById("audit-agent").value = "assistant";
document.getElementById("audit-person").value = "gracie";
document.getElementById("audit-q").value = "web1";

document.getElementById("history-clear").dispatch("click");
await wait();

const from = document.getElementById("history-from");
const to = document.getElementById("history-to");
if (from.value !== "" || to.value !== "") {
  throw new Error("the Clear button left the fields at " + from.value + " and " + to.value);
}
if (globalThis.__url !== "/history") {
  throw new Error("the Clear button wrote the query " + globalThis.__url);
}
for (const id of ["audit-agent", "audit-person", "audit-q"]) {
  if (document.getElementById(id).value !== "") {
    throw new Error("the Clear button left " + id + " at " + document.getElementById(id).value);
  }
}
const inbox = globalThis.__fetches.filter((u) => u.indexOf("/api/inbox") === 0);
if (inbox[inbox.length - 1] !== "/api/inbox") {
  throw new Error("the request list asked for " + inbox[inbox.length - 1]);
}
const audit = globalThis.__fetches.filter((u) => u.indexOf("/api/audit?") === 0);
if (audit[audit.length - 1] !== "/api/audit?limit=100") {
  throw new Error("the audit log asked for " + audit[audit.length - 1]);
}
`)
}

// TestUIDatesTheAuditTabShowsItsRows: the audit tab shows the events as
// rows, offers the agents and the people it knows, and pages with the
// "Load more" button.
func TestUIDatesTheAuditTabShowsItsRows(t *testing.T) {
	t.Parallel()
	runNode(t, uidatesDom+uidatesPage+harnessHistoryJS+harnessAuditJS+`
for (const fn of globalThis.__domReady) { fn(); }
await wait();

// The event list is filled with the plain-English labels.
const sel = document.getElementById("audit-event");
if (sel.options.length !== 12) {
  throw new Error("the event list has " + sel.options.length + " entries, want 12");
}
if (sel.options[1].textContent !== "Agent asked") {
  throw new Error("the event list reads " + sel.options[1].textContent);
}

// The rows show the event, the agent and the scope.
const list = document.getElementById("audit-list");
const rows = rowsOf(list);
if (rows.length !== 2) {
  throw new Error("the audit list has " + rows.length + " rows, want 2");
}
const row = rows[0];
if (row.textContent.indexOf("Agent asked") === -1) {
  throw new Error("the row does not name the event: " + row.textContent);
}
if (row.textContent.indexOf("assistant") === -1) {
  throw new Error("the row does not name the agent: " + row.textContent);
}
if (row.textContent.indexOf("deploy@web1: echo hello") === -1) {
  throw new Error("the row does not show the scope: " + row.textContent);
}

// The agent and the person are offered the names the page knows.
const agents = document.getElementById("audit-agent-list").children.map((o) => o.value);
if (agents.indexOf("assistant") === -1) {
  throw new Error("the agent list does not offer the agent: " + JSON.stringify(agents));
}
const people = document.getElementById("audit-person-list").children.map((o) => o.value);
if (people.indexOf("gracie") === -1) {
  throw new Error("the person list does not offer the person: " + JSON.stringify(people));
}

// The "Load more" button asks for the next page and appends it.
const moreRow = document.getElementById("audit-more-row");
if (moreRow.hidden !== false) {
  throw new Error("the Load more button is hidden while there is another page");
}
document.getElementById("audit-more").dispatch("click");
await wait();
const fetches = globalThis.__fetches.filter((u) => u.indexOf("/api/audit?") === 0);
if (fetches[fetches.length - 1].indexOf("before=42") === -1) {
  throw new Error("the next page was asked for with " + fetches[fetches.length - 1]);
}
if (rowsOf(list).length !== 4) {
  throw new Error("the audit list has " + rowsOf(list).length + " rows, want 4");
}
if (moreRow.hidden !== true) {
  throw new Error("the Load more button is shown while there is no other page");
}
`)
}

// TestUIDatesTheAuditFieldsFollowTheTab: the audit fields belong to the
// Audit tab: the bar shows them when that tab is selected.
func TestUIDatesTheAuditFieldsFollowTheTab(t *testing.T) {
	t.Parallel()
	runNode(t, uidatesDom+uidatesPage+harnessHistoryJS+`
for (const fn of globalThis.__domReady) { fn(); }
await wait();

const fields = document.querySelectorAll("[data-audit-filter]");
if (fields.length !== 4) {
  throw new Error("the bar has " + fields.length + " audit fields, want 4");
}
for (const field of fields) {
  if (field.hidden !== true) {
    throw new Error("an audit field is shown on the Requests tab");
  }
}

// The tab component marks the selected tab with aria-selected.
document.getElementById("tabbtn-audit").setAttribute("aria-selected", "true");
globalThis.__observer();
for (const field of fields) {
  if (field.hidden !== false) {
    throw new Error("an audit field is hidden on the Audit tab");
  }
}
`)
}
