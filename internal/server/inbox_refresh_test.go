package server_test

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"github.com/ajahq/aja/internal/grant"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// The pages that refresh themselves must not flash. The inbox polls
// /api/inbox every 3 s and the request page polls the request every 3 s; a
// refresh must not show the grey placeholders again, must leave the page
// alone when nothing changed, and must stay quiet when it fails.
//
// The static tests below check the contract in the scripts; the DOM tests
// drive the real scripts in node (the editor harness shape) and
// check what the person sees.

// refreshFunc returns the source of the named function, from its "function
// name(" up to the closing brace that matches the opening one. Braces inside
// strings and comments do not count.
func refreshFunc(t *testing.T, src, name string) string {
	t.Helper()
	start := strings.Index(src, "function "+name+"(")
	if start < 0 {
		t.Fatalf("function %s not found", name)
	}
	open := strings.Index(src[start:], "{")
	if open < 0 {
		t.Fatalf("function %s has no body", name)
	}
	open += start
	depth := 0
	inStr := byte(0)
	inLine := false
	for i := open; i < len(src); i++ {
		c := src[i]
		if inLine {
			if c == '\n' {
				inLine = false
			}
			continue
		}
		if inStr != 0 {
			if c == '\\' {
				i++
				continue
			}
			if c == inStr {
				inStr = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			inStr = c
		case '/':
			if i+1 < len(src) && src[i+1] == '/' {
				inLine = true
			}
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return src[start : i+1]
			}
		}
	}
	t.Fatalf("function %s has no closing brace", name)
	return ""
}

// refreshDom is the DOM mock both harnesses use: the elements of the page (the
// page harness names them), the globals app.js provides (meta, the
// formatters, toast, toastError, window.ajaShow) and the spies the test
// reads. The intervals are captured instead of run, so the test can trigger
// a refresh without waiting 3 s.
const refreshDom = `
globalThis.__toasts = [];
globalThis.__all = [];
globalThis.__els = {};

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
    hidden: false,
    value: "",
    children: [],
    parent: null,
    attrs: {},
    get textContent() {
      if (this.children.length > 0) {
        return this.children.map((c) => c.textContent).join("");
      }
      return this._text;
    },
    set textContent(v) { this._text = String(v); this.children = []; },
    get firstChild() { return this.children[0] || null; },
    get lastChild() { return this.children[this.children.length - 1] || null; },
    appendChild(c) {
      this.children.push(c);
      c.parent = this;
      if (String(c.className || "").split(/\s+/).indexOf("skeleton-row") !== -1) {
        globalThis.__skeletons = (globalThis.__skeletons || 0) + 1;
      }
      return c;
    },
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
      const j = globalThis.__all.indexOf(this);
      if (j >= 0) { globalThis.__all.splice(j, 1); }
    },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; },
    removeAttribute(k) { delete this.attrs[k]; },
    insertAdjacentText: function (pos, text) {
      this.appendChild({ nodeType: 3, textContent: String(text), parent: this, children: [] });
    },
    classList: { add: function () {}, remove: function () {}, toggle: function () {} },
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; },
    querySelectorAll(sel) { return descendants(this).filter((el) => matchSel(el, sel)); },
    listeners: {},
    addEventListener: function (type, fn) {
      (this.listeners[type] = this.listeners[type] || []).push(fn);
    },
  };
  globalThis.__all.push(e);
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

globalThis.meta = (k) => {
  if (k === "person") { return "gracie"; }
  if (k === "id") { return "req-1"; }
  return "";
};
globalThis.displayState = (state, err) =>
  state === "failed" && ["agent_suspended", "agent_removed", "charter_revoked", "charter_expired", "charter_ended"].includes(err) ? "revoked" : state;
globalThis.auditEventWords = (c) => String(c || "").replace(/_/g, " ");
globalThis.auditErrorWords = (c) => String(c || "").replace(/_/g, " ");
function plural(n, one, many) { return n === 1 ? one : many; }
function fmtDuration(s) { return String(s); }
function fmtWhen(t) { return String(t); }
function fmtWhenFull(t) { return String(t); }
function fmtWhenTitle(t) { return String(t); }
function fmtRelative(t) { return String(t); }
function fmtCountdown(r) { return String(r); }
function digestShort(d) { return "abcd1234"; }
function digestFullHex(d) { return "abcd1234ef567890"; }
function friendlyErrorText(code) { return String(code || ""); }
function reauthLink() { return document.createElement("span"); }
function signinNext() { return ""; }
function isCancelled(e) { const n = e && e.name ? String(e.name) : String(e); return n.indexOf("NotAllowedError") !== -1 || n.indexOf("AbortError") !== -1; }
function showCancelled() { const r = document.getElementById("result"); r.textContent = "Cancelled. Nothing was decided."; r.hidden = false; }
function k8sRuleLabel(rule) { return String((rule && rule.resource) || ""); }
function scopeLabel(s) { return String(s.login || "") + "@" + String(s.host || ""); }
function viaCharterChip(node) {
  const chip = document.createElement("span");
  chip.className = "chip";
  chip.textContent = "via team-lead permission";
  node.appendChild(chip);
}

function setBadgeCount(n) { globalThis.__badge = n; }
function toast(text) { globalThis.__toasts.push(String(text)); }
function toastError(code) { globalThis.__toasts.push("error: " + String(code)); }
globalThis.window = {
  ajaShow: function (el, text) { el.textContent = text; el.hidden = !text; },
  location: { href: "" },
  ajaTabs: { setCount: function () {} },
};
globalThis.ajaTabs = globalThis.window.ajaTabs;

// The intervals are captured, not run: the test triggers the refresh itself.
// clearInterval really stops a timer, so the test can see when the page
// arms the poll again.
globalThis.__intervals = [];
globalThis.setInterval = function (fn, ms) {
  const timer = { fn: fn, ms: ms, active: true };
  globalThis.__intervals.push(timer);
  return timer;
};
globalThis.clearInterval = function (timer) {
  if (timer) { timer.active = false; }
};

globalThis.__poll = function () {
  const timers = globalThis.__intervals.filter((i) => i.ms === 3000);
  if (timers.length === 0) { throw new Error("the page does not refresh every 3 seconds"); }
  return timers[0].fn;
};
// __pollActive counts the running 3 s timers: the poll of the page.
globalThis.__pollActive = function () {
  return globalThis.__intervals.filter((i) => i.ms === 3000 && i.active).length;
};
// __click taps a button of the page.
globalThis.__click = function (id) {
  const target = globalThis.__els[id];
  if (!target) { throw new Error("no element " + id); }
  const handlers = (target.listeners && target.listeners.click) || [];
  for (const h of handlers) {
    h({ currentTarget: target, target: target });
  }
};
// rowsOf returns the rows of the table in a list container.
globalThis.rowsOf = (list) => {
  const body = list.querySelectorAll("tbody")[0];
  return body ? body.children : [];
};
globalThis.wait = () => new Promise((r) => setTimeout(r, 30));
`

// refreshInboxPage is the Inbox page: its elements and the answers the server
// gives.
const refreshInboxPage = `
for (const id of ["needs-list", "waiting-list", "recent-list", "standing-list",
                  "charter-waiting-list", "charter-active-list", "needs-empty",
                  "needs-hint", "inbox-error", "charter-waiting-title",
                  "charter-waiting-hint", "charter-active-title",
                  "charter-active-hint"]) {
  globalThis.__els[id] = mkEl("div");
}
globalThis.__els["inbox-error"].hidden = true;

globalThis.__skeletons = 0;
globalThis.__fail = false;
globalThis.__inbox = {
  pending: [
    {
      id: "req-1",
      agent: "worker-1",
      kind: "ssh",
      host: "web1",
      login: "deploy",
      principal: "deploy",
      command: "systemctl restart nginx",
      ttl_seconds: 900,
      reason: "restart the service",
      state: "pending",
      created_at: 1700000000,
      approval_expires_at: 1700000900,
      risk: "medium",
      can_approve: true,
      requirements: [],
      approvals: [],
    },
  ],
  recent: [],
};
globalThis.__failedFetches = 0;
globalThis.fetch = (url) => {
  if (globalThis.__fail) {
    globalThis.__failedFetches++;
    return Promise.reject(new Error("the network is down"));
  }
  const u = String(url);
  const copy = (v) => JSON.parse(JSON.stringify(v));
  if (u === "/api/inbox") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(copy(globalThis.__inbox)) });
  }
  if (u === "/api/policy/proposals" || u === "/api/standing" || u === "/api/charters") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve([]) });
  }
  if (u === "/api/policy") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ summary: [], model: { rules: [] } }) });
  }
  if (u === "/api/me/notifications") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ ntfy: { has_token: false } }) });
  }
  if (u === "/api/me") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ person: "gracie", role: "owner", policy_approver_count: 1 }) });
  }
  return Promise.reject(new Error("unmocked url: " + u));
};
`

// refreshInboxHarness runs inbox.js in node.
const refreshInboxHarness = refreshDom + refreshInboxPage

// TestInboxRefreshDoesNotFlash: the real inbox.js in node. The first
// load shows the placeholders and the card; a refresh with the same data
// leaves the page alone (no placeholders, the same card); a refresh with new
// data renders it; a failed refresh keeps the card, shows no toast and no
// error, and only after 3 refreshes in a row have failed the error appears.
func TestInboxRefreshDoesNotFlash(t *testing.T) {
	t.Parallel()
	runNode(t, refreshInboxHarness+harnessInboxJS+`
__domReady();
await wait();

// The first load: the placeholders are shown and the card is rendered.
if (__skeletons !== 3) {
  throw new Error("expected 3 placeholder rows on the first load, got " + __skeletons);
}
const needs = document.getElementById("needs-list");
if (rowsOf(needs).length !== 1) {
  throw new Error("the first load did not render the row (" + rowsOf(needs).length + " rows)");
}
const card = needs.children[0];
const err = document.getElementById("inbox-error");

// A refresh with the same data leaves the page alone.
__poll()();
await wait();
if (__skeletons !== 3) {
  throw new Error("the refresh showed the placeholders again (" + __skeletons + ")");
}
if (needs.children.length !== 1 || needs.children[0] !== card) {
  throw new Error("the refresh re-rendered the list although nothing changed");
}
if (__toasts.length !== 0) {
  throw new Error("the refresh showed a toast: " + JSON.stringify(__toasts));
}
if (!err.hidden || err.textContent !== "") {
  throw new Error("the refresh showed an error: " + err.textContent);
}

// A refresh with new data renders it.
globalThis.__inbox.pending.push({
  id: "req-2",
  agent: "worker-2",
  kind: "ssh",
  host: "web2",
  login: "deploy",
  principal: "deploy",
  command: "journalctl -u nginx",
  ttl_seconds: 900,
  reason: "read the log",
  state: "pending",
  created_at: 1700000100,
  approval_expires_at: 1700001000,
  risk: "low",
  can_approve: true,
  requirements: [],
  approvals: [],
});
__poll()();
await wait();
if (rowsOf(needs).length !== 2) {
  throw new Error("the new request was not rendered (" + rowsOf(needs).length + " rows)");
}
if (__skeletons !== 3) {
  throw new Error("the refresh showed the placeholders again (" + __skeletons + ")");
}

// A failed refresh is quiet: the card stays, no toast, no error.
globalThis.__fail = true;
__poll()();
await wait();
if (__toasts.length !== 0) {
  throw new Error("the failed refresh showed a toast: " + JSON.stringify(__toasts));
}
if (!err.hidden || err.textContent !== "") {
  throw new Error("the failed refresh showed an error: " + err.textContent);
}
if (rowsOf(needs).length !== 2) {
  throw new Error("the failed refresh emptied the list");
}

// The second failure in a row is quiet as well.
__poll()();
await wait();
if (__toasts.length !== 0) {
  throw new Error("the failed refresh showed a toast: " + JSON.stringify(__toasts));
}
if (!err.hidden) {
  throw new Error("the error was shown after 2 failed refreshes");
}

// The third failure in a row: the error is shown.
__poll()();
await wait();
if (err.hidden) {
  throw new Error("the error was not shown after 3 failed refreshes");
}
if (err.textContent.indexOf("Could not load the inbox") !== 0) {
  throw new Error("the error is " + JSON.stringify(err.textContent));
}
if (__toasts.length !== 0) {
  throw new Error("the failed refresh showed a toast: " + JSON.stringify(__toasts));
}
if (rowsOf(needs).length !== 2) {
  throw new Error("the failed refresh emptied the list");
}

// A refresh that works takes the error away again.
globalThis.__fail = false;
__poll()();
await wait();
if (!err.hidden) {
  throw new Error("the error stayed after a refresh that worked");
}
if (rowsOf(needs).length !== 2) {
  throw new Error("the list is empty after a refresh that worked");
}
`)
}

// TestInboxFirstLoadErrorUnchanged: the first load still shows the error
// when it fails (changes the refresh, not the first load).
func TestInboxFirstLoadErrorUnchanged(t *testing.T) {
	t.Parallel()
	runNode(t, refreshInboxHarness+harnessInboxJS+`
globalThis.__fail = true;
__domReady();
await wait();

const err = document.getElementById("inbox-error");
if (err.hidden) {
  throw new Error("the first load did not show the error");
}
if (err.textContent.indexOf("Could not load the inbox") !== 0) {
  throw new Error("the error is " + JSON.stringify(err.textContent));
}
if (__toasts.length !== 1) {
  throw new Error("the first load did not toast the error: " + JSON.stringify(__toasts));
}

// A refresh that works takes the error away again.
globalThis.__fail = false;
__poll()();
await wait();
if (!err.hidden) {
  throw new Error("the error stayed after a refresh that worked");
}
if (rowsOf(document.getElementById("needs-list")).length !== 1) {
  throw new Error("the refresh that worked did not render the row");
}
`)
}

// refreshRequestPage is the request page (/r/{id}): its elements and the
// answers the server gives.
const refreshRequestPage = `
for (const id of ["headline", "state-chip", "risk-chip", "req-id", "cmd-block",
                  "cmd", "cmd-row", "copy-cmd", "fullshell", "grant-section",
                  "kind-label", "reason-text",
                  "scope-title", "scope-block", "allowed-title",
                  "allows-allowed", "not-allowed-title", "allows-not-allowed",
                  "duration-row", "ttl", "countdown-row", "countdown-deadline",
                  "end-time-row", "end-time-value", "reason", "check-code",
                  "digest", "progress-card", "approvals-line", "approvals-who",
                  "signin-hint", "rule-card", "rules-list", "decided",
                  "decided-text", "valid-until", "timeline-card",
                  "timeline-list", "result", "cannot-approve", "standing-choice",
                  "standing-note", "actions", "actions-spacer", "approve",
                  "deny"]) {
  globalThis.__els[id] = mkEl("div");
}
globalThis.__els["result"].hidden = true;

globalThis.__fail = false;
globalThis.__failInbox = false;
globalThis.__grant = {
  id: "req-1",
  version: "aja-poc/1",
  host: "web1",
  login: "deploy",
  principal: "deploy",
  command: "systemctl restart nginx",
  ttl_seconds: 900,
  created_at: 1700000000,
  approval_expires_at: 1700000900,
  reason: "restart the service",
};
globalThis.__inbox = {
  pending: [
    {
      id: "req-1",
      agent: "worker-1",
      kind: "ssh",
      host: "web1",
      login: "deploy",
      principal: "deploy",
      command: "systemctl restart nginx",
      ttl_seconds: 900,
      reason: "restart the service",
      state: "pending",
      created_at: 1700000000,
      approval_expires_at: 1700000900,
      risk: "medium",
      can_approve: true,
      requirements: [],
      approvals: [],
    },
  ],
  recent: [],
};
globalThis.__failedFetches = 0;
globalThis.fetch = (url) => {
  if (globalThis.__fail) {
    globalThis.__failedFetches++;
    return Promise.reject(new Error("the network is down"));
  }
  const u = String(url);
  const copy = (v) => JSON.parse(JSON.stringify(v));
  if (u === "/api/requests/req-1/grant" && globalThis.__grant401) {
    globalThis.__grantFetches = (globalThis.__grantFetches || 0) + 1;
    return Promise.resolve({ ok: false, status: 401, headers: { get: () => null } });
  }
  if (u === "/api/requests/req-1/grant") {
    const bytes = new TextEncoder().encode(JSON.stringify(globalThis.__grant));
    return Promise.resolve({
      ok: true,
      status: 200,
      headers: { get: () => globalThis.__state || "pending" },
      arrayBuffer: () => Promise.resolve(bytes.buffer),
    });
  }
  if (u === "/api/requests/req-1/approve" || u === "/api/requests/req-1/deny") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({}) });
  }
  if (u === "/api/inbox") {
    if (globalThis.__failInbox) {
      return Promise.reject(new Error("the network is down"));
    }
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(copy(globalThis.__inbox)) });
  }
  if (u.indexOf("/api/audit") === 0) {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ events: [] }) });
  }
  return Promise.reject(new Error("unmocked url: " + u));
};

// The passkey ceremony (app.js): the page asks for an assertion and posts
// the decision. The mock answers without a passkey.
globalThis.getPasskey = function () {
  return Promise.resolve({
    id: "cred-1_-",
    rawId: new Uint8Array([1, 2, 3]),
    response: {
      clientDataJSON: new Uint8Array([4]),
      authenticatorData: new Uint8Array([5]),
      signature: new Uint8Array([6]),
    },
  });
};
globalThis.postDecision = function (path) {
  return fetch(path, { method: "POST" }).then(function (res) {
    return res.json().then(function (out) {
      return { ok: res.ok, error: out.error || null, out: out || {} };
    });
  });
};
`

// refreshRequestHarness runs request.js in node.
const refreshRequestHarness = refreshDom + refreshRequestPage

// TestRequestPollDoesNotFlash: the real request.js in node. A poll that
// brings the same request leaves the page alone, a poll with new data renders
// it, and a failed poll keeps the page as it is and stays quiet until 3 polls
// in a row have failed.
func TestRequestPollDoesNotFlash(t *testing.T) {
	t.Parallel()
	runNode(t, refreshRequestHarness+harnessRequestJS+`
__domReady();
await wait();

// The first load rendered the grant.
const headline = document.getElementById("headline");
if (!headline.children.length) {
  throw new Error("the request page did not render the headline");
}
const firstHeadline = headline.children[0];
const result = document.getElementById("result");

// The first poll brings the same data: the page is left alone.
__poll()();
await wait();
if (headline.children[0] !== firstHeadline) {
  throw new Error("the first poll re-rendered the page although nothing changed");
}
const afterFirstPoll = headline.children[0];

// A poll with the same data leaves the page alone.
__poll()();
await wait();
if (headline.children[0] !== afterFirstPoll) {
  throw new Error("the poll re-rendered the page although nothing changed");
}
if (!result.hidden) {
  throw new Error("the poll showed an error: " + result.textContent);
}

// A poll with new data renders it.
globalThis.__inbox.pending[0].approvals = [{ person: "gracie", at: 1700000500 }];
__poll()();
await wait();
if (headline.children[0] === afterFirstPoll) {
  throw new Error("the poll did not render the changed data");
}

// A failed poll is quiet: the page keeps what it shows.
globalThis.__fail = true;
__poll()();
await wait();
if (!result.hidden) {
  throw new Error("the failed poll showed an error: " + result.textContent);
}
if (!headline.children.length) {
  throw new Error("the failed poll emptied the page");
}

// A failed poll makes the poll back off: the next ticks are skipped. Tick
// until the next poll runs (a poll fetches at least once).
async function tickUntilPolled() {
  const before = globalThis.__failedFetches;
  for (let i = 0; i < 40 && globalThis.__failedFetches === before; i++) {
    __poll()();
    await wait();
  }
  if (globalThis.__failedFetches === before) {
    throw new Error("the poll never ran again");
  }
}

// The poll skips ticks after a failure instead of asking at once.
const skipBefore = globalThis.__failedFetches;
__poll()();
await wait();
if (globalThis.__failedFetches !== skipBefore) {
  throw new Error("the poll did not back off after a failure");
}

// The second failure in a row is quiet as well.
await tickUntilPolled();
if (!result.hidden) {
  throw new Error("the failed poll showed an error after 2 failures");
}

// The third failure in a row: the error is shown.
await tickUntilPolled();
await wait();
if (result.hidden) {
  throw new Error("the error was not shown after 3 failed polls");
}
if (result.textContent.indexOf("Could not load the request") !== 0) {
  throw new Error("the error is " + JSON.stringify(result.textContent));
}
if (!headline.children.length) {
  throw new Error("the failed poll emptied the page");
}
`)
}

// TestRequestPollKeepsRunningAfterADecision: the real request.js in
// node. When the person decides, the page stops the poll and refreshes. The
// poll must run again: the request is still pending and the page has to
// notice a decision by another approver.
func TestRequestPollKeepsRunningAfterADecision(t *testing.T) {
	t.Parallel()
	runNode(t, refreshRequestHarness+harnessRequestJS+`
__domReady();
await wait();

if (__pollActive() !== 1) {
  throw new Error("the page does not poll the request (" + __pollActive() + ")");
}

// The person approves: the page stops the poll and refreshes.
__click("approve");
await wait();

if (__pollActive() !== 1) {
  throw new Error("the poll was not armed again after the decision (" + __pollActive() + ")");
}

// The next poll brings the same data: the page is left alone and the poll
// keeps running.
__poll()();
await wait();
if (__pollActive() !== 1) {
  throw new Error("the poll stopped after a poll that changed nothing (" + __pollActive() + ")");
}
`)
}

// TestRequestPollKeepsRunningAfterAFailedRefresh: the refresh that
// follows a decision cannot read the inbox. The page keeps what it shows and
// the poll runs again: the request is still pending.
func TestRequestPollKeepsRunningAfterAFailedRefresh(t *testing.T) {
	t.Parallel()
	runNode(t, refreshRequestHarness+harnessRequestJS+`
__domReady();
await wait();

// The inbox cannot be read from now on.
globalThis.__failInbox = true;

// The person approves: the page stops the poll and refreshes; the refresh
// cannot read the inbox.
__click("approve");
await wait();

if (__pollActive() !== 1) {
  throw new Error("the poll was not armed again after the failed refresh (" + __pollActive() + ")");
}
`)
}

// The Inbox lists must have a stable order, and a handler must write
// its response exactly once.
//
// 1. The Inbox page redraws whenever the JSON it fetches changes,
//     so a list whose order depends on the map iteration makes the page
//     redraw every 3 s. Every list of the Inbox page is now sorted with a
//     total order: the timestamp first, the ID as the tie-break.
//  2. The server log showed "http: superfluous response.WriteHeader call"
//     from writeJSON: the charter list wrote its response after the session
//     check had already written one. Every path writes exactly one response
//     now.

// orderOneResponseRecorder is an httptest.ResponseRecorder that fails the
// test when the handler writes a second status (the "superfluous
// response.WriteHeader call" of the server log).
type orderOneResponseRecorder struct {
	*httptest.ResponseRecorder
	t        *testing.T
	statuses []int
}

func (rec *orderOneResponseRecorder) WriteHeader(code int) {
	rec.statuses = append(rec.statuses, code)
	if len(rec.statuses) > 1 {
		rec.t.Errorf("the handler wrote a second status (%d) after %d", code, rec.statuses[0])
	}
	rec.ResponseRecorder.WriteHeader(code)
}

// orderBody calls the given path and returns the status code and the raw
// body (the raw bytes: they must be the same from call to call).
func orderBody(t *testing.T, h http.Handler, path, cookie, token string) (int, string) {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// orderStable calls the path ten times and returns the first body. It fails
// the test when two calls answer differently (the order of a list must not
// change from call to call).
func orderStable(t *testing.T, h http.Handler, path, cookie, token string) string {
	t.Helper()
	code, first := orderBody(t, h, path, cookie, token)
	if code != 200 {
		t.Fatalf("%s: status %d", path, code)
	}
	for i := 0; i < 9; i++ {
		code, got := orderBody(t, h, path, cookie, token)
		if code != 200 {
			t.Fatalf("%s: call %d: status %d", path, i+2, code)
		}
		if got != first {
			t.Fatalf("%s: call %d answered a different body:\ncall 1:\n%s\ncall %d:\n%s", path, i+2, first, i+2, got)
		}
	}
	return first
}

// orderIDs returns the IDs of a summary list of the inbox response.
func orderIDs(t *testing.T, list any) []string {
	t.Helper()
	items, ok := list.([]any)
	if !ok {
		t.Fatalf("summary list: not an array: %#v", list)
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("summary: not an object: %#v", item)
		}
		id, _ := m["id"].(string)
		out = append(out, id)
	}
	return out
}

// orderSortedIDs returns the given IDs in ascending order (the tie-break of
// the lists: the ID breaks a tie of timestamps).
func orderSortedIDs(ids []string) []string {
	out := append([]string(nil), ids...)
	sort.Strings(out)
	return out
}

// TestInboxOrderIsStable: three requests created in the same second must
// not make the inbox answer in a different order from call to call. The
// request ID is the tie-break, so the order of the list is the same every
// time.
func TestInboxOrderIsStable(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-ui13-inbox-")
	cookie := signinSoftPasskey(t, env, h, reg)

	// A fixed clock: the three requests are created in the same second, so
	// their timestamps cannot order them.
	fixed := time.Unix(1700000000, 0)
	env.srv.SetNow(func() time.Time { return fixed })

	var ids []string
	for i := 0; i < 3; i++ {
		code, out := createRequest(t, env, h, map[string]any{"reason": fmt.Sprintf("same second %d", i)})
		if code != 201 {
			t.Fatalf("create %d: status %d body %v", i, code, out)
		}
		id, _ := out["id"].(string)
		if id == "" {
			t.Fatalf("create %d: no id in %v", i, out)
		}
		ids = append(ids, id)
	}
	want := orderSortedIDs(ids)

	// The pending list: ten calls, one body.
	body := orderStable(t, h, "/api/inbox", cookie, "")
	var inbox map[string]any
	if err := json.Unmarshal([]byte(body), &inbox); err != nil {
		t.Fatalf("inbox: bad JSON: %v", err)
	}
	if got := orderIDs(t, inbox["pending"]); !reflect.DeepEqual(got, want) {
		t.Errorf("pending = %v, want %v", got, want)
	}

	// The recent list: the three requests are decided in the same second,
	// so the decision time cannot order them either.
	for _, id := range ids {
		grantBytes, _ := getGrant(t, env, h, id)
		gbDigest := sha256.Sum256(grantBytes)
		assertion := buildAssertionChallenge(t, reg, "cred-ui13-inbox-", grant.DenyChallenge(gbDigest[:]))
		code, out := postAssertion(t, env, h, id, "/deny", assertion)
		if code != 200 {
			t.Fatalf("deny %s: status %d body %v", id, code, out)
		}
	}
	body = orderStable(t, h, "/api/inbox", cookie, "")
	inbox = nil
	if err := json.Unmarshal([]byte(body), &inbox); err != nil {
		t.Fatalf("inbox: bad JSON: %v", err)
	}
	if got := orderIDs(t, inbox["recent"]); !reflect.DeepEqual(got, want) {
		t.Errorf("recent = %v, want %v", got, want)
	}
}

// TestChartersOrderIsStable: three charters created in the same second
// must not make the charter list (the Inbox page shows the charters too)
// answer in a different order from call to call.
func TestChartersOrderIsStable(t *testing.T) {
	t.Parallel()
	env := setupCharterServer(t)
	h := env.srv.Routes()
	cookie := signinSoftPasskey(t, env, h, env.bootstrapPasskey)

	fixed := time.Unix(1700000000, 0)
	env.srv.SetNow(func() time.Time { return fixed })

	var ids []string
	for i := 0; i < 3; i++ {
		code, out := env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
			"rules":       []string{"web-access"},
			"max_workers": 5,
			"hours":       2,
			"reason":      fmt.Sprintf("same second %d", i),
		})
		if code != 201 {
			t.Fatalf("create charter %d: status %d body %v", i, code, out)
		}
		id, _ := out["id"].(string)
		if id == "" {
			t.Fatalf("create charter %d: no id in %v", i, out)
		}
		ids = append(ids, id)
	}

	body := orderStable(t, h, "/api/charters", cookie, "")
	var list []map[string]any
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatalf("charters: bad JSON: %v", err)
	}
	got := make([]string, 0, len(list))
	for _, ch := range list {
		id, _ := ch["id"].(string)
		got = append(got, id)
	}
	want := orderSortedIDs(ids)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("charters = %v, want %v", got, want)
	}
}

// TestProposalsOrderIsStable: three proposals created in the same second
// must not make the proposal list (the Inbox page shows the proposals too)
// answer in a different order from call to call.
func TestProposalsOrderIsStable(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t)
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	fixed := time.Unix(1700000000, 0)
	env.srv.SetNow(func() time.Time { return fixed })

	var ids []string
	for i := 0; i < 3; i++ {
		ids = append(ids, createProposal(t, env, h, cookie, fmt.Sprintf("ui13-%d", i)))
	}

	body := orderStable(t, h, "/api/policy/proposals", cookie, "")
	var list []map[string]any
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatalf("proposals: bad JSON: %v", err)
	}
	got := make([]string, 0, len(list))
	for _, p := range list {
		id, _ := p["id"].(string)
		got = append(got, id)
	}
	want := orderSortedIDs(ids)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("proposals = %v, want %v", got, want)
	}
}

// TestChartersWriteOneResponse: the charter list writes exactly one
// response on every path. Before the fix the session check wrote a 401 and
// the handler wrote its answer on top of it ("http: superfluous
// response.WriteHeader call ... writeJSON" in the server log).
func TestChartersWriteOneResponse(t *testing.T) {
	t.Parallel()
	env := setupCharterServer(t)
	h := env.srv.Routes()
	cookie := signinSoftPasskey(t, env, h, env.bootstrapPasskey)

	// A charter, so the agent has one to list.
	code, out := env.post(t, h, "POST", "/api/charters", env.token, map[string]any{
		"rules":       []string{"web-access"},
		"max_workers": 5,
		"hours":       2,
		"reason":      "one response",
	})
	if code != 201 {
		t.Fatalf("create charter: status %d body %v", code, out)
	}
	id, _ := out["id"].(string)

	// Without any credential: one 401.
	rec := &orderOneResponseRecorder{ResponseRecorder: httptest.NewRecorder(), t: t}
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/charters", nil))
	if len(rec.statuses) != 1 {
		t.Fatalf("without a session: %d statuses written, want 1", len(rec.statuses))
	}
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("without a session: status %d, want 401", rec.Code)
	}

	// With a session: one 200 and the charter.
	rec = &orderOneResponseRecorder{ResponseRecorder: httptest.NewRecorder(), t: t}
	req := httptest.NewRequest("GET", "/api/charters", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	h.ServeHTTP(rec, req)
	if len(rec.statuses) != 1 {
		t.Fatalf("with a session: %d statuses written, want 1", len(rec.statuses))
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("with a session: status %d, want 200", rec.Code)
	}
	var list []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("charters: bad JSON: %v", err)
	}
	if len(list) != 1 || list[0]["id"] != id {
		t.Errorf("with a session: list = %v, want the charter %s", list, id)
	}

	// With the agent's token: one 200 and the agent's own charter.
	rec = &orderOneResponseRecorder{ResponseRecorder: httptest.NewRecorder(), t: t}
	req = httptest.NewRequest("GET", "/api/charters", nil)
	req.Header.Set("Authorization", "Bearer "+env.token)
	h.ServeHTTP(rec, req)
	if len(rec.statuses) != 1 {
		t.Fatalf("with the agent token: %d statuses written, want 1", len(rec.statuses))
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("with the agent token: status %d, want 200", rec.Code)
	}
	list = nil
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("charters: bad JSON: %v", err)
	}
	if len(list) != 1 || list[0]["id"] != id {
		t.Errorf("with the agent token: list = %v, want the charter %s", list, id)
	}
}
