package server_test

import (
	_ "embed"
	"strings"
	"testing"
)

// polishRealApp returns node source that defines the real helpers of app.js
// (displayState, chipForState, the audit words and friendlyErrorText with its
// table) as globals, so a page script under test uses the shipped code and
// not a copy.
func polishRealApp(t *testing.T) string {
	t.Helper()
	a := strings.Index(srcAppJS, "// REVOKED_CODES")
	b := strings.Index(srcAppJS, "// meta returns")
	c := strings.Index(srcAppJS, "let ERROR_WORDS")
	d := strings.Index(srcAppJS, "// ajaShow sets")
	if a < 0 || b < a || c < 0 || d < c {
		t.Fatal("app.js: the markers of the shared helpers moved")
	}
	return "const __real = (() => {\n" + srcAppJS[a:b] + "\n" + srcAppJS[c:d] + "\n" +
		refreshFunc(t, srcAppJS, "friendlyErrorText") + "\n" +
		"return { displayState, chipForState, auditEventWords, auditErrorWords, friendlyErrorText, AUDIT_EVENT_WORDS };\n})();\n" +
		"globalThis.displayState = __real.displayState;\n" +
		"globalThis.chipForState = __real.chipForState;\n" +
		"globalThis.auditEventWords = __real.auditEventWords;\n" +
		"globalThis.auditErrorWords = __real.auditErrorWords;\n" +
		"globalThis.friendlyErrorText = __real.friendlyErrorText;\n" +
		// A harness may declare its own function of this name: replace it.
		"if (friendlyErrorText !== __real.friendlyErrorText) { friendlyErrorText = __real.friendlyErrorText; }\n"
}

// A failed request whose failure is a revocation reads "revoked"; a real
// failure stays "failed"; the code of an audit event is never shown with an
// underscore.
func TestPolishSharedWords(t *testing.T) {
	t.Parallel()
	runNode(t, polishRealApp(t)+`
const eq = (a, b, what) => { if (a !== b) { throw new Error(what + ": got " + JSON.stringify(a) + ", want " + JSON.stringify(b)); } };
for (const code of ["agent_suspended", "agent_removed", "charter_revoked", "charter_expired", "charter_ended"]) {
  eq(displayState("failed", code), "revoked", code);
}
for (const code of ["k8s_error", "aws_sts_error", "operator_rejected", "operator_rejected:no", "internal", "", undefined, null]) {
  eq(displayState("failed", code), "failed", String(code));
}
eq(displayState("approved", "agent_suspended"), "approved", "only failed turns into revoked");
eq(chipForState("revoked"), "revoked", "chip class");

// Every event the request page can show has words.
for (const ev of ["requested", "request_refused", "approved", "denied", "expired", "cancelled", "auto_approved",
  "approval_recorded", "approve_failed", "issued", "issue_failed", "issue_discarded", "cleaned", "revoked",
  "revoke_unsupported", "standing_used", "charter_revoked", "charter_expired", "agent_suspended", "agent_removed"]) {
  if (!Object.prototype.hasOwnProperty.call(__real.AUDIT_EVENT_WORDS, ev)) { throw new Error("no words for event " + ev); }
  if (auditEventWords(ev).indexOf("_") >= 0) { throw new Error("underscore in the words of " + ev); }
}
eq(auditErrorWords("agent_suspended"), "The agent was suspended", "error words");
eq(auditErrorWords("brand_new_code"), "Brand new code", "unknown code");
eq(auditEventWords("brand_new_event"), "Brand new event", "unknown event");
eq(auditErrorWords("aws_error: issue interrupted"), "The server could not create the AWS credentials: issue interrupted", "code with detail");
eq(auditErrorWords("request is denied after STS returned; credentials discarded"), "request is denied after STS returned; credentials discarded", "a sentence stays");
eq(friendlyErrorText("stale"), "The policy changed after this was proposed. Propose the change again.", "stale words");
`)
}

const polishProposalPage = `
for (const id of ["proposal-by", "proposal-when", "proposal-summary-line", "proposal-id", "proposal-chip",
  "proposal-headline", "approvals-line", "approvals-who", "countdown-row", "countdown-deadline", "actions",
  "actions-spacer", "cannot-approve", "result", "approve", "deny", "proposal-diff", "proposal-diffstat"]) {
  globalThis.__els[id] = mkEl("div");
}
globalThis.__els["result"].hidden = true;
globalThis.__els["proposal-chip"].className = "chip chip-pending";
for (const id of ["proposal-by", "proposal-when", "proposal-summary-line"]) {
  const dt = mkEl("dt");
  dt.textContent = "label of " + id;
  globalThis.__els[id].previousElementSibling = dt;
}
const diffCard = mkEl("div");
diffCard.className = "prop-diff";
globalThis.getPasskey = () => Promise.resolve({ id: "c" });
globalThis.postAssertion = () => Promise.resolve(globalThis.__decision);
globalThis.__pending = true;
globalThis.fetch = (url) => {
  const u = String(url);
  const ok = (v) => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(v) });
  if (u.indexOf("/api/policy?text=") === 0) { return ok({ text: "a\nb" }); }
  if (u === "/api/policy/proposals") {
    return ok(globalThis.__pending ? [{ id: "req-1", approvals: [], need: 1, can_approve: true }] : []);
  }
  if (u === "/api/policy/proposals/req-1/grant") {
    const bytes = new TextEncoder().encode(JSON.stringify({ id: "req-1", proposed_by: "gracie",
      summary: "Add a team", text: "a\nc", created_at: 1700000000, approval_expires_at: 1700000900 }));
    return Promise.resolve({ ok: true, status: 200, arrayBuffer: () => Promise.resolve(bytes.buffer) });
  }
  if (u === "/api/policy/proposals/req-1") { return ok({ id: "req-1", state: globalThis.__endState || "denied", denied_by: "alex" }); }
  return Promise.reject(new Error("unmocked url: " + u));
};
`

// The AWS "cleaned" event does not talk about a cluster; the K8s one does.
func TestCleanedWordsByKind(t *testing.T) {
	t.Parallel()
	runNode(t, polishRealApp(t)+`
const aws = auditEventWords("cleaned", "aws");
if (/cluster/i.test(aws)) { throw new Error("aws: " + aws); }
if (!/cluster/.test(auditEventWords("cleaned", "k8s"))) { throw new Error("k8s lost its words"); }
if (auditEventWords("cleaned") !== auditEventWords("cleaned", "k8s")) { throw new Error("default changed"); }
`)
}

// The Recent and History tables share one time formatter; a request that
// expired while pending shows "expired", never a blank cell.
func TestDecidedWhen(t *testing.T) {
	t.Parallel()
	app := srcAppJS
	src := refreshFunc(t, app, "tzName") + "\n" + refreshFunc(t, app, "fmtWhen") + "\n" +
		refreshFunc(t, app, "fmtWhenTitle") + "\n" + refreshFunc(t, app, "decidedWhenSpan") + "\n"
	runNode(t, `
globalThis.document = { createElement: () => ({ className: "", textContent: "", title: "" }) };
`+src+`
const eq = (a, b, what) => { if (a !== b) { throw new Error(what + ": got " + JSON.stringify(a) + ", want " + JSON.stringify(b)); } };
const ts = 1700000000;
const done = decidedWhenSpan({ state: "approved", decided_at: ts });
eq(done.textContent, fmtWhen(ts), "decided time");
eq(done.title, fmtWhenTitle(ts), "decided title");
const exp = decidedWhenSpan({ state: "expired", approval_expires_at: ts });
eq(exp.textContent, "expired " + fmtWhen(ts), "expired with a time");
eq(decidedWhenSpan({ state: "expired" }).textContent, "expired", "expired with no time");
eq(decidedWhenSpan({ state: "denied" }), null, "nothing to show");
`)
}

// A cancelled passkey prompt (charter, request and proposal pages) restores
// the buttons and says so neutrally; it is not an error and does not hide
// the decision bar. The helpers are shared in app.js.
func TestCancel(t *testing.T) {
	t.Parallel()
	runNode(t, refreshFunc(t, srcAppJS, "isCancelled")+`
for (const e of [{ name: "NotAllowedError" }, { name: "AbortError" }, "NotAllowedError: x"]) {
  if (!isCancelled(e)) { throw new Error("not cancelled: " + JSON.stringify(e)); }
}
for (const e of [{ name: "TypeError" }, "boom", null]) {
  if (isCancelled(e)) { throw new Error("cancelled: " + JSON.stringify(e)); }
}
`)
}

// TestFmtWhenFullFormatsTodayYesterdayAndDates: the shared timestamp helper
// answers "today HH:MM", "yesterday HH:MM" and "d Mon HH:MM" for older
// times (the request timeline and audit rows use it), "" for a value that is
// not a time.
func TestFmtWhenFullFormatsTodayYesterdayAndDates(t *testing.T) {
	t.Parallel()
	runNode(t, refreshFunc(t, srcAppJS, "fmtWhenFull")+`
const at = (daysAgo, h, m) => {
  const d = new Date();
  d.setDate(d.getDate() - daysAgo);
  d.setHours(h, m, 0, 0);
  return d.getTime();
};
const check = (got, want) => { if (got !== want) { throw new Error("got " + JSON.stringify(got) + ", want " + JSON.stringify(want)); } };
check(fmtWhenFull(at(0, 9, 5)), "today 09:05");
check(fmtWhenFull(at(1, 23, 40)), "yesterday 23:40");
const old = new Date(at(5, 14, 32));
const months = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];
check(fmtWhenFull(old.getTime()), old.getDate() + " " + months[old.getMonth()] + " 14:32");
check(fmtWhenFull("not a time"), "");
`)
}

// Tests for (the batch-3 browser check): the home page and the invite
// refusal.
//
//  1. The desktop "How aja works" card was empty: the steps sit inside a
//     <details> whose <summary> is hidden from 1100px, so the closed
//     details hid the steps with it.
//  2. The "Turn on notifications" checklist item never ticked without an
//     access token, but the token is optional.
//  3. The "Show" toggle of the completed checklist was not remembered.
//  4. On a phone the side column showed the numbers row and the checklist
//     (which pushed the pending requests below the fold) and the
//     "How aja works" heading repeated the link below it.
//  5. On a phone the completed checklist showed a "Setup complete" line.
//  6. The refusal of an invite (403 not_an_admin) had no words.
//
// The static tests read the scripts, the stylesheet and the template; the
// DOM tests drive the real inbox.js in node (the inbox refresh
// harness).

// homeDom is the DOM mock the inbox.js test drives: the elements of the
// page, the globals app.js provides and a localStorage that keeps what the
// page remembers. The media queries are answered from __media, so the test
// can pretend to be a phone (or a wide screen).
const homeDom = `
globalThis.__all = [];
globalThis.__els = {};
globalThis.__store = {};
globalThis.__media = {
  "(min-width: 1100px)": { matches: true, listeners: [] },
  "(max-width: 699px)": { matches: false, listeners: [] },
};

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
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; },
    querySelectorAll(sel) { return descendants(this).filter((el) => matchSel(el, sel)); },
    listeners: {},
    addEventListener: function (type, fn) {
      (this.listeners[type] = this.listeners[type] || []).push(fn);
    },
  };
  e.classList = {
    add: function (...names) {
      const cur = String(e.className || "").split(/\s+/).filter(Boolean);
      for (const n of names) { if (cur.indexOf(n) === -1) { cur.push(n); } }
      e.className = cur.join(" ");
    },
    remove: function (...names) {
      const cur = String(e.className || "").split(/\s+/).filter(Boolean);
      e.className = cur.filter((c) => names.indexOf(c) === -1).join(" ");
    },
    toggle: function (name) { if (this.contains(name)) { this.remove(name); } else { this.add(name); } },
    contains: function (name) { return String(e.className || "").split(/\s+/).indexOf(name) !== -1; },
  };
  globalThis.__all.push(e);
  return e;
}

// The elements of the inbox page (the side column is filled by the script).
for (const id of ["inbox-side", "needs-list", "waiting-list", "recent-list", "standing-list",
                  "charter-waiting-list", "charter-active-list", "needs-empty",
                  "needs-hint", "inbox-error", "charter-waiting-title",
                  "charter-waiting-hint", "charter-active-title"]) {
  globalThis.__els[id] = mkEl("div");
}
globalThis.__els["inbox-error"].hidden = true;

globalThis.document = {
  getElementById: (id) => {
    if (globalThis.__els[id]) { return globalThis.__els[id]; }
    for (const el of globalThis.__all) {
      if (el.id === id) { return el; }
      const found = descendants(el).filter((c) => c.id === id)[0];
      if (found) { return found; }
    }
    return null;
  },
  createElement: (name) => mkEl(name),
  createTextNode: (text) => ({ nodeType: 3, textContent: String(text), parent: null, children: [] }),
  querySelectorAll: (sel) => globalThis.__all.filter((el) => matchSel(el, sel)),
  querySelector: (sel) => globalThis.__all.filter((el) => matchSel(el, sel))[0] || null,
  addEventListener: (ev, fn) => { if (ev === "DOMContentLoaded") globalThis.__domReady = fn; },
  visibilityState: "visible",
};

globalThis.localStorage = {
  getItem: (k) => (k in globalThis.__store ? globalThis.__store[k] : null),
  setItem: (k, v) => { globalThis.__store[k] = String(v); },
  removeItem: (k) => { delete globalThis.__store[k]; },
};

globalThis.meta = (k) => (k === "person" ? "gracie" : "");
function plural(n, one, many) { return n === 1 ? one : many; }
function fmtDuration(s) { return String(s); }
function fmtWhen(t) { return String(t); }
function fmtWhenFull(t) { return String(t); }
function fmtWhenTitle(t) { return String(t); }
function fmtRelative(t) { return String(t); }
function fmtCountdown(r) { return String(r); }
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
function friendlyErrorText(code) { return String(code || ""); }
function reauthLink() { return document.createElement("span"); }
globalThis.__toasts = [];

globalThis.window = {
  ajaShow: function (el, text) { el.textContent = text; el.hidden = !text; },
  location: { href: "" },
  ajaTabs: { setCount: function () {} },
  matchMedia: function (q) {
    const m = globalThis.__media[q];
    if (!m) { throw new Error("no media query " + q); }
    return {
      get matches() { return m.matches; },
      addEventListener: function (type, fn) { if (type === "change") { m.listeners.push(fn); } },
      addListener: function (fn) { m.listeners.push(fn); },
    };
  },
};
globalThis.ajaTabs = globalThis.window.ajaTabs;

// The intervals are captured, not run: the test triggers the refresh itself.
globalThis.__intervals = [];
globalThis.setInterval = function (fn, ms) {
  const timer = { fn: fn, ms: ms, active: true };
  globalThis.__intervals.push(timer);
  return timer;
};
globalThis.clearInterval = function (timer) { if (timer) { timer.active = false; } };

globalThis.__click = function (id) {
  const target = globalThis.document.getElementById(id);
  if (!target) { throw new Error("no element " + id); }
  const handlers = (target.listeners && target.listeners.click) || [];
  for (const h of handlers) { h({ currentTarget: target, target: target }); }
};

globalThis.wait = () => new Promise((r) => setTimeout(r, 30));

// The answers of the server: a request, a policy with a team and a rule, a
// connected host and a notification channel WITHOUT an access token (the
// token is optional).
globalThis.__prefs = { ntfy: { server: "https://ntfy.example.com", topic: "gracie", has_token: false } };
globalThis.__catalog = { hosts: [{ name: "web1" }], clusters: [] };
globalThis.fetch = (url) => {
  const u = String(url);
  const copy = (v) => JSON.parse(JSON.stringify(v));
  if (u === "/api/inbox") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({
      pending: [{ id: "req-1", agent: "worker-1", kind: "ssh", host: "web1", login: "deploy",
                  command: "systemctl restart nginx", ttl_seconds: 900, reason: "restart",
                  state: "pending", created_at: 1700000000, approval_expires_at: 1700000900,
                  risk: "medium", can_approve: true, approvals: [] }],
      recent: [],
    }) });
  }
  if (u === "/api/policy/proposals" || u === "/api/standing" || u === "/api/charters") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve([]) });
  }
  if (u === "/api/policy") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({
      summary: [],
      model: { groups: [{ name: "ops", members: ["gracie"] }], rules: [{ name: "web-access" }] },
    }) });
  }
  if (u === "/api/me/notifications") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(copy(globalThis.__prefs)) });
  }
  if (u === "/api/catalog") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(copy(globalThis.__catalog)) });
  }
  if (u === "/api/me") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ person: "gracie", role: "owner", policy_approver_count: 1 }) });
  }
  return Promise.reject(new Error("unmocked url: " + u));
};
`

// homePeopleExtra is the extra DOM the People tab needs on top of homeDom:
// the invite section, the sentence and the invite list, and a fetch that
// answers with the X-Aja-Can-Invite header the server sends.
const homePeopleExtra = `
for (const id of ["people-list", "people-error", "invite-section", "invite-note", "invites-list", "invites-error",
                  "invite-name", "invite-btn", "invite-result", "invite-link",
                  "invite-expiry", "invite-msg", "copy-link"]) {
  globalThis.__els[id] = mkEl("div");
}
// The server renders the invite section hidden for everybody who is not an
// admin, and the sentence hidden as well: people.js shows one of the two.
globalThis.__els["invite-section"].hidden = true;
globalThis.__els["invite-note"].hidden = true;

globalThis.__canInvite = "0";
globalThis.fetch = (url) => {
  const u = String(url);
  if (u === "/api/people") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve([]) });
  }
  if (u === "/api/invites") {
    return Promise.resolve({
      ok: true,
      status: 200,
      headers: { get: (k) => (k === "X-Aja-Can-Invite" ? globalThis.__canInvite : null) },
      json: () => Promise.resolve([]),
    });
  }
  return Promise.reject(new Error("unmocked url: " + u));
};
`
