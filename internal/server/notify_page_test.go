package server_test

import (
	_ "embed"
	"strconv"
	"testing"
)

// notifyUIDom is a small DOM mock for the Notifications card of Your
// settings: the four elements of the card, click events, and a fetch that
// answers the notification endpoints. The test sets __testStatus and
// __testBody to choose what Send test gets.
const notifyUIDom = `
globalThis.__roots = {};
function walk(node, fn) {
  fn(node);
  for (const c of node.children || []) { walk(c, fn); }
}
function mkEl(tag) {
  const e = {
    tagName: String(tag || "DIV").toUpperCase(),
    className: "", id: "", value: "", hidden: false, disabled: false,
    children: [], parentNode: null, listeners: {}, classList: { add() {}, remove() {} },
    _text: "",
    get textContent() {
      return this.children.length > 0 ? this.children.map((c) => c.textContent).join("") : this._text;
    },
    set textContent(v) {
      for (const c of this.children) { c.parentNode = null; }
      this.children = []; this._text = String(v);
    },
    get firstChild() { return this.children[0] || null; },
    appendChild(c) { this.children.push(c); c.parentNode = this; return c; },
    removeChild(c) {
      const i = this.children.indexOf(c);
      if (i >= 0) { this.children.splice(i, 1); c.parentNode = null; }
      return c;
    },
    insertBefore(c, ref) {
      const i = ref ? this.children.indexOf(ref) : -1;
      if (i >= 0) { this.children.splice(i, 0, c); } else { this.children.push(c); }
      c.parentNode = this; return c;
    },
    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
    querySelectorAll(sel) {
      const out = [];
      for (const c of this.children) { walk(c, (n) => { if (n.tagName === sel.toUpperCase()) { out.push(n); } }); }
      return out;
    },
    focus() {},
    click() { for (const fn of this.listeners.click || []) { fn(); } },
  };
  return e;
}
for (const id of ["notify-view", "notify-form", "notify-help", "notify-error"]) {
  const e = mkEl("div"); e.id = id; globalThis.__roots[id] = e;
}
globalThis.document = {
  getElementById(id) {
    if (globalThis.__roots[id]) { return globalThis.__roots[id]; }
    let found = null;
    for (const r of Object.values(globalThis.__roots)) { walk(r, (n) => { if (n.id === id) { found = n; } }); }
    return found;
  },
  createElement: (t) => mkEl(t),
  createTextNode: (x) => ({ textContent: String(x), children: [] }),
  addEventListener(ev, fn) { if (ev === "DOMContentLoaded") { globalThis.__domReady = fn; } },
};
globalThis.window = { ajaShow() {}, location: { href: "" } };
Object.defineProperty(globalThis, "navigator", { value: {}, configurable: true });
globalThis.meta = () => "";
globalThis.reauthLink = () => mkEl("span");
globalThis.setTimeout = () => 0;
globalThis.__saved = null;
globalThis.__testStatus = 200;
globalThis.__testBody = {};
const reply = (status, body) => Promise.resolve({ ok: status < 400, status, json: () => Promise.resolve(body) });
globalThis.fetch = (url, opts) => {
  const u = String(url);
  const m = (opts && opts.method) || "GET";
  if (u === "/api/passkeys") { return reply(200, []); }
  if (u === "/api/me/notifications" && m === "GET") {
    return reply(200, { ntfy: null, allowed_hosts: ["ntfy.example"] });
  }
  if (u === "/api/me/notifications" && m === "PUT") {
    const b = JSON.parse(opts.body);
    globalThis.__saved = { server: b.server || "https://ntfy.example", topic: b.topic, has_token: false };
    return reply(200, { ntfy: globalThis.__saved });
  }
  if (u === "/api/me/notifications" && m === "DELETE") {
    return reply(200, { ntfy: null, allowed_hosts: ["ntfy.example"] });
  }
  if (u === "/api/me/notifications/test") { return reply(globalThis.__testStatus, globalThis.__testBody); }
  return Promise.reject(new Error("unmocked " + m + " " + u));
};
globalThis.wait = () => new Promise((r) => setImmediate(r));
globalThis.ui = {
  el: (id) => document.getElementById(id),
  button(root, label) {
    const bs = document.getElementById(root).querySelectorAll("button").filter((b) => b.textContent === label);
    if (bs.length !== 1) { throw new Error(bs.length + " buttons named " + label + " in " + root); }
    return bs[0];
  },
  async click(root, label) { ui.button(root, label).click(); await wait(); await wait(); },
  async save(topic) {
    document.getElementById("notify-topic").value = topic;
    await ui.click("notify-form", "Save");
  },
  helpLines() {
    const h = document.getElementById("notify-help");
    return { text: h.querySelectorAll("p").length, copy: h.querySelectorAll("button").length };
  },
};
function check(cond, msg) { if (!cond) { throw new Error(msg); } }
`

// TestNotifyHelpShowsOnceAfterEachSave: the real passkeys.js in node. After
// Edit and Save, however many times, the "In the ntfy app" line and its Copy
// button show once, not once per save.
func TestNotifyHelpShowsOnceAfterEachSave(t *testing.T) {
	t.Parallel()
	runNode(t, notifyUIDom+srcPasskeysJS+`
__domReady();
await wait(); await wait();
await ui.save("first");
let h = ui.helpLines();
check(h.text === 1 && h.copy === 1, "after the first save: " + JSON.stringify(h));
for (let i = 0; i < 3; i++) {
  await ui.click("notify-view", "Edit");
  await ui.save("topic" + i);
  h = ui.helpLines();
  check(h.text === 1 && h.copy === 1, "after save " + (i + 2) + ": " + JSON.stringify(h));
}
const help = ui.el("notify-help");
check(!help.hidden, "the help line is hidden after a save");
check(help.textContent.indexOf("topic topic2.") !== -1, "the help line is not for the latest topic: " + help.textContent);
`)
}

// TestNotifyTestResultShowsOnlyTheLatest: the real passkeys.js in node. A
// failed test, then a successful one, leaves only the success on the page.
// Save, Edit, Remove and a new Send test each clear the old result.
func TestNotifyTestResultShowsOnlyTheLatest(t *testing.T) {
	t.Parallel()
	runNode(t, notifyUIDom+srcPasskeysJS+`
__domReady();
await wait(); await wait();
await ui.save("abc");
const err = ui.el("notify-error");
const refused = () => err.textContent.indexOf("status 403") !== -1;

// A failed test, then Edit: the old result goes.
__testStatus = 502;
__testBody = { error: "ntfy_failed", status: 403 };
await ui.click("notify-view", "Send test");
check(refused(), "no failure shown: " + err.textContent);
await ui.click("notify-view", "Edit");
check(err.textContent === "" && err.hidden, "Edit kept the old result: " + err.textContent);

// A failed test, then Edit and Save: the old result goes.
await ui.save("abc");
await ui.click("notify-view", "Send test");
check(refused(), "second failure not shown");
await ui.click("notify-view", "Edit");
await ui.save("abc2");
check(err.textContent === "", "Save kept the failed result: " + err.textContent);

// A failed test, then a good one: only the success shows.
await ui.click("notify-view", "Send test");
check(refused(), "failure not shown again");
__testStatus = 200;
__testBody = { ok: true };
await ui.click("notify-view", "Send test");
check(err.textContent.indexOf("Sent") !== -1 && !refused(), "success did not replace the failure: " + err.textContent);

// Remove clears the result too.
__testStatus = 502;
__testBody = { error: "ntfy_failed", status: 403 };
await ui.click("notify-view", "Send test");
check(refused(), "failure before Remove not shown");
await ui.click("notify-view", "Remove");
await ui.click("notify-view", "Yes");
check(err.textContent === "", "Remove kept the old result: " + err.textContent);
`)
}

// TestSendTestFailureReenablesButtons: after a failed "Send test" (any error)
// the Send test, Edit and Remove buttons work again and the error is in plain
// words.
func TestSendTestFailureReenablesButtons(t *testing.T) {
	t.Parallel()
	cases := []struct {
		status int
		body   string
		want   string
	}{
		{502, `{"error":"ntfy_failed","status":503}`, "The ntfy server refused the test message (status 503)."},
		{502, `{"error":"ntfy_failed","status":0}`, "Could not reach the ntfy server. Check the server address."},
		{409, `{"error":"no_channel"}`, "No channel is set."},
		{429, `{"error":"too_many_requests"}`, "too many tests"},
	}
	for _, c := range cases {
		t.Run(c.want, func(t *testing.T) {
			script := pagePrelude + `
globalThis.fetch = (url, opts) => {
  if (url === "/api/me/notifications/test") {
    return Promise.resolve({ ok: false, status: ` + strconv.Itoa(c.status) + `, json: () => Promise.resolve(` + c.body + `) });
  }
  return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(
    url === "/api/me/notifications"
      ? { ntfy: { server: "ntfy.example", topic: "t", has_token: false }, allowed_hosts: ["ntfy.example"] }
      : []) });
};
globalThis.createPasskey = () => Promise.resolve(null);
` + harnessPasskeysJS + `
listeners.DOMContentLoaded();
await new Promise((r) => setTimeout(r, 20));
const view = document.getElementById("notify-view");
view.querySelectorAll = () => { const out = []; walk(view, (e) => { if (e.tag === "button") out.push(e); }); return out; };
const buttons = view.querySelectorAll("button");
const test = buttons.find((b) => b.textContent === "Send test");
assert(test, "no Send test button");
test.handlers.click();
await new Promise((r) => setTimeout(r, 20));
for (const b of buttons) { assert(!b.disabled, b.textContent + " is still disabled after the failure"); }
const err = document.getElementById("notify-error");
assert(err.textContent.indexOf(` + "`" + c.want + "`" + `) >= 0, "error text: " + err.textContent);
assert(err.textContent.indexOf("status 0") < 0, "error text names status 0: " + err.textContent);
`
			pageNode(t, script)
		})
	}
}

// TestNotifyFieldsHaveLabels: every notification field gets a label that
// points at it with for=, so axe finds a name for the select and the inputs.
func TestNotifyFieldsHaveLabels(t *testing.T) {
	t.Parallel()
	script := pagePrelude + `
globalThis.fetch = (url) => Promise.resolve({ status: 200, json: () => Promise.resolve(
  url === "/api/me/notifications" ? { ntfy: null, allowed_hosts: ["ntfy.example"] } : []) });
globalThis.createPasskey = () => Promise.resolve(null);
` + harnessPasskeysJS + `
listeners.DOMContentLoaded();
await new Promise((r) => setTimeout(r, 20));
const labels = {};
const ids = {};
walk(document.getElementById("notify-form"), (e) => {
  if (e.tag === "label") labels[e.htmlFor] = e.textContent;
  if (e.id) ids[e.id] = e.tag;
});
for (const id of ["notify-server", "notify-topic", "notify-token"]) {
  assert(ids[id], id + " not rendered");
  assert(labels[id], id + " has no label for=");
}
assert(ids["notify-server"] === "select", "server is a select");
`
	pageNode(t, script)
}
