package server_test

import (
	"encoding/json"
	"testing"
)

// passkeysPageNode runs the real passkeys.js on the P-020 passkeys harness
// (pagePrelude). The fake server lists one passkey, answers
// POST /api/passkeys/begin with __addAllowed (a status and a body), and
// records every call in __log in order (including the browser ceremony).
func passkeysPageNode(t *testing.T, script string) {
	t.Helper()
	pageNode(t, pagePrelude+`
globalThis.__log = [];
globalThis.__addAllowed = { status: 200, body: { challenge: "Y2hhbGxlbmdl" } };
globalThis.__posted = null;
globalThis.registrationFields = () => ({ client_data_json: "cd", attestation_object: "ao" });
globalThis.__deleteDone = null;
globalThis.fetch = (url, opts) => {
  const u = String(url);
  const method = (opts && opts.method) || "GET";
  __log.push(method + " " + u);
  const reply = (status, body) => Promise.resolve({ ok: status < 400, status: status, json: () => Promise.resolve(body) });
  if (u === "/api/passkeys/begin") { return reply(__addAllowed.status, __addAllowed.body); }
  if (u === "/api/passkeys" && method === "POST") { __posted = JSON.parse(opts.body); return reply(200, {}); }
  if (u === "/api/passkeys" ) { return reply(200, [{ credential_id: "cred-1_-", name: "phone", alg: -7, created_at: 1700000000, fingerprint: "SHA256:T/7znU8XrGfh+sF63KIIZJjGarGreGNlE4LeWYbkAdo" }]); }
  if (method === "DELETE") { return new Promise((resolve) => { __deleteDone = () => resolve({ ok: false, status: 409, json: () => Promise.resolve({ error: "last_passkey" }) }); }); }
  return reply(200, { ntfy: null, allowed_hosts: [] });
};
globalThis.createPasskey = (rp, name, challenge) => {
  __log.push("ceremony " + challenge);
  return Promise.resolve({ rawId: new ArrayBuffer(1), response: {} });
};
`+harnessPasskeysJS+`
listeners.DOMContentLoaded();
await new Promise((r) => setTimeout(r, 20));
`+script)
}

// TestPasskeysAddAsksTheServerBeforeTheCeremony: adding a passkey first asks
// the server whether it is allowed now, and only then runs the browser
// ceremony; a refusal (here a stale sign-in) runs no ceremony, so no orphan
// passkey is left on the device, and the button works again.
func TestPasskeysAddAsksTheServerBeforeTheCeremony(t *testing.T) {
	t.Parallel()
	passkeysPageNode(t, `
document.getElementById("new-name").value = "laptop";
__log.length = 0;
document.getElementById("add-btn").handlers.click();
await new Promise((r) => setTimeout(r, 20));
const order = __log.join(" > ");
if (order.indexOf("POST /api/passkeys/begin > ceremony Y2hhbGxlbmdl > POST /api/passkeys") !== 0) { throw new Error("order: " + order); }
// The body carries the attestation fields and no key or credential id.
if (__posted.client_data_json !== "cd" || __posted.attestation_object !== "ao" || __posted.name !== "laptop") { throw new Error("body: " + JSON.stringify(__posted)); }
if ("credential_id" in __posted || "public_key_spki" in __posted || "alg" in __posted) { throw new Error("client key fields were sent: " + JSON.stringify(__posted)); }
`)
	passkeysPageNode(t, `
__addAllowed = { status: 403, body: { error: "reauth_required" } };
document.getElementById("new-name").value = "laptop";
__log.length = 0;
document.getElementById("add-btn").handlers.click();
await new Promise((r) => setTimeout(r, 20));
if (__log.some((l) => l.indexOf("ceremony") === 0)) { throw new Error("the ceremony ran although the server refused: " + __log); }
if (__log.some((l) => l === "POST /api/passkeys")) { throw new Error("a passkey was posted"); }
if (document.getElementById("add-btn").disabled) { throw new Error("the Add button stays disabled after a refusal"); }
`)
}

// TestPasskeysPageShowsTheFingerprint: each passkey shows the fingerprint of its
// public key, so a person can compare it with the one that the operator of a
// cluster logs for them.
func TestPasskeysPageShowsTheFingerprint(t *testing.T) {
	t.Parallel()
	passkeysPageNode(t, `
const found = [];
(function find(n) { if (n.className && String(n.className).indexOf("pk-fp") >= 0) { found.push(n); } (n.children || []).forEach(find); })(document.getElementById("passkey-body"));
if (found.length !== 1) { throw new Error("fingerprint elements: " + found.length); }
if (found[0].textContent !== "SHA256:T/7znU8XrGfh+sF63KIIZJjGarGreGNlE4LeWYbkAdo") { throw new Error("fingerprint: " + found[0].textContent); }
`)
}

// TestPasskeysRemoveConfirmSendsOneDelete: both confirm buttons are disabled
// while the DELETE is in flight, so a second tap sends nothing; they work
// again when the server refuses.
func TestPasskeysRemoveConfirmSendsOneDelete(t *testing.T) {
	t.Parallel()
	passkeysPageNode(t, `
const buttons = [];
(function find(n) { if (n.tag === "button") { buttons.push(n); } (n.children || []).forEach(find); })(document.getElementById("passkey-body"));
const yes = buttons.find((b) => b.textContent === "Yes");
const no = buttons.find((b) => b.textContent === "No");
if (!yes || !no) { throw new Error("no confirm buttons"); }
yes.handlers.click();
if (!yes.disabled || !no.disabled) { throw new Error("the confirm buttons stay enabled during the DELETE"); }
await new Promise((r) => setTimeout(r, 20));
const deletes = __log.filter((l) => l.indexOf("DELETE ") === 0);
if (deletes.length !== 1 || deletes[0] !== "DELETE /api/passkeys/cred-1_-") { throw new Error("deletes: " + deletes); }
__deleteDone();
await new Promise((r) => setTimeout(r, 20));
if (yes.disabled || no.disabled) { throw new Error("the confirm buttons stay disabled after a refusal"); }
`)
}

// TestTeamFormDescriptionInputListener: the team form description
// registers on input (v0.1.3 browser check), as the rule form does.
func TestTeamFormDescriptionInputListener(t *testing.T) {
	t.Parallel()
	policyJSON, err := json.Marshal(map[string]any{
		"version":   1,
		"canonical": "group \"ops\" {\n  members = [\"gracie\", \"alice\"]\n}\n",
		"text":      "group \"ops\" {\n  members = [\"gracie\", \"alice\"]\n}\n",
		"model": map[string]any{
			"groups": []any{map[string]any{"name": "ops", "members": []string{"gracie", "alice"}}},
			"rules":  []any{},
		},
		"summary": []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	catalogJSON, err := json.Marshal(map[string]any{
		"agents":          []string{"assistant"},
		"approver_agents": []string{"assistant"},
		"hosts":           []any{map[string]any{"name": "web1", "logins": []string{"deploy"}}},
		"clusters":        []any{},
		"ttl_ceilings":    map[string]any{"ssh": 3600, "k8s": 3600},
	})
	if err != nil {
		t.Fatal(err)
	}

	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
globalThis.__policy = `+string(policyJSON)+`;
globalThis.__catalog = `+string(catalogJSON)+`;
globalThis.fetch = (url, opts) => {
  const u = String(url);
  if (u === "/api/policy") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(globalThis.__policy) });
  }
  if (u === "/api/catalog") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(globalThis.__catalog) });
  }
  if (u === "/api/people") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve([]) });
  }
  if (u === "/api/policy/proposals") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve([]) });
  }
  if (u === "/api/policy/check") {
    const body = JSON.parse(String(opts.body));
    const text = body && body.text ? String(body.text) : "";
    return Promise.resolve({
      ok: true,
      status: 200,
      json: () => Promise.resolve({ ok: true, text: text, summary: [] }),
    });
  }
  throw new Error("unmocked url: " + u);
};

__domReady();
await new Promise((r) => setTimeout(r, 100));

// The person opens the New team form: the description field registers
// an "input" listener, so Review appears as it is typed, not on blur.
els["tab-teams"] = { hidden: false };
document.getElementById("new-team").click();
await new Promise((r) => setTimeout(r, 50));
const form = document.getElementById("form-body");
const inputsDump = JSON.stringify(form.querySelectorAll("INPUT").map((i) => i.placeholder + "|" + i.type) .concat([form.children.length]));
const desc = form.querySelectorAll("INPUT").find((i) => i.placeholder === "What is this team for?");
if (!desc) {
  throw new Error("the team form has no description field: " + inputsDump);
}
const listeners = (desc._listeners && desc._listeners["input"]) || [];
if (listeners.length === 0) {
  throw new Error("the description field of the team form has no input listener");
}
`)
}

// TestPasskeySelfRemove: removing a passkey drops its row at once, and
// when the removal ended the session (the next call answers 401) the page
// goes to sign in instead of keeping the row.
func TestPasskeySelfRemove(t *testing.T) {
	t.Parallel()
	ruleFormNode(t, `
const listeners = {};
function mkEl(tag) {
  const el = { tagName: tag, children: [], parentNode: null, attrs: {}, classList: { add() {}, remove() {} }, _l: {}, hidden: false, value: "",
    appendChild(c) { c.parentNode = el; el.children.push(c); return c; },
    removeChild(c) { el.children = el.children.filter((x) => x !== c); c.parentNode = null; return c; },
    get firstChild() { return el.children[0] || null; },
    setAttribute(n, v) { el.attrs[n] = v; },
    addEventListener(ev, f) { (el._l[ev] = el._l[ev] || []).push(f); },
    click() { (el._l.click || []).forEach((f) => f({ preventDefault() {} })); },
  };
  let text = "";
  Object.defineProperty(el, "textContent", { get() { return text; }, set(v) { text = v; if (v === "") el.children = []; } });
  return el;
}
const byId = {};
for (const id of ["passkey-body", "passkeys-error", "add-form", "add-btn", "add-result", "new-name", "notify-view"]) byId[id] = mkEl("div");
globalThis.document = {
  getElementById: (id) => byId[id] || null,
  createElement: mkEl,
  addEventListener(ev, f) { listeners[ev] = f; },
  querySelector: () => null,
};
globalThis.window = { location: { href: "" }, ajaShow() {} };
globalThis.meta = () => "localhost";
globalThis.fmtWhen = () => "now";
globalThis.fmtWhenTitle = () => "now";
globalThis.friendlyErrorText = (e) => String(e);
let ended = false;
const pks = [{ credential_id: "a", name: "laptop", alg: -7 }, { credential_id: "b", name: "phone", alg: -7 }];
globalThis.fetch = (url, opts) => {
  const u = String(url);
  if (opts && opts.method === "DELETE") {
    ended = true;
    pks.shift();
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ state: "removed" }) });
  }
  if (u === "/api/passkeys") {
    if (ended) return Promise.resolve({ ok: false, status: 401, json: () => Promise.resolve({ error: "unauthorized" }) });
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(pks) });
  }
  return Promise.resolve({ ok: false, status: 401, json: () => Promise.resolve({}) });
};
`+harnessPasskeysJS+`
listeners.DOMContentLoaded();
await new Promise((r) => setTimeout(r, 20));
const body = byId["passkey-body"];
if (body.children.length !== 2) throw new Error("rows before: " + body.children.length);
// Click Remove, then Yes, on the first row.
const row = body.children[0];
const actions = row.children[3];
const confirm = actions.children[1];
const yes = confirm.children[2];
yes.click();
await new Promise((r) => setTimeout(r, 20));
if (body.children.includes(row)) throw new Error("the removed row is still in the table");
if (window.location.href !== "/signin?next=/settings") throw new Error("not sent to sign in: " + window.location.href);
`)
}

// TestAddPasskeyTwiceInARow: the Add button is enabled again after a
// successful add (and the list is reloaded), so a second add works.
func TestAddPasskeyTwiceInARow(t *testing.T) {
	t.Parallel()
	script := pagePrelude + `
let posts = 0, lists = 0;
globalThis.fetch = (url, opts) => {
  if (opts && opts.method === "POST") { if (url === "/api/passkeys") posts++; return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({}) }); }
  if (url === "/api/passkeys") lists++;
  return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(url === "/api/passkeys" ? [] : { ntfy: null, allowed_hosts: [] }) });
};
globalThis.createPasskey = () => Promise.resolve({ rawId: new ArrayBuffer(1), response: {} });
globalThis.registrationFields = () => ({ client_data_json: "cd", attestation_object: "ao" });
` + harnessPasskeysJS + `
listeners.DOMContentLoaded();
await new Promise((r) => setTimeout(r, 20));
const btn = document.getElementById("add-btn");
const name = document.getElementById("new-name");
const before = lists;
for (let i = 0; i < 2; i++) {
  name.value = "key" + i;
  btn.handlers.click();
  await new Promise((r) => setTimeout(r, 20));
  assert(btn.disabled === false, "button still disabled after add " + i);
  assert(posts === i + 1, "post " + i + " not made");
}
assert(lists === before + 2, "list not refreshed after each add");
`
	pageNode(t, script)
}
