package server_test

import (
	_ "embed"
	"testing"
)

// UI-RULEFORM: the rule form's controls look like what they are.
//
//  1. "New rule" is a primary button with a "+" glyph at the top right of
//     the rules list header.
//  2. SSH / Kubernetes is a segmented control (a radiogroup of two radios):
//     the arrow keys move the choice and the chosen one is filled.
//  3. The agents are picked with a combobox instead of a list of checkboxes:
//     the chosen agents are chips, "Any agent" is a checkbox above the
//     picker and disables it, and the model carries the same values as
//     before (["*"] for any agent).
//  4. "Approvals needed" is a stepper: at least 1, at most the number of
//     distinct approvers of the chosen teams.
//
// The tests drive the real script (static/access.js) in node against a fake
// DOM (the editor harness) and read the draft's
// model out of localStorage, so the model they check is the one the page
// would propose.

// uiruleformGlobals is the fake DOM the rule form runs in: a complete
// element mock (parent tracking, removeChild/firstChild, attributes, focus,
// key events), the page's elements, and the app.js globals access.js uses.
const uiruleformGlobals = `
globalThis.__store = {};
const store = __store;
globalThis.localStorage = {
  getItem: (k) => (k in store ? store[k] : null),
  setItem: (k, v) => { store[k] = String(v); },
  removeItem: (k) => { delete store[k]; },
};
globalThis.__toasts = [];
function mkEl() {
  const e = {
    tagName: "X",
    className: "",
    classList: { add: () => {}, remove: () => {} },
    _text: "",
    get textContent() {
      if (this.children && this.children.length > 0) {
        return this.children.map((c) => c.textContent).join("");
      }
      return this._text;
    },
    set textContent(v) { this._text = String(v); this.children = []; },
    hidden: false,
    value: "",
    checked: false,
    disabled: false,
    readOnly: false,
    tabIndex: 0,
    id: "",
    style: {},
    children: [],
    parent: null,
    _listeners: {},
    _attrs: {},
    get firstChild() { return this.children[0] || null; },
    appendChild(c) { this.children.push(c); c.parent = this; return c; },
    removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) { this.children.splice(i, 1); c.parent = null; } return c; },
    addEventListener(ev, fn) { (this._listeners[ev] = this._listeners[ev] || []).push(fn); },
    removeEventListener() {},
    dispatch(ev, props) {
      const e = Object.assign({ preventDefault: () => {}, stopPropagation: () => {} }, props || {});
      (this._listeners[ev] || []).slice().forEach((fn) => fn.call(this, e));
    },
    click() { if (!this.disabled) this.dispatch("click"); },
    focus() { globalThis.__focused = this; },
    querySelectorAll(sel) {
      const out = [];
      const want = String(sel);
      const match = (n) => {
        if (want.startsWith(".")) {
          return String(n.className || "").split(/\s+/).indexOf(want.slice(1)) !== -1;
        }
        return n.tagName === want.toUpperCase();
      };
      (function walk(n) {
        for (const c of (n.children || [])) {
          if (match(c)) { out.push(c); }
          walk(c);
        }
      })(this);
      return out;
    },
    querySelector(sel) {
      const all = this.querySelectorAll(sel);
      return all.length > 0 ? all[0] : null;
    },
    insertAdjacentElement: () => {},
    remove() { if (this.parent) { this.parent.children.splice(this.parent.children.indexOf(this), 1); } },
    setAttribute(k, v) { this._attrs[k] = String(v); },
    removeAttribute(k) { delete this._attrs[k]; },
    getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; },
    scrollIntoView: () => {},
    setSelectionRange: () => {},
  };
  return e;
}
const els = {
  "draft-banner": mkEl(),
  "draft-count": mkEl(),
  "draft-review": mkEl(),
  "draft-discard": mkEl(),
  "teams-list": mkEl(),
  "rules-list-access": mkEl(),
  "proposals-list": mkEl(),
  "proposals-error": mkEl(),
  "edit": mkEl(),
  "edit-title": mkEl(),
  "edit-text": mkEl(),
  "edit-errors": mkEl(),
  "tab-edit": { hidden: true },
  "tab-rules": { hidden: false },
  "tab-changes": { hidden: true },
  "form": mkEl(),
  "form-title": mkEl(),
  "form-body": mkEl(),
  "form-actions": mkEl(),
  "review": mkEl(),
  "review-title": mkEl(),
  "review-note": mkEl(),
  "review-summary": mkEl(),
  "review-diff": mkEl(),
  "review-errors": mkEl(),
  "propose-btn": mkEl(),
  "propose-summary": mkEl(),
  "propose-result": mkEl(),
  "access-actions": mkEl(),
  "teams-error": mkEl(),
  "rules-error": mkEl(),
  "new-team": mkEl(),
  "new-rule": mkEl(),
  "edit-as-text": mkEl(),
  "check-btn": mkEl(),
  "edit-review-btn": mkEl(),
};
globalThis.document = {
  getElementById: (id) => els[id] || null,
  createElement: (name) => { const e = mkEl(); e.tagName = String(name).toUpperCase(); return e; },
  createTextNode: (text) => ({ nodeType: 3, textContent: String(text), parent: null }),
  querySelectorAll: () => [],
  addEventListener: (ev, fn) => { if (ev === "DOMContentLoaded") { globalThis.__domReady = fn; } },
};
globalThis.meta = (k) => (k === "can_change_policy" ? "1" : k === "person" ? "gracie" : "");
globalThis.window = {
  ajaShow: function (el, text) { el.textContent = text; el.hidden = !text; },
  location: { href: "", pathname: "/rules" },
  ajaTabs: { select: () => {} },
};
globalThis.ajaTabs = globalThis.window.ajaTabs;
globalThis.toast = function (text) { globalThis.__toasts.push(String(text)); };
globalThis.window.toast = globalThis.toast;
function plural(n, one, many) { return n === 1 ? one : many; }
function friendlyErrorText(code) { return code ? String(code) : ""; }
function reauthLink() {
  const s = document.createElement("span");
  s.textContent = "sign in again";
  return s;
}
function reauthResult(result) {
  result.textContent = "sign in again";
  result.hidden = false;
}
function getPasskey(rpId, challenge, allowIds) { return Promise.resolve(null); }
function postAssertion(path, cred) { return Promise.resolve({ ok: false, error: "not_used" }); }
`

// uiruleformFetch is the mock fetch: the policy, the catalog, the people and
// the pending proposals come from the mock.
const uiruleformFetch = `
globalThis.__policy = {
  version: 1,
  canonical: "group \"ops\" {\n  members = [\"gracie\", \"alice\"]\n}\n",
  text: "group \"ops\" {\n  members = [\"gracie\", \"alice\"]\n}\n",
  model: { groups: [{ name: "ops", members: ["gracie", "alice"] }], rules: [] },
  summary: ["Team ops has 2 members."],
};
globalThis.__catalog = {
  agents: ["assistant", "reviewer"],
  approver_agents: ["reviewer"],
  hosts: [],
  clusters: [{ name: "lab", namespaces: { default: { pods: ["get"] } } }],
};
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
    const body = JSON.parse(String(opts && opts.body));
    const text = body && body.text ? String(body.text) : "";
    return Promise.resolve({
      ok: true,
      status: 200,
      json: () => Promise.resolve({ ok: true, text: text, summary: [] }),
    });
  }
  throw new Error("unmocked url: " + u);
};
`

// uiruleformHelpers are the helpers the assertions share: they find the
// form's rows by their label, the elements by an attribute and the draft's
// model.
const uiruleformHelpers = `
// draftModel is the model the draft holds right now.
function draftModel() {
  const raw = localStorage.getItem("aja-poc-policy-draft/gracie");
  if (!raw) { return null; }
  return JSON.parse(raw).model;
}

// draftRule is the rule of the draft with the given name.
function draftRule(name) {
  const model = draftModel();
  if (!model) { return null; }
  return (model.rules || []).filter((r) => r.name === name)[0] || null;
}

// rows are the form's rows (each with a label and a control).
function rows(form) {
  const out = [];
  (function walk(n) {
    for (const c of (n.children || [])) {
      if (c.className === "form-row") { out.push(c); }
      walk(c);
    }
  })(form);
  return out;
}

// rowByLabel is the form row with the given label.
function rowByLabel(form, text) {
  const found = rows(form).filter((r) => r.children[0] && r.children[0].textContent === text);
  return found.length > 0 ? found[0] : null;
}

// byAttr is the first element with the given attribute value.
function byAttr(root, attr, value) {
  if (root.getAttribute && root.getAttribute(attr) === value) { return root; }
  for (const c of (root.children || [])) {
    const found = byAttr(c, attr, value);
    if (found) { return found; }
  }
  return null;
}

// findByPlaceholder finds the input with the given placeholder.
function findByPlaceholder(root, placeholder) {
  if (root.placeholder === placeholder) { return root; }
  for (const k of root.children || []) {
    const found = findByPlaceholder(k, placeholder);
    if (found) { return found; }
  }
  return null;
}

// openForm opens the new-rule form and names the rule.
async function openForm(name) {
  document.getElementById("new-rule").click();
  await new Promise((r) => setTimeout(r, 50));
  const form = document.getElementById("form-body");
  const nameRow = rowByLabel(form, "Name");
  if (!nameRow) { throw new Error("the rule form has no Name field"); }
  nameRow.children[1].value = name;
  return form;
}
`

// TestUIRuleformKindChoice: the SSH / Kubernetes choice is a segmented
// control: a radiogroup with two radios, the chosen one filled (aria-checked)
// and the arrow keys move the choice. The choice sets the kind: the model
// carries the block of the chosen kind.
func TestUIRuleformKindChoice(t *testing.T) {
	t.Parallel()
	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+`
`+uiruleformHelpers+`
__domReady();
await new Promise((r) => setTimeout(r, 100));

const form = await openForm("web-restarts");

// The radiogroup with its two radios.
const group = byAttr(form, "role", "radiogroup");
if (!group) { throw new Error("the rule form has no radiogroup for SSH / Kubernetes"); }
const radios = group.children.filter((c) => c.getAttribute("role") === "radio");
if (radios.length !== 3) {
  throw new Error("the radiogroup has " + radios.length + " radios, want 3");
}
if (radios[0].textContent !== "SSH" || radios[1].textContent !== "Kubernetes" || radios[2].textContent !== "AWS") {
  throw new Error("the radios are " + JSON.stringify(radios.map((r) => r.textContent)));
}
// SSH is the choice of a new rule.
if (radios[0].getAttribute("aria-checked") !== "true") {
  throw new Error("SSH is not the chosen radio");
}
if (radios[1].getAttribute("aria-checked") !== "false") {
  throw new Error("Kubernetes is checked while SSH is chosen");
}
// The visible label of the choice.
const kindRow = rowByLabel(form, "Kind of access");
if (!kindRow || kindRow.children[1] !== group) {
  throw new Error("the kind choice has no visible label");
}

// The panels: the SSH one shows, the Kubernetes one hides.
const panels = form.children.filter((c) => c.className === "tab-panel");
if (panels.length !== 3) { throw new Error("the rule form has " + panels.length + " kind panels"); }
if (panels[0].hidden) { throw new Error("the SSH panel is hidden"); }
if (!panels[1].hidden) { throw new Error("the Kubernetes panel shows while SSH is chosen"); }

// The arrow key moves the choice.
group.dispatch("keydown", { key: "ArrowRight" });
if (radios[1].getAttribute("aria-checked") !== "true") {
  throw new Error("ArrowRight did not move the choice to Kubernetes");
}
if (radios[0].getAttribute("aria-checked") !== "false") {
  throw new Error("ArrowRight did not uncheck SSH");
}
if (!panels[0].hidden) { throw new Error("the SSH panel still shows"); }
if (panels[1].hidden) { throw new Error("the Kubernetes panel is hidden"); }

// The choice sets the kind: the cluster of the Kubernetes panel is in the
// model as the Kubernetes block.
const cluster = panels[1].querySelectorAll("SELECT")[0];
if (!cluster) { throw new Error("the Kubernetes panel has no cluster field"); }
cluster.value = "lab";
cluster.dispatch("change");
const rule = draftRule("web-restarts");
if (!rule) { throw new Error("the new rule is not in the draft's model"); }
if (!rule.k8s || rule.k8s.cluster !== "lab") {
  throw new Error("the model has no Kubernetes block: " + JSON.stringify(rule));
}
if (rule.ssh) {
  throw new Error("the model has an SSH block for a Kubernetes rule: " + JSON.stringify(rule));
}

// ArrowLeft moves the choice back.
group.dispatch("keydown", { key: "ArrowLeft" });
if (radios[0].getAttribute("aria-checked") !== "true") {
  throw new Error("ArrowLeft did not move the choice back to SSH");
}
if (panels[0].hidden) { throw new Error("the SSH panel is hidden again"); }
if (!panels[1].hidden) { throw new Error("the Kubernetes panel still shows"); }

// The click chooses too.
radios[1].click();
if (radios[1].getAttribute("aria-checked") !== "true") {
  throw new Error("the click did not choose Kubernetes");
}
`)
}

// TestUIRuleformAgentPicker: the agents are picked with a combobox: the
// known agents are offered as a filtered list, the chosen ones are chips
// that can be removed, "Any agent" is a checkbox above the picker that
// disables it, and the model carries the same values as before.
func TestUIRuleformAgentPicker(t *testing.T) {
	t.Parallel()
	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+`
`+uiruleformHelpers+`
__domReady();
await new Promise((r) => setTimeout(r, 100));

const form = await openForm("web-restarts");
const row = rowByLabel(form, "Agents");
if (!row) { throw new Error("the rule form has no Agents field"); }
const anyInput = row.querySelectorAll("INPUT")[0];
const combo = byAttr(row, "role", "combobox");
if (!combo) { throw new Error("the agents field has no combobox"); }
const list = byAttr(row, "role", "listbox");
if (!list) { throw new Error("the agents field has no list of known agents"); }

// "Any agent" is ticked for a new rule and the picker is disabled: the rule
// covers every agent.
if (!anyInput.checked) { throw new Error("\"Any agent\" is not ticked for a new rule"); }
if (!combo.disabled) { throw new Error("the picker is not disabled while \"Any agent\" is ticked"); }

// Unticking "Any agent" enables the picker.
anyInput.checked = false;
anyInput.dispatch("change");
if (combo.disabled) { throw new Error("the picker stays disabled after \"Any agent\" is unticked"); }

// Typing filters the known agents.
combo.value = "as";
combo.dispatch("input");
const options = list.children;
if (options.length !== 1 || options[0].textContent !== "assistant") {
  throw new Error("the list offers " + JSON.stringify(options.map((o) => o.textContent)));
}
if (list.hidden) { throw new Error("the list of known agents is hidden"); }

// The arrow key moves the highlight in the list and Enter adds the agent
// that is highlighted.
combo.value = "";
combo.dispatch("input");
const all = list.children;
if (all.length !== 2) {
  throw new Error("the list offers " + all.length + " agents, want 2");
}
combo.dispatch("keydown", { key: "ArrowDown" });
if (all[1].getAttribute("aria-selected") !== "true") {
  throw new Error("the arrow key did not move the highlight");
}
if (all[0].getAttribute("aria-selected") !== "false") {
  throw new Error("the highlight did not move off the first agent");
}
combo.dispatch("keydown", { key: "Enter" });

// The agent becomes a chip and the model names it.
const chips = row.querySelectorAll(".member-chip");
if (chips.length !== 1 || chips[0].textContent.indexOf("reviewer") === -1) {
  throw new Error("the chosen agent is not a chip: " + JSON.stringify(chips.map((c) => c.textContent)));
}
// The chip can be removed with the keyboard: its button has a name.
const remove = chips[0].querySelectorAll("BUTTON")[0];
if (!remove || remove.getAttribute("aria-label") !== "Remove reviewer") {
  throw new Error("the chip has no remove button with a name");
}
let rule = draftRule("web-restarts");
if (!rule || JSON.stringify(rule.agents) !== JSON.stringify(["reviewer"])) {
  throw new Error("the model does not name the chosen agent: " + JSON.stringify(rule));
}

// Backspace on an empty input removes the last chip, and a rule with no
// agent covers every agent again.
if (combo.value !== "") { combo.value = ""; }
combo.dispatch("keydown", { key: "Backspace" });
if (row.querySelectorAll(".member-chip").length !== 0) {
  throw new Error("the chip was not removed");
}
rule = draftRule("web-restarts");
if (!rule || JSON.stringify(rule.agents) !== JSON.stringify(["*"])) {
  throw new Error("the model does not say \"any agent\": " + JSON.stringify(rule));
}
if (!anyInput.checked) { throw new Error("\"Any agent\" did not come back"); }

// Unticking "Any agent" with nothing picked keeps the last value: the
// policy has no empty agents list (the server refuses one), so the rule
// keeps covering every agent.
anyInput.checked = false;
anyInput.dispatch("change");
rule = draftRule("web-restarts");
if (!rule || JSON.stringify(rule.agents) !== JSON.stringify(["*"])) {
  throw new Error("the model has an empty agents list: " + JSON.stringify(rule));
}

// Ticking "Any agent" again gives the same value and disables the picker.
combo.value = "assistant";
combo.dispatch("input");
combo.dispatch("keydown", { key: "Enter" });
rule = draftRule("web-restarts");
if (!rule || JSON.stringify(rule.agents) !== JSON.stringify(["assistant"])) {
  throw new Error("the model does not name the second agent: " + JSON.stringify(rule));
}
anyInput.checked = true;
anyInput.dispatch("change");
rule = draftRule("web-restarts");
if (!rule || JSON.stringify(rule.agents) !== JSON.stringify(["*"])) {
  throw new Error("\"Any agent\" does not give [\"*\"]: " + JSON.stringify(rule));
}
if (!combo.disabled) { throw new Error("the picker is not disabled by \"Any agent\""); }
`)
}

// TestUIRuleformApprovalsStepper: "Approvals needed" is a stepper: at least
// 1, at most the number of distinct approvers of the chosen teams, and the
// number it holds is the number the model carries.
func TestUIRuleformApprovalsStepper(t *testing.T) {
	t.Parallel()
	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+`
`+uiruleformHelpers+`
__domReady();
await new Promise((r) => setTimeout(r, 100));

const form = await openForm("web-restarts");
const row = rowByLabel(form, "Approvals needed");
if (!row) { throw new Error("the rule form has no Approvals needed field"); }
const input = row.querySelectorAll("INPUT")[0];
const buttons = row.querySelectorAll("BUTTON");
if (buttons.length !== 2) { throw new Error("the stepper has " + buttons.length + " buttons"); }
const minus = buttons[0];
const plus = buttons[1];
if (minus.textContent !== "\u2212" || plus.textContent !== "+") {
  throw new Error("the stepper's buttons are " + JSON.stringify([minus.textContent, plus.textContent]));
}
// The buttons are real buttons (the keyboard works on them) and each has a
// name of its own.
for (const btn of buttons) {
  if (btn.tagName !== "BUTTON") {
    throw new Error("the stepper's control is not a button");
  }
  if (!btn.getAttribute("aria-label")) {
    throw new Error("the stepper's button has no name for the screen reader");
  }
}
if (!input.readOnly) { throw new Error("the number of the stepper is not read-only"); }

// The label of the field sits above the stepper.
if (row.children[0].textContent !== "Approvals needed") {
  throw new Error("the label of the stepper is " + JSON.stringify(row.children[0].textContent));
}

// One approval is the minimum: the minus button does nothing there.
if (input.value !== "1") { throw new Error("the stepper shows " + JSON.stringify(input.value)); }
if (!minus.disabled) { throw new Error("the minus button is live at the minimum"); }
minus.click();
if (input.value !== "1") { throw new Error("the stepper went below one approval"); }

// The plus button adds an approval, and the model follows.
plus.click();
if (input.value !== "2") { throw new Error("the stepper shows " + JSON.stringify(input.value)); }
let rule = draftRule("web-restarts");
if (!rule || rule.approvals !== 2) {
  throw new Error("the model has no two approvals: " + JSON.stringify(rule));
}

// The number can grow while the maximum is unknown (no team chosen yet).
plus.click();
plus.click();
if (input.value !== "4") { throw new Error("the stepper shows " + JSON.stringify(input.value)); }

// The team "ops" has two members, so two approvals is the most the rule can
// ask for: the stepper clamps to it and the model follows.
const teams = rowByLabel(form, "Approver teams");
if (!teams) { throw new Error("the rule form has no Approver teams field"); }
const teamInput = teams.querySelectorAll("INPUT")[0];
if (!teamInput) { throw new Error("the Approver teams field has no team"); }
teamInput.checked = true;
teamInput.dispatch("change");
if (input.value !== "2") {
  throw new Error("the stepper was not clamped to the maximum: " + JSON.stringify(input.value));
}
if (!plus.disabled) { throw new Error("the plus button is live above the maximum"); }
rule = draftRule("web-restarts");
if (!rule || rule.approvals !== 2) {
  throw new Error("the model was not clamped: " + JSON.stringify(rule));
}

// Without a team the maximum is not known, so the stepper grows again.
teamInput.checked = false;
teamInput.dispatch("change");
if (plus.disabled) { throw new Error("the plus button stays disabled without a team"); }
plus.click();
if (input.value !== "3") { throw new Error("the stepper shows " + JSON.stringify(input.value)); }
rule = draftRule("web-restarts");
if (!rule || rule.approvals !== 3) {
  throw new Error("the model did not follow the stepper: " + JSON.stringify(rule));
}
`)
}

// TestUIRuleformModelValues: a rule built with the new controls carries the
// same model values as before: the name, the description, the decision, the
// agents, the SSH block, the duration, the approver teams and the number of
// approvals.
func TestUIRuleformModelValues(t *testing.T) {
	t.Parallel()
	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+`
`+uiruleformHelpers+`
__domReady();
await new Promise((r) => setTimeout(r, 100));

const form = await openForm("web-restarts");

// The description.
const desc = rowByLabel(form, "Description");
if (!desc) { throw new Error("the rule form has no Description field"); }
desc.children[1].value = "Restart the web servers";
desc.children[1].dispatch("change");

// The agents: "Any agent" off, one agent picked.
const agents = rowByLabel(form, "Agents");
const anyInput = agents.querySelectorAll("INPUT")[0];
anyInput.checked = false;
anyInput.dispatch("change");
const combo = byAttr(agents, "role", "combobox");
combo.value = "assistant";
combo.dispatch("input");
combo.dispatch("keydown", { key: "Enter" });

// The approver team.
const teams = rowByLabel(form, "Approver teams");
const teamInput = teams.querySelectorAll("INPUT")[0];
teamInput.checked = true;
teamInput.dispatch("change");

// The maximum duration: one hour.
const duration = rowByLabel(form, "Max duration");
const sel = duration.querySelectorAll("SELECT")[0];
sel.value = "3600";
sel.dispatch("change");

// The SSH hosts: the pattern "web*".
const hostInput = findByPlaceholder(form, "web*");
if (!hostInput) { throw new Error("the SSH panel has no host pattern field"); }
hostInput.value = "web*";
hostInput.parent.children[1].click();

const rule = draftRule("web-restarts");
if (!rule) { throw new Error("the new rule is not in the draft's model"); }
const want = {
  name: "web-restarts",
  description: "Restart the web servers",
  decision: "approve",
  agents: ["assistant"],
  ssh: { hosts: ["web*"] },
  max_ttl: 3600,
  approvers: ["ops"],
  approvals: 1,
};
for (const key of Object.keys(want)) {
  const got = JSON.stringify(rule[key]);
  const expected = JSON.stringify(want[key]);
  if (got !== expected) {
    throw new Error("the rule's " + key + " is " + got + ", want " + expected);
  }
}

// The rule is not in the model twice, and the other rules are untouched.
const model = draftModel();
if ((model.rules || []).length !== 1) {
  throw new Error("the model has " + (model.rules || []).length + " rules, want 1");
}
`)
}

// TestUIRuleformControlsHaveLabelsAndFocusRing: every control of the rule
// form has a visible label, and the focus ring reaches the buttons and the
// inputs.
func TestUIRuleformControlsHaveLabelsAndFocusRing(t *testing.T) {
	t.Parallel()
	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+`
`+uiruleformHelpers+`
__domReady();
await new Promise((r) => setTimeout(r, 100));

const form = await openForm("web-restarts");

// Every control has a label above it.
for (const text of ["Agents", "Kind of access", "Approvals needed"]) {
  const row = rowByLabel(form, text);
  if (!row) {
    throw new Error("the rule form has no visible label " + JSON.stringify(text));
  }
  if (row.children[0].tagName !== "LABEL") {
    throw new Error("the label of " + text + " is not a label");
  }
}

// The kind choice is a radio group with a label of its own.
const group = byAttr(form, "role", "radiogroup");
if (!group.getAttribute("aria-label")) {
  throw new Error("the kind choice has no name for the screen reader");
}

// The agents picker is a combobox the label points at.
const agents = rowByLabel(form, "Agents");
const combo = byAttr(agents, "role", "combobox");
if (!agents.children[0].htmlFor || agents.children[0].htmlFor !== combo.id) {
  throw new Error("the Agents label does not point at the combobox");
}

// The number of the stepper is labelled too.
const stepper = rowByLabel(form, "Approvals needed");
const number = stepper.querySelectorAll("INPUT")[0];
if (stepper.children[0].htmlFor !== number.id) {
  throw new Error("the Approvals needed label does not point at the number");
}
`)
}

// TestUIRuleformAWSRoundTrip: AWS is the third kind of the rule form. The
// account and role pickers come from the catalog, the actions, resources
// and regions are lists, and the model carries exactly the aws block the
// policy language has (so a rule survives the form unchanged).
func TestUIRuleformAWSRoundTrip(t *testing.T) {
	t.Parallel()
	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+`
`+uiruleformHelpers+`
globalThis.__catalog.aws = [
  { name: "prod", roles: [{ name: "deploy", allowed_actions: ["s3:Get*"], allowed_resources: ["*"], max_ttl_seconds: 3600 }] },
  { name: "dev", roles: [{ name: "admin", allowed_actions: ["*"], allowed_resources: ["*"], max_ttl_seconds: 900 }] },
];
__domReady();
await new Promise((r) => setTimeout(r, 100));

const form = await openForm("aws-deploy");
const group = byAttr(form, "role", "radiogroup");
const radios = group.children.filter((c) => c.getAttribute("role") === "radio");
radios[2].click();
const panels = form.children.filter((c) => c.className === "tab-panel");
if (panels[0].hidden !== true || panels[1].hidden !== true || panels[2].hidden !== false) {
  throw new Error("choosing AWS did not show only the AWS panel");
}

const selects = panels[2].querySelectorAll("SELECT");
const account = selects[0];
const role = selects[1];
const offered = account.children.map((o) => o.value);
if (JSON.stringify(offered) !== JSON.stringify(["", "prod", "dev"])) {
  throw new Error("the account picker offers " + JSON.stringify(offered));
}
account.value = "prod";
account.dispatch("change");
const roles = role.children.map((o) => o.value);
if (JSON.stringify(roles) !== JSON.stringify(["", "deploy"])) {
  throw new Error("the role picker offers " + JSON.stringify(roles));
}
role.value = "deploy";
role.dispatch("change");

function addChip(placeholder, value) {
  const input = findByPlaceholder(panels[2], placeholder);
  if (!input) { throw new Error("no field with placeholder " + placeholder); }
  input.value = value;
  input.parent.children[1].click();
}
addChip("s3:GetObject", "s3:GetObject");
addChip("s3:GetObject", "s3:PutObject");
addChip("arn:aws:s3:::my-bucket/*", "arn:aws:s3:::my-bucket/*");
addChip("eu-west-2", "eu-west-2");

const rule = draftRule("aws-deploy");
const want = {
  account: "prod", role: "deploy",
  actions: ["s3:GetObject", "s3:PutObject"],
  resources: ["arn:aws:s3:::my-bucket/*"],
  regions: ["eu-west-2"],
};
if (!rule || JSON.stringify(rule.aws) !== JSON.stringify(want)) {
  throw new Error("the model's aws block is " + JSON.stringify(rule && rule.aws) + ", want " + JSON.stringify(want));
}
if (rule.ssh || rule.k8s) { throw new Error("an AWS rule carries another connector: " + JSON.stringify(rule)); }

// Changing the account clears the role.
account.value = "dev";
account.dispatch("change");
if (draftRule("aws-deploy").aws.role !== "") {
  throw new Error("changing the account kept the role");
}
`)
}

// sshScopeCatalog gives the fake catalog two hosts that share the login
// "agentic", so the logins list has to name it once, and the policy carries
// one rule so the rules list has an Edit button to reopen the form.
const sshScopeCatalog = `
globalThis.__catalog.hosts = [
  { name: "host-a", logins: ["agentic", "root"] },
  { name: "host-b", logins: ["agentic"] },
];
globalThis.__policy.model.rules = [{
  name: "ssh-scope", description: "", decision: "approve",
  agents: ["*"], ssh: { hosts: [], logins: [] },
  max_ttl: 3600, approvers: ["ops"], approvals: 1,
}];
`

// sshScopeSetup provides the helpers the SSH-scope tests share: the
// checkbox lookups, the scope grid finder, and the open-form-for-rule
// helper. The test sets the policy model's rule SSH values before calling
// __domReady, then calls openScopeForm to open the form via the Edit
// button.
const sshScopeSetup = `
function scopeInput(row, text) {
  for (const c of (row.children[1] || { children: [] }).children || []) {
    if (c.tagName === "LABEL" && c.children.length >= 2 && c.children[c.children.length - 1].textContent === text) {
      return c.children[0];
    }
  }
  return null;
}
function scopeInputRow(row, text) {
  for (const c of (row.children[1] || { children: [] }).children || []) {
    if (c.tagName === "LABEL" && c.children.length >= 2 && c.children[c.children.length - 1].textContent === text) {
      return c;
    }
  }
  return null;
}
function scopeInputs(row) {
  return (row.children[1] || { children: [] }).children.filter((c) => c.tagName === "LABEL" && c.children[0] && c.children[0].tagName === "INPUT");
}
function findById(root, id) {
  if (root.id === id) { return root; }
  for (const c of (root.children || [])) {
    const found = findById(c, id);
    if (found) { return found; }
  }
  return null;
}
function scopeOf(formBody) {
  const sshPanel = formBody.children.filter((c) => c.className === "tab-panel")[0];
  if (!sshPanel) { throw new Error("the form has no SSH tab panel"); }
  const scope = sshPanel.children.filter((c) => c.className === "ssh-scope")[0];
  if (!scope) { throw new Error("the SSH panel has no scope grid"); }
  const hostsRow = rowByLabel(scope, "Hosts");
  const loginsRow = rowByLabel(scope, "Logins");
  if (!hostsRow || !loginsRow) { throw new Error("the scope has no Hosts or Logins list"); }
  if (hostsRow.children[0].tagName !== "LABEL" || loginsRow.children[0].tagName !== "LABEL") {
    throw new Error("the scope lists have no label");
  }
  const summary = findById(scope, "ssh-scope-summary");
  if (!summary) { throw new Error("the scope has no summary sentence"); }
  return { scope, hostsRow, loginsRow, summary };
}
// openScopeForm opens the form for the "ssh-scope" rule via the Edit
// button in the rules list. The policy model's rule SSH values must be set
// before __domReady so the draft is initialised with them.
function openScopeForm() {
  const list = document.getElementById("rules-list-access");
  const edit = list.querySelectorAll("BUTTON").filter((b) => b.textContent === "Edit")[0];
  if (!edit) { throw new Error("the rules list has no Edit button"); }
  edit.hidden = false;
  edit.click();
  return scopeOf(document.getElementById("form-body"));
}
`

// TestUIRuleformSSHScopeAllHosts: a rule with ssh.hosts = ["*"] shows
// "All hosts" ticked and every catalog host ticked and disabled; the
// logins list follows the same shape.
func TestUIRuleformSSHScopeAllHosts(t *testing.T) {
	t.Parallel()
	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+sshScopeCatalog+`
`+uiruleformHelpers+`
globalThis.__policy.model.rules[0].ssh = { hosts: ["*"], logins: ["agentic"] };
__domReady();
await new Promise((r) => setTimeout(r, 100));
`+sshScopeSetup+`
const { hostsRow, loginsRow, summary: sum } = openScopeForm();
if (!sum) { throw new Error("the scope has no summary sentence"); }
const allRow = scopeInputRow(hostsRow, "All hosts");
if (!allRow) { throw new Error("the Hosts list has no \"All hosts\" box"); }
const all = allRow.children[0];
if (!all.checked) { throw new Error("\"All hosts\" is not ticked for hosts = [\"*\"]"); }
const hostBoxes = scopeInputs(hostsRow).filter((l) => l !== allRow);
if (hostBoxes.length !== 2) {
  throw new Error("the Hosts list offers " + hostBoxes.length + " hosts, want 2");
}
for (const box of hostBoxes) {
  const name = box.children[box.children.length - 1].textContent;
  if (!box.children[0].checked) { throw new Error("a catalog host is not shown ticked: " + name); }
  if (!box.children[0].disabled) { throw new Error("a catalog host is enabled while \"All hosts\" is ticked"); }
}
// The logins follow the same shape: "Any login" unticked, agentic ticked,
// root unticked.
const anyLogin = scopeInput(loginsRow, "Any login");
if (!anyLogin || anyLogin.checked) { throw new Error("\"Any login\" is ticked for logins = [\"agentic\"]"); }
const agentic = scopeInput(loginsRow, "agentic");
if (!agentic || !agentic.checked) { throw new Error("agentic is not ticked"); }
const root = scopeInput(loginsRow, "root");
if (!root || root.checked) { throw new Error("root is ticked"); }
`)
}

// TestUIRuleformSSHScopeUntickAllHosts: with hosts = ["*"], unticking
// "All hosts" leaves ssh.hosts = [] with every host box enabled and
// unticked; ticking host-a then gives ["host-a"].
func TestUIRuleformSSHScopeUntickAllHosts(t *testing.T) {
	t.Parallel()
	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+sshScopeCatalog+`
`+uiruleformHelpers+`
globalThis.__policy.model.rules[0].ssh = { hosts: ["*"], logins: [] };
__domReady();
await new Promise((r) => setTimeout(r, 100));
`+sshScopeSetup+`
const { hostsRow } = openScopeForm();
const allRow = scopeInputRow(hostsRow, "All hosts");
const all = allRow.children[0];
all.checked = false;
all.dispatch("change");
let rule = draftRule("ssh-scope");
if (JSON.stringify(rule.ssh.hosts) !== JSON.stringify([])) {
  throw new Error("unticking \"All hosts\" leaves " + JSON.stringify(rule.ssh.hosts) + ", want []");
}
const hostBoxes = scopeInputs(hostsRow).filter((l) => l !== allRow);
for (const box of hostBoxes) {
  const name = box.children[box.children.length - 1].textContent;
  if (box.children[0].disabled) { throw new Error("a host box stays disabled: " + name); }
  if (box.children[0].checked) { throw new Error("a host box stays ticked: " + name); }
}
const hostA = scopeInput(hostsRow, "host-a");
hostA.checked = true;
hostA.dispatch("change");
rule = draftRule("ssh-scope");
if (JSON.stringify(rule.ssh.hosts) !== JSON.stringify(["host-a"])) {
  throw new Error("ticking host-a gives " + JSON.stringify(rule.ssh.hosts) + ", want [\"host-a\"]");
}
`)
}

// TestUIRuleformSSHScopeLoginsListedOnce: a login that two catalog hosts
// share is listed once, and ticking it writes it to ssh.logins once.
func TestUIRuleformSSHScopeLoginsListedOnce(t *testing.T) {
	t.Parallel()
	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+sshScopeCatalog+`
`+uiruleformHelpers+`
globalThis.__policy.model.rules[0].ssh = { hosts: [], logins: [] };
__domReady();
await new Promise((r) => setTimeout(r, 100));
`+sshScopeSetup+`
const { loginsRow } = openScopeForm();
// The logins list names each distinct login once: agentic (both hosts),
// root (host-a) — two boxes, sorted.
const anyLoginRow = scopeInputRow(loginsRow, "Any login");
const loginBoxes = scopeInputs(loginsRow).filter((l) => l !== anyLoginRow);
const names = loginBoxes.map((l) => l.children[l.children.length - 1].textContent);
if (JSON.stringify(names) !== JSON.stringify(["agentic", "root"])) {
  throw new Error("the Logins list shows " + JSON.stringify(names));
}
// Ticking agentic writes it to ssh.logins once, whatever host it came
// from.
const agentic = scopeInput(loginsRow, "agentic");
agentic.checked = true;
agentic.dispatch("change");
let rule = draftRule("ssh-scope");
if (JSON.stringify(rule.ssh.logins) !== JSON.stringify(["agentic"])) {
  throw new Error("ticking agentic gives " + JSON.stringify(rule.ssh.logins) + ", want [\"agentic\"]");
}
// Ticking it again adds it only once.
agentic.checked = true;
agentic.dispatch("change");
rule = draftRule("ssh-scope");
if (JSON.stringify(rule.ssh.logins) !== JSON.stringify(["agentic"])) {
  throw new Error("agentic was written twice: " + JSON.stringify(rule.ssh.logins));
}
// Unticking it removes it.
agentic.checked = false;
agentic.dispatch("change");
rule = draftRule("ssh-scope");
if (JSON.stringify(rule.ssh.logins) !== JSON.stringify([])) {
  throw new Error("unticking agentic gives " + JSON.stringify(rule.ssh.logins) + ", want []");
}
`)
}

// TestUIRuleformSSHScopePatternSurvivesAllHosts: a pattern entry such as
// web* survives ticking and unticking "All hosts".
func TestUIRuleformSSHScopePatternSurvivesAllHosts(t *testing.T) {
	t.Parallel()
	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+sshScopeCatalog+`
`+uiruleformHelpers+`
globalThis.__policy.model.rules[0].ssh = { hosts: [], logins: [] };
__domReady();
await new Promise((r) => setTimeout(r, 100));
`+sshScopeSetup+`
const { hostsRow } = openScopeForm();
const allRow = scopeInputRow(hostsRow, "All hosts");
const all = allRow.children[0];
// Tick "All hosts": the rule gets ["*"].
all.checked = true;
all.dispatch("change");
let rule = draftRule("ssh-scope");
if (JSON.stringify(rule.ssh.hosts) !== JSON.stringify(["*"])) {
  throw new Error("ticking \"All hosts\" gives " + JSON.stringify(rule.ssh.hosts) + ", want [\"*\"]");
}
// Untick it: the rule has no hosts.
all.checked = false;
all.dispatch("change");
rule = draftRule("ssh-scope");
if (JSON.stringify(rule.ssh.hosts) !== JSON.stringify([])) {
  throw new Error("unticking \"All hosts\" gives " + JSON.stringify(rule.ssh.hosts) + ", want []");
}
// Add the pattern web* through its list.
const sshPanel = document.getElementById("form-body").children.filter((c) => c.className === "tab-panel")[0];
const more = sshPanel.children.filter((c) => c.tagName === "DETAILS")[0];
if (!more) { throw new Error("the pattern lists have no details element"); }
const hostInput = findByPlaceholder(more, "web*");
if (!hostInput) { throw new Error("the details has no host pattern field"); }
hostInput.value = "web*";
hostInput.parent.children[1].click();
rule = draftRule("ssh-scope");
if (JSON.stringify(rule.ssh.hosts) !== JSON.stringify(["web*"])) {
  throw new Error("adding web* gives " + JSON.stringify(rule.ssh.hosts) + ", want [\"web*\"]");
}
// Tick "All hosts": the pattern stays alongside "*".
all.checked = true;
all.dispatch("change");
rule = draftRule("ssh-scope");
if (JSON.stringify(rule.ssh.hosts) !== JSON.stringify(["*", "web*"])) {
  throw new Error("ticking \"All hosts\" drops the pattern: " + JSON.stringify(rule.ssh.hosts));
}
// Untick it: only the pattern remains.
all.checked = false;
all.dispatch("change");
rule = draftRule("ssh-scope");
if (JSON.stringify(rule.ssh.hosts) !== JSON.stringify(["web*"])) {
  throw new Error("unticking \"All hosts\" drops the pattern: " + JSON.stringify(rule.ssh.hosts));
}
`)
}

// TestUIRuleformSSHScopeSummary: the summary sentence reads the two lists
// in words: each example of its shape, once.
func TestUIRuleformSSHScopeSummary(t *testing.T) {
	t.Parallel()
	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+sshScopeCatalog+`
`+uiruleformHelpers+`
globalThis.__policy.model.rules[0].ssh = { hosts: [], logins: [] };
__domReady();
await new Promise((r) => setTimeout(r, 100));
`+sshScopeSetup+`
function wantSummary(el, text, isError) {
  if (!el) { throw new Error("no summary element"); }
  if (el.textContent !== text) {
    throw new Error("the summary reads " + JSON.stringify(el.textContent) + ", want " + JSON.stringify(text));
  }
  if (!!isError !== /error/.test(String(el.className))) {
    throw new Error("the summary's class is " + JSON.stringify(el.className) + " for " + JSON.stringify(text));
  }
}
function setPolicySSHAndOpen(hosts, logins) {
  globalThis.__policy.model.rules[0].ssh = { hosts: hosts, logins: logins };
  // The in-memory draft model is a deep copy of the policy model made by
  // initDraft. Changing the policy model now does not update the draft.
  // Instead, we change the values via the form's own checkboxes: the form
  // is already open, so we can tick/untick to set the desired state. But
  // that's what we're testing. The simplest approach: the form reads from
  // the in-memory draft.model, which was initialised from the policy model
  // at __domReady time. So we need to change the policy model BEFORE
  // __domReady. Since __domReady was already called, we cannot change the
  // initial state. For the summary test, we change the values via the form
  // interactions (ticking/unticking) and read the summary after each change.
  // This is different from the other tests: the summary is updated on every
  // form change, so we can drive it through the checkboxes.
  const formBody = document.getElementById("form-body");
  const scope = formBody.children.filter((c) => c.className === "tab-panel")[0]
    .children.filter((c) => c.className === "ssh-scope")[0];
  const hostsRow = rowByLabel(scope, "Hosts");
  const loginsRow = rowByLabel(scope, "Logins");
  // Reset: untick everything (the input inside each label row).
  for (const row of scopeInputs(hostsRow)) {
    const inp = row.children[0];
    if (inp.checked) { inp.checked = false; inp.disabled = false; inp.dispatch("change"); }
  }
  for (const row of scopeInputs(loginsRow)) {
    const inp = row.children[0];
    if (inp.checked) { inp.checked = false; inp.disabled = false; inp.dispatch("change"); }
  }
  // Tick the desired hosts.
  for (const h of hosts) {
    if (h === "*") { scopeInput(hostsRow, "All hosts").checked = true; scopeInput(hostsRow, "All hosts").dispatch("change"); }
    else { const b = scopeInput(hostsRow, h); if (b) { b.checked = true; b.dispatch("change"); } }
  }
  // Tick the desired logins.
  for (const l of logins) {
    if (l === "*") { scopeInput(loginsRow, "Any login").checked = true; scopeInput(loginsRow, "Any login").dispatch("change"); }
    else { const b = scopeInput(loginsRow, l); if (b) { b.checked = true; b.dispatch("change"); } }
  }
  return findById(scope, "ssh-scope-summary");
}
// Open the form for the rule, then drive the summary through the
// checkboxes and the pattern list.
openScopeForm();
// Empty: the sentence says so, in the error colour.
let sum = setPolicySSHAndOpen([], []);
wantSummary(sum, "Pick at least one host and one login.", true);
// Both wildcards.
sum = setPolicySSHAndOpen(["*"], ["*"]);
wantSummary(sum, "Any login on any host.", false);
// Wildcard hosts, one login.
sum = setPolicySSHAndOpen(["*"], ["agentic"]);
wantSummary(sum, "agentic on any host.", false);
// Two hosts, two logins.
sum = setPolicySSHAndOpen(["host-a", "host-b"], ["agentic", "root"]);
wantSummary(sum, "agentic or root on host-a or host-b.", false);
// A pattern, as written: the pattern is added via the pattern list, not
// the checkboxes (the catalog has no host called "web*"). First reset.
const fb2 = document.getElementById("form-body");
const scope2 = fb2.children.filter((c) => c.className === "tab-panel")[0]
  .children.filter((c) => c.className === "ssh-scope")[0];
const hRow2 = rowByLabel(scope2, "Hosts");
const lRow2 = rowByLabel(scope2, "Logins");
for (const row of scopeInputs(hRow2)) {
  const inp = row.children[0];
  if (inp.checked) { inp.checked = false; inp.disabled = false; inp.dispatch("change"); }
}
for (const row of scopeInputs(lRow2)) {
  const inp = row.children[0];
  if (inp.checked) { inp.checked = false; inp.disabled = false; inp.dispatch("change"); }
}
const more2 = fb2.children.filter((c) => c.className === "tab-panel")[0]
  .children.filter((c) => c.tagName === "DETAILS")[0];
const webInput = findByPlaceholder(more2, "web*");
webInput.value = "web*";
webInput.parent.children[1].click();
const deployInput = findByPlaceholder(more2, "deploy*");
deployInput.value = "deploy";
deployInput.parent.children[1].click();
sum = findById(scope2, "ssh-scope-summary");
wantSummary(sum, "deploy on web*.", false);
`)
}

// TestUIRuleformSSHScopeCommandsAndFullShell: the commands list and the
// full-shell toggle write into the SSH block as before, and the warning
// shows with the toggle.
func TestUIRuleformSSHScopeCommandsAndFullShell(t *testing.T) {
	t.Parallel()
	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+sshScopeCatalog+`
`+uiruleformHelpers+`
globalThis.__policy.model.rules[0].ssh = { hosts: [], logins: [] };
__domReady();
await new Promise((r) => setTimeout(r, 100));
`+sshScopeSetup+`
openScopeForm();
const formBody = document.getElementById("form-body");
// Commands: a command added with its list's Add goes into the rule.
const cmdInput = findByPlaceholder(formBody, "sudo systemctl restart *");
if (!cmdInput) { throw new Error("the SSH panel has no commands field"); }
cmdInput.value = "uptime";
cmdInput.parent.children[1].click();
let rule = draftRule("ssh-scope");
if (!rule || JSON.stringify(rule.ssh.commands) !== JSON.stringify(["uptime"])) {
  throw new Error("the commands list did not write to the rule: " + JSON.stringify(rule));
}
// Full shell: the toggle writes its state and shows its warning.
const fsRow = rowByLabel(formBody, "Full shell");
if (!fsRow) { throw new Error("the SSH panel has no full-shell toggle"); }
const toggle = fsRow.querySelectorAll("INPUT")[0];
if (toggle.checked) { throw new Error("the toggle is ticked for a new rule"); }
const warn = fsRow.children.filter((c) => c.tagName === "P")[0];
if (!warn || !warn.hidden) { throw new Error("the warning shows without the toggle"); }
toggle.checked = true;
toggle.dispatch("change");
rule = draftRule("ssh-scope");
if (!rule || rule.ssh.full_shell !== true) {
  throw new Error("the toggle did not write full_shell: " + JSON.stringify(rule));
}
if (warn.hidden) { throw new Error("the warning hides with the toggle"); }
toggle.checked = false;
toggle.dispatch("change");
rule = draftRule("ssh-scope");
if (!rule || rule.ssh.full_shell !== false) {
  throw new Error("unticking the toggle did not clear full_shell: " + JSON.stringify(rule));
}
if (!warn.hidden) { throw new Error("the warning stays shown without the toggle"); }
`)
}
