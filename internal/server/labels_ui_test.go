package server_test

// The rule editor and the review text for label rules (0.3.13): a rule
// names a label with the agents entry label:<name>; the editor says who has
// the label now, or that no agent has it yet; the review sentence of a
// change says who the label covers.

import (
	"strings"
	"testing"
)

const labelsUIPolicy = `
globalThis.__policy.model = {
  groups: [{ name: "ops", members: ["gracie", "alice"] }],
  rules: [{ name: "lab-pods", description: "", decision: "approve", agents: ["assistant", "label:ci", "label:later"],
            k8s: { cluster: "lab", namespaces: ["default"], resources: ["pods"], verbs: ["get"] },
            max_ttl: 3600, approvers: ["ops"], approvals: 1 }],
};
globalThis.__catalog.labels = [{ label: "ci", agents: ["a", "b", "c"] }, { label: "web", agents: ["a"] }];
`

// TestLabelsUIEditorNotes: the Agents field of a rule shows the label chips,
// who has each label now, and "No agent has this label yet" for a label
// nobody has; a label can be added by typing label:name.
func TestLabelsUIEditorNotes(t *testing.T) {
	t.Parallel()
	out := ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+labelsUIPolicy+`
`+uiruleformHelpers+`
__domReady();
await new Promise((r) => setTimeout(r, 100));
const list = els["rules-list-access"];
const edit = list.querySelectorAll("BUTTON").filter((b) => b.textContent === "Edit")[0];
edit.hidden = false;
edit.click();
await new Promise((r) => setTimeout(r, 50));
const form = document.getElementById("form-body");
const agents = rowByLabel(form, "Agents");
console.log("A:" + agents.textContent);
const combo = findByPlaceholder(form, "Add an agent");
combo.value = "label:we";
combo.dispatch("input");
combo.dispatch("keydown", { key: "Enter" });
await new Promise((r) => setTimeout(r, 20));
console.log("B:" + JSON.stringify(draftRule("lab-pods").agents));
combo.value = "label:brandnew";
combo.dispatch("input");
combo.dispatch("keydown", { key: "Enter" });
await new Promise((r) => setTimeout(r, 20));
console.log("C:" + JSON.stringify(draftRule("lab-pods").agents));
console.log("D:" + rowByLabel(form, "Agents").textContent);
`)
	for _, want := range []string{
		"A:",
		"agents labelled ci (now: 3 agents: a, b, c)",
		"No agent has this label yet: later.",
		`B:["assistant","label:ci","label:later","label:web"]`,
		`C:["assistant","label:ci","label:later","label:web","label:brandnew"]`,
		"No agent has this label yet: brandnew.",
		"agents labelled web (now: 1 agent: a)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

// TestLabelsUIRuleListAndReview: the Who cell says "agents labelled ci", and
// the review sentence of a changed label rule says who the label covers.
func TestLabelsUIRuleListAndReview(t *testing.T) {
	t.Parallel()
	out := ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+labelsUIPolicy+`
`+uiruleformHelpers+`
__domReady();
await new Promise((r) => setTimeout(r, 100));
const list = els["rules-list-access"];
console.log("WHO:" + list.textContent);
const edit = list.querySelectorAll("BUTTON").filter((b) => b.textContent === "Edit")[0];
edit.hidden = false;
edit.click();
await new Promise((r) => setTimeout(r, 50));
const form = document.getElementById("form-body");
const combo = findByPlaceholder(form, "Add an agent");
combo.value = "label:we";
combo.dispatch("input");
combo.dispatch("keydown", { key: "Enter" });
document.getElementById("draft-review").click();
await new Promise((r) => setTimeout(r, 100));
console.log("REVIEW:" + document.getElementById("review-summary").textContent);
`)
	if !strings.Contains(out, "WHO:") || !strings.Contains(out, "assistant, agents labelled ci, agents labelled later") {
		t.Errorf("the Who cell does not read the labels: %s", out)
	}
	if !strings.Contains(out, "agents assistant, agents labelled ci (now: 3 agents: a, b, c), agents labelled later (now: no agents) → "+
		"assistant, agents labelled ci (now: 3 agents: a, b, c), agents labelled later (now: no agents), agents labelled web (now: 1 agent: a)") {
		t.Errorf("the review sentence does not say who the labels cover: %s", out)
	}
}

// TestLabelsUIWaitingCardNamesRulesAndConfirmsAllow: the Waiting card lists
// the rules the requested labels put the agent under, and when one is an
// allow rule (access without approval) the first click on Approve only asks;
// nothing is signed until the second click. An agent whose labels reach only
// an approve rule is approved with one click.
func TestLabelsUIWaitingCardNamesRulesAndConfirmsAllow(t *testing.T) {
	t.Parallel()
	runNode(t, homeDom+uiteamsHelpers+`
for (const id of ["agents-list", "agents-error", "waiting-section", "waiting-owner-note", "waiting-empty", "waiting-list", "enrollments-error"]) {
  globalThis.__els[id] = mkEl("div");
}
globalThis.aja = { el: (id) => globalThis.__els[id] || null };
globalThis.history = { replaceState() {} };
globalThis.meta = (k) => (k === "role" ? "owner" : "");
window.location.search = "";
window.location.pathname = "/agents";
window.location.hash = "";
document.querySelectorAll = () => [];
const calls = [];
const enrollments = [
  { id: "enr_1", name: "risky", labels: ["ci"], requested_at: 1700000000, ip: "10.0.0.1", token_fingerprint: "abc",
    rules: [{ name: "ci-auto", decision: "allow", connector: "ssh" }, { name: "ci-prod", decision: "approve", connector: "ssh" }] },
  { id: "enr_2", name: "mild", labels: ["web"], requested_at: 1700000000, ip: "10.0.0.2", token_fingerprint: "def",
    rules: [{ name: "web-status", decision: "approve", connector: "ssh" }] },
];
globalThis.fetch = (url) => {
  const u = String(url);
  calls.push(u);
  const ok = (body) => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(body), arrayBuffer: () => Promise.resolve(new ArrayBuffer(4)) });
  if (u === "/api/me") { return ok({ is_owner: true }); }
  if (u === "/api/agents/enrollments") { return ok(enrollments); }
  if (u.indexOf("/api/agents?show=") === 0) { return ok({ show: "active", agents: [] }); }
  return ok([]);
};
`+harnessAgentsJS+`
__domReady();
await pause();
await pause();
const nodes = all(document.getElementById("waiting-list"));
const text = nodes.map((n) => n.textContent || "").join("|");
if (text.indexOf("These labels put the agent in: allow rule ci-auto (access without approval), approve rule ci-prod (needs approval)") === -1) {
  throw new Error("no rule line: " + text);
}
const cards = nodes.filter((n) => n.className === "people-card");
if (cards.length !== 2) { throw new Error("cards: " + cards.length); }
const btn = (card, label) => all(card).filter((n) => n.tagName === "BUTTON" && n.textContent === label)[0];
const warns = (card) => all(card).filter((n) => n.tagName === "P");
// The allow-rule card asks first.
const approve = btn(cards[0], "Approve");
if (warns(cards[0]).length !== 1 || !warns(cards[0])[0].hidden) { throw new Error("the warning is shown before the click"); }
approve.listeners.click[0]();
await pause();
if (warns(cards[0])[0].hidden) { throw new Error("the first click did not show the warning"); }
if (warns(cards[0])[0].textContent.indexOf("access without approval under: ci-auto") === -1) { throw new Error("warning: " + warns(cards[0])[0].textContent); }
if (approve.textContent !== "Yes, approve") { throw new Error("button: " + approve.textContent); }
if (calls.some((c) => c.indexOf("/document") !== -1)) { throw new Error("it asked for the document before the confirm: " + calls.join(",")); }
approve.listeners.click[0]();
await pause();
if (!calls.some((c) => c === "/api/agents/enrollments/enr_1/document")) { throw new Error("the second click did not go on: " + calls.join(",")); }
// The approve-rule card goes on at once.
btn(cards[1], "Approve").listeners.click[0]();
await pause();
if (!calls.some((c) => c === "/api/agents/enrollments/enr_2/document")) { throw new Error("one click should do: " + calls.join(",")); }
`)
}
