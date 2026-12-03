package server_test

import (
	"context"
	_ "embed"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// The keyboard shortcuts (keys.js): run in node against a minimal fake DOM,
// and a check that the shared layout loads the script.

const keysHarness = `
const listeners = [];
function mkEl(tag, attrs) {
  const el = {
    tagName: tag, attrs: Object.assign({}, attrs || {}), children: [], hidden: false,
    classes: new Set(), parentNode: null, scrolled: 0, isContentEditable: false,
    classList: { add(c) { el.classes.add(c); }, remove(c) { el.classes.delete(c); } },
    getAttribute(n) { return n in el.attrs ? el.attrs[n] : null; },
    setAttribute(n, v) { el.attrs[n] = String(v); },
    appendChild(c) { c.parentNode = el; el.children.push(c); return c; },
    removeChild(c) { el.children = el.children.filter((x) => x !== c); c.parentNode = null; },
    addEventListener() {},
    closest() { return null; },
    scrollIntoView() { el.scrolled++; },
    focus() { globalThis.document.activeElement = el; },
    querySelectorAll(sel) { return el.rows || []; },
  };
  return el;
}
const body = mkEl("body");
const rowEls = [mkEl("tr", { "data-href": "/r/a" }), mkEl("tr", { "data-href": "/r/b" }), mkEl("tr", { "data-href": "/r/c" })];
const table = mkEl("table"); table.rows = rowEls;
const filter = mkEl("input"); 
const inputEl = mkEl("input");
const mainEl = mkEl("main");
const inputBtn = mkEl("button");
globalThis.document = {
  body, activeElement: body,
  addEventListener(t, f) { listeners.push(f); },
  querySelectorAll(sel) { if (sel === "table") return [table]; if (sel.includes("audit-q")) return [filter]; return []; },
  querySelector() { return null; },
  getElementById(id) { return id === "main" ? mainEl : null; },
  createElement(t) { return mkEl(t); },
};
globalThis.window = { location: { href: "" } };
globalThis.setTimeout = () => 1;
globalThis.clearTimeout = () => {};
` + "\n" + `KEYSJS` + `
function press(key, mods) {
  const e = Object.assign({ key, prevented: false, preventDefault() { this.prevented = true; } }, mods || {});
  listeners.forEach((f) => f(e));
  return e;
}
function eq(a, b, m) { if (a !== b) throw new Error(m + ": got " + JSON.stringify(a) + " want " + JSON.stringify(b)); }
const focused = () => rowEls.findIndex((r) => r.classes.has("kb-row-focus"));
const nav = (keys) => { window.location.href = ""; keys.forEach((k) => press(k)); return window.location.href; };

eq(nav(["g", "i"]), "/", "g i");
eq(nav(["g", "t"]), "/targets", "g t");
eq(nav(["g", "a"]), "/agents", "g a");
eq(nav(["g", "r"]), "/rules", "g r");
eq(nav(["g", "h"]), "/history", "g h");
eq(nav(["g", "u"]), "/history#audit", "g u");
eq(nav(["g", "p"]), "/people", "g p");
eq(nav(["g", "s"]), "/settings", "g s");
eq(nav(["g", "d"]), "/docs", "g d");
eq(nav(["g", "x", "i"]), "", "unknown chord cancels");

// j/k with wrap.
press("j"); eq(focused(), 0, "j first");
press("j"); press("j"); eq(focused(), 2, "j third");
press("j"); eq(focused(), 0, "j wraps");
press("k"); eq(focused(), 2, "k wraps back");
press("k"); eq(focused(), 1, "k up");
eq(rowEls[1].scrolled > 0, true, "scrolled into view");
eq(rowEls.filter((r) => r.classes.has("kb-row-focus")).length, 1, "one highlight");

// Enter opens the row.
window.location.href = ""; press("Enter"); eq(window.location.href, "/r/b", "Enter");

// "/" focuses the filter.
press("/"); eq(document.activeElement, filter, "/ focus");
document.activeElement = body;

// Ignored while typing.
document.activeElement = inputEl;
window.location.href = "";
press("g"); press("i"); press("j");
eq(window.location.href, "", "typing ignored");
eq(focused(), 1, "typing does not move rows");
inputEl.tagName = "TEXTAREA"; press("g"); press("i"); eq(window.location.href, "", "textarea ignored");
inputEl.tagName = "DIV"; inputEl.isContentEditable = true; press("g"); press("i"); eq(window.location.href, "", "contenteditable ignored");
document.activeElement = body;

// Modifiers ignored.
["ctrlKey", "metaKey", "altKey"].forEach((m) => {
  const o = {}; o[m] = true;
  press("g", o); press("i", o);
  eq(window.location.href, "", m + " ignored");
  const before = focused(); press("j", o); eq(focused(), before, m + " j ignored");
});

// ? opens and closes the panel.
const q = press("?"); eq(q.prevented, true, "? prevented");
const backdrop = body.children.find((c) => c.className === "keys-help-backdrop");
const dlg = backdrop && backdrop.children[0];
eq(!!dlg, true, "panel open");
eq(dlg.attrs["aria-modal"], "true", "aria-modal");
eq(dlg.attrs["aria-labelledby"], "keys-help-title", "labelled");
eq(document.activeElement, backdrop.closeButton, "focus in panel");
const tab = press("Tab"); eq(tab.prevented, true, "tab trapped");
window.location.href = ""; press("g"); press("i"); eq(window.location.href, "", "no chords while open");
press("Escape");
eq(body.children.some((c) => c.className === "keys-help-backdrop"), false, "Esc closes");
eq(document.activeElement, mainEl, "focus goes to main when body had it");
document.activeElement = inputBtn; inputBtn.tagName = "BUTTON";
press("?"); press("Escape");
eq(document.activeElement, inputBtn, "focus returns to the prior element");
document.activeElement = body;
press("?"); eq(body.children.some((c) => c.className === "keys-help-backdrop"), true, "reopen");
press("?"); eq(body.children.some((c) => c.className === "keys-help-backdrop"), false, "? closes");
console.log("ok");
`

func TestKeysShortcuts(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not on PATH")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	source := strings.Replace(keysHarness, "KEYSJS", srcKeysJS, 1)
	cmd := exec.CommandContext(ctx, "node", "-")
	cmd.Stdin = strings.NewReader(source)
	var out, errb strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("node failed: %v\nstdout:\n%s\nstderr:\n%s", err, out.String(), errb.String())
	}
	if strings.TrimSpace(out.String()) != "ok" {
		t.Fatalf("node printed %q", out.String())
	}
}

// TestKeysNeverBindsDecisions: no key opens the approve or deny action.
func TestKeysNeverBindsDecisions(t *testing.T) {
	t.Parallel()
	for _, word := range []string{"approve", "deny", "passkey"} {
		if strings.Contains(strings.ToLower(srcKeysJS), word) {
			t.Errorf("keys.js mentions %q: decisions must not be bound to keys", word)
		}
	}
}

// TestKeysSlashFocusesTheFilterOfTheActiveTab: "/" focuses the page's filter
// field. On History the date field belongs to Requests and the search box to
// Audit: the one of the selected tab gets the focus, and a hidden one never.
func TestKeysSlashFocusesTheFilterOfTheActiveTab(t *testing.T) {
	t.Parallel()
	runNode(t, `
const listeners = [];
const mk = (id, attrs) => ({ id, attrs, hidden: false, closest() { return null; }, getAttribute(n) { return n in attrs ? attrs[n] : null; }, focus() { document.activeElement = this; } });
const date = mk("history-from", { "data-filter": "" });
const search = mk("audit-q", { "data-filter": "", "data-filter-tab": "audit" });
const tabs = { requests: { getAttribute: () => "requests" }, audit: { getAttribute: () => "audit" } };
let selected = "requests";
const body = { tagName: "BODY" };
globalThis.document = {
  body, activeElement: body,
  addEventListener: (t, f) => listeners.push(f),
  querySelectorAll: (sel) => (sel.indexOf("[data-filter]") !== -1 ? [date, search] : []),
  querySelector: (sel) => (sel.indexOf("aria-selected") !== -1 ? tabs[selected] : null),
  getElementById: () => null,
  createElement: () => ({}),
};
globalThis.window = { location: { href: "" } };
`+srcKeysJS+`
const press = (key) => { const e = { key, prevented: false, preventDefault() { this.prevented = true; } }; listeners.forEach((f) => f(e)); return e; };
const check = (want, why) => { if (document.activeElement !== want) { throw new Error(why + ": focus is on " + (document.activeElement.id || "the page")); } };

check(body, "before");
const e = press("/");
if (!e.prevented) { throw new Error("/ was not taken from the page"); }
check(date, "Requests tab");
document.activeElement = body;
selected = "audit";
press("/");
check(search, "Audit tab");
document.activeElement = body;
search.hidden = true;
press("/");
check(date, "audit search hidden");
`)
}

// TestHistoryPageMarksItsFiltersAndLoadsKeys: the served History page carries
// the two filter fields keys.js looks for, and every signed-in page loads
// keys.js (so ? and the chords work everywhere).
func TestHistoryPageMarksItsFiltersAndLoadsKeys(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	page := settingsSignedInPage(t, env, h, "/history")
	for _, id := range []string{"history-from", "audit-q"} {
		if !regexp.MustCompile(`<input[^>]*id="` + id + `"[^>]*\sdata-filter[\s>]`).MatchString(page) {
			t.Errorf("the History page's #%s is not marked data-filter", id)
		}
	}
	if !strings.Contains(page, `src="/static/keys.js"`) {
		t.Error("the History page does not load /static/keys.js")
	}
	// The script is served.
	fetchStaticBody(t, h, "/static/keys.js")
}

// Polish from a release browser check: the passkey confirm replaces
// the Remove button, the / key picks the filter of the active tab, action
// cells do not break mid-word, and the axe findings that are not colour.

const filterKeysFilterScript = `
const listeners = [];
function mkEl(attrs) {
  const el = { attrs: attrs || {}, tagName: "INPUT", hidden: false, isContentEditable: false,
    getAttribute(n) { return n in el.attrs ? el.attrs[n] : null; },
    closest() { return null; }, focus() { document.activeElement = el; }, classList: { add() {}, remove() {} } };
  return el;
}
const from = mkEl({ id: "history-from" });
const q = mkEl({ id: "audit-q", "data-filter-tab": "audit" });
const body = mkEl(); body.tagName = "BODY";
let selected = "requests";
globalThis.document = {
  body, activeElement: body,
  addEventListener(t, f) { listeners.push(f); },
  querySelectorAll(sel) { return sel === "table" ? [] : [from, q]; },
  querySelector() { return { getAttribute: () => selected }; },
  getElementById() { return null; },
  createElement() { return mkEl(); },
};
globalThis.window = { location: { href: "" } };
globalThis.setTimeout = () => 1;
globalThis.clearTimeout = () => {};
KEYSJS
function press(key) { listeners.forEach((f) => f({ key, preventDefault() {} })); }
function eq(a, b, m) { if (a !== b) throw new Error(m + ": got " + a + " want " + b); }
selected = "audit"; press("/"); eq(document.activeElement, q, "audit tab focuses the audit search");
document.activeElement = body; selected = "requests"; press("/"); eq(document.activeElement, from, "requests tab focuses the date");
console.log("ok");
`

func TestSlashFocusesActiveTabFilter(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not on PATH")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "-")
	cmd.Stdin = strings.NewReader(strings.Replace(filterKeysFilterScript, "KEYSJS", srcKeysJS, 1))
	var out, errb strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("node failed: %v\nstdout:\n%s\nstderr:\n%s", err, out.String(), errb.String())
	}
	if strings.TrimSpace(out.String()) != "ok" {
		t.Fatalf("node printed %q", out.String())
	}
}
