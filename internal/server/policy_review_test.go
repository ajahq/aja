package server_test

import (
	"context"
	_ "embed"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The Review change summary, the applied proposal's approvals
// count and the unlocking button's opacity.

// TestReviewSummaryNotSilent: the change summary of the Review card is
// driven by the compiled models of the base and the checked policy, so it
// names the change for a new rule, a changed reason pattern of a rule and a
// changed two_person setting, and it says "Descriptions changed." for a
// description-only edit. The summary is "No summary changes." only when the
// models are equal apart from descriptions. That the server's check answer
// carries the compiled model (the real path of the text-editor Review) is
// covered by TestReviewCheckReturnsModel.
func TestReviewSummaryNotSilent(t *testing.T) {
	t.Parallel()
	// The page script is one IIFE; the test runs its body as module scope so
	// it can call the helpers directly. The body is everything between the
	// opening "(function () {" and the final ")();" call (the closing is
	// stripped whole, including the handler that runs on load).
	moduleSrc := strings.TrimPrefix(harnessAccessJS, srcUtilJS+"\n")
	firstOpen := strings.Index(moduleSrc, "{")
	bodyEnd := strings.LastIndex(moduleSrc, "}")
	moduleSrc = moduleSrc[firstOpen+1 : bodyEnd]
	// Strip the DOMContentLoaded handler registration at the end.
	handlerStart := strings.LastIndex(moduleSrc, "document.addEventListener(\"DOMContentLoaded\"")
	if handlerStart >= 0 {
		moduleSrc = strings.TrimRight(moduleSrc[:handlerStart], " \t\n")
	}
	base := map[string]any{
		"groups": []any{
			map[string]any{"name": "ops", "members": []any{"gracie", "alice"}},
		},
		"rules": []any{
			map[string]any{
				"name": "web", "description": "Use the web servers",
				"ssh":       map[string]any{"hosts": []any{"web*"}},
				"approvals": 1,
			},
		},
		"settings": map[string]any{
			"policy_approvers": []any{"ops"},
			"policy_approvals": 1,
		},
	}
	summaryText := func(t *testing.T, nextModel map[string]any) string {
		t.Helper()
		out := reviewNode(t, moduleSrc, `
const __base = `+charterMustJSON(t, base)+`;
const __next = `+charterMustJSON(t, nextModel)+`;
const el = document.getElementById("review-summary");
renderSummaryItems(changeSummaryItems(__base, __next), el);
const texts = [];
const walk = (n) => {
  for (const c of (n.children || [])) {
    texts.push(String(c.textContent));
    walk(c);
  }
};
walk(el);
globalThis.__out = texts.join(" | ");
`)
		return strings.Trim(strings.TrimPrefix(strings.TrimSuffix(out, "\n"), "__out = "), "\"")
	}

	// Adding a rule names the rule.
	added := cloneModel(base)
	added["rules"] = append(added["rules"].(sliceAny), map[string]any{
		"name": "db", "description": "Use the database",
		"ssh":       map[string]any{"hosts": []any{"db*"}},
		"approvals": 1,
	})
	if s := summaryText(t, added); strings.Contains(s, "No summary changes.") || !strings.Contains(s, "db") {
		t.Errorf("adding a rule: summary = %q, want it to name the rule", s)
	}

	// Changing a rule's reason_pattern names the rule.
	pattern := cloneModel(base)
	rules := pattern["rules"].(sliceAny)
	rules[0].(map[string]any)["reason_pattern"] = "^fix: .*"
	if s := summaryText(t, pattern); strings.Contains(s, "No summary changes.") || !strings.Contains(s, "web") {
		t.Errorf("changing a reason_pattern: summary = %q, want it to name the rule", s)
	}

	// Changing settings.two_person names the setting.
	two := cloneModel(base)
	two["settings"].(map[string]any)["two_person"] = false
	if s := summaryText(t, two); strings.Contains(s, "No summary changes.") || !strings.Contains(s, "two_person") {
		t.Errorf("changing two_person: summary = %q, want it to name the setting", s)
	}

	// Changing a rule's reason_hint, notify, approvals, approvers, agents,
	// max_ttl or decision is named too (one case per attribute).
	for _, mutate := range []struct {
		name   string
		key    string
		want   string
		setKey func(m map[string]any, v any)
	}{{
		name:   "reason_hint",
		key:    "reason_hint",
		want:   "web",
		setKey: func(m map[string]any, v any) { m["reason_hint"] = v },
	}, {
		name:   "notify",
		key:    "notify",
		want:   "web",
		setKey: func(m map[string]any, v any) { m["notify"] = v },
	}, {
		name:   "approvals",
		key:    "approvals",
		want:   "web",
		setKey: func(m map[string]any, v any) { m["approvals"] = v },
	}, {
		name:   "approvers",
		key:    "approvers",
		want:   "web",
		setKey: func(m map[string]any, v any) { m["approvers"] = v },
	}, {
		name:   "agents",
		key:    "agents",
		want:   "web",
		setKey: func(m map[string]any, v any) { m["agents"] = v },
	}, {
		name:   "max_ttl",
		key:    "max_ttl",
		want:   "web",
		setKey: func(m map[string]any, v any) { m["max_ttl"] = v },
	}, {
		name:   "decision",
		key:    "decision",
		want:   "web",
		setKey: func(m map[string]any, v any) { m["decision"] = v },
	}, {
		name:   "ssh scope",
		key:    "ssh",
		want:   "web",
		setKey: func(m map[string]any, v any) { m["ssh"] = v },
	}} {
		m := cloneModel(base)
		r := m["rules"].(sliceAny)[0].(map[string]any)
		switch mutate.key {
		case "notify":
			mutate.setKey(r, false)
		case "approvals":
			mutate.setKey(r, 2)
		case "approvers":
			mutate.setKey(r, []any{"ops", "alice"})
		case "agents":
			mutate.setKey(r, []any{"assistant"})
		case "max_ttl":
			mutate.setKey(r, 7200)
		case "decision":
			mutate.setKey(r, "deny")
		case "ssh":
			mutate.setKey(r, map[string]any{"hosts": []any{"web*", "db*"}})
		default:
			mutate.setKey(r, "a value")
		}
		if s := summaryText(t, m); strings.Contains(s, "No summary changes.") || !strings.Contains(s, mutate.want) {
			t.Errorf("changing %s: summary = %q, want it to name the rule", mutate.name, s)
		}
	}

	// Changing the settings' reason_pattern, reason_hint,
	// policy_approvers, policy_approvals or approval_window is named too.
	for _, mutate := range []struct {
		name string
		key  string
		val  any
	}{
		{"settings reason_pattern", "reason_pattern", "^fix: .*"},
		{"settings reason_hint", "reason_hint", "say what it fixes"},
		{"policy_approvers", "policy_approvers", []any{"ops", "alice"}},
		{"policy_approvals", "policy_approvals", 2},
		{"approval_window", "approval_window", "2h"},
	} {
		m := cloneModel(base)
		m["settings"].(map[string]any)[mutate.key] = mutate.val
		if s := summaryText(t, m); strings.Contains(s, "No summary changes.") || !strings.Contains(s, mutate.key) {
			t.Errorf("changing %s: summary = %q, want it to name the setting", mutate.name, s)
		}
	}

	// A description-only edit says "Descriptions changed." and nothing else
	// about the change.
	desc := cloneModel(base)
	desc["rules"].(sliceAny)[0].(map[string]any)["description"] = "A different description"
	if s := summaryText(t, desc); !strings.Contains(s, "Descriptions changed.") {
		t.Errorf("description-only edit: summary = %q, want \"Descriptions changed.\"", s)
	}

	// Equal models apart from nothing say "No summary changes."
	if s := summaryText(t, cloneModel(base)); s != "No summary changes." {
		t.Errorf("unchanged model: summary = %q, want \"No summary changes.\"", s)
	}
}

// TestReviewCheckReturnsModel: POST /api/policy/check answers with the
// compiled model of the checked policy (model), so the Review card can
// compare it against the base model for the change summary. Both the text
// and the model body carry the model in the answer.
func TestReviewCheckReturnsModel(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	var pol struct {
		Text  string `json:"text"`
		Model struct {
			Rules []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
				Approvals   int    `json:"approvals"`
				SSH         struct {
					Hosts []string `json:"hosts"`
				} `json:"ssh"`
			} `json:"rules"`
		} `json:"model"`
	}
	req := httptest.NewRequest("GET", "/api/policy", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("get policy: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); err != nil {
		t.Fatal(err)
	}

	body, err := json.Marshal(map[string]any{"text": pol.Text})
	if err != nil {
		t.Fatal(err)
	}
	req2 := httptest.NewRequest("POST", "/api/policy/check", strings.NewReader(string(body)))
	req2.Header.Set("Cookie", "aja_session="+cookie)
	req2.Header.Set("X-Aja", "1")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("check: %d %s", rec2.Code, rec2.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["ok"] != true {
		t.Fatalf("check ok = %v, want true", out["ok"])
	}
	model, ok := out["model"].(map[string]any)
	if !ok {
		t.Fatalf("check response has no model: %v", out)
	}
	rules, ok := model["rules"].([]any)
	if !ok || len(rules) == 0 {
		t.Fatalf("check model rules = %v, want the policy's rules", model["rules"])
	}
	r0, _ := rules[0].(map[string]any)
	if r0["name"] != pol.Model.Rules[0].Name {
		t.Errorf("check model rule = %v, want the first policy rule", r0)
	}
	if d, _ := r0["description"].(string); d != pol.Model.Rules[0].Description {
		t.Errorf("check model rule description = %q, want %q", d, pol.Model.Rules[0].Description)
	}
	if _, ok := r0["ssh"]; !ok {
		t.Errorf("check model rule = %v, want the rule's connector scope", r0)
	}

	// The model body answers with the compiled model of the given model too.
	modelBody, err := json.Marshal(map[string]any{"model": model})
	if err != nil {
		t.Fatal(err)
	}
	req3 := httptest.NewRequest("POST", "/api/policy/check", strings.NewReader(string(modelBody)))
	req3.Header.Set("Cookie", "aja_session="+cookie)
	req3.Header.Set("X-Aja", "1")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != 200 {
		t.Fatalf("check (model): %d %s", rec3.Code, rec3.Body.String())
	}
	var out3 map[string]any
	if err := json.Unmarshal(rec3.Body.Bytes(), &out3); err != nil {
		t.Fatal(err)
	}
	if out3["ok"] != true {
		t.Fatalf("check (model) ok = %v, want true", out3["ok"])
	}
	if _, ok := out3["model"].(map[string]any); !ok {
		t.Fatalf("check (model) response = %v, want a model", out3)
	}
}

// TestReviewAppliedApprovalsCount: the applied proposal page shows its
// recorded approvals (at least 1), not 0, read from the policy history.
func TestReviewAppliedApprovalsCount(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	h := env.srv.Routes()
	cookie := gracieCookie(t, env, h)

	id := createProposal(t, env, h, cookie, "review2-applied")
	code, out := approveProposal(t, env, h, cookie, id)
	if code != 200 || out["state"] != "applied" {
		t.Fatalf("approve: %d %v", code, out)
	}

	// The history API answers with the recorded approvals of the applied
	// proposal, filtered by its id.
	req := httptest.NewRequest("GET", "/api/policy/history?proposal="+id, nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("history: %d %s", rec.Code, rec.Body.String())
	}
	var list []struct {
		Version    int      `json:"version"`
		ProposalID string   `json:"proposal_id"`
		AppliedBy  []string `json:"applied_by"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ProposalID != id {
		t.Fatalf("history list = %v, want the one applied proposal", list)
	}
	if len(list[0].AppliedBy) < 1 {
		t.Fatalf("applied_by = %v, want at least one approval", list[0].AppliedBy)
	}
}

// sliceAny is []any in the test's model values.
type sliceAny = []any

func cloneModel(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return out
}

// reviewNode runs the given module source with node against the same fake
// DOM harness as the access.js tests (the shape of the UI rule form tests),
// and returns what the source printed.
func reviewNode(t *testing.T, script, source string) string {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not on PATH")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	src := reviewGlobals + "\n" + srcUtilJS + "\n" + script + "\n" + "(async () => {\n" + source + "\n})();\nawait new Promise((r) => setTimeout(r, 50));\nconsole.log(\"__out = \" + (typeof __out === \"string\" ? JSON.stringify(__out) : String(__out)));\n"
	cmd := exec.CommandContext(ctx, "node", "--input-type=module", "-")
	cmd.Stdin = strings.NewReader(src)
	var out, errb strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("node failed: %v\nstdout:\n%s\nstderr:\n%s", err, out.String(), errb.String())
	}
	return out.String()
}

// reviewGlobals is the fake DOM the page runs in: the elements the Review
// card uses, the app.js globals access.js uses and the page's policy.
const reviewGlobals = `
globalThis.__store = {};
const store = __store;
globalThis.localStorage = {
  getItem: (k) => (k in store ? store[k] : null),
  setItem: (k, v) => { store[k] = String(v); },
  removeItem: (k) => { delete store[k]; },
};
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
    querySelectorAll(sel) { return []; },
    setAttribute(k, v) { this._attrs[k] = String(v); },
    getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; },
  };
  return e;
}
const els = {
  "edit": mkEl(),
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
globalThis.toast = function (text) {};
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

// v0.1.2 release fixes (the defects a release browser check found):
// the rule form's max duration is in the model from the start, the diff
// text is readable, the account button has one caret, the review summary
// names what changed, and "Any agent" disables the picker.

// ceilingPolicy is the fetch mock with one applied rule, lab-pods.
const ceilingPolicy = `
globalThis.__policy.model = {
  groups: [{ name: "ops", members: ["gracie", "alice"] }],
  rules: [{ name: "lab-pods", description: "", decision: "approve", agents: ["assistant"],
            k8s: { cluster: "lab", namespaces: ["default"], resources: ["pods"], verbs: ["get"] },
            max_ttl: 3600, approvers: ["ops"], approvals: 1 }],
};
`

// TestNewRuleHasMaxTTL: the duration the new rule form shows
// ("1 h") is in the model before the select is touched.
func TestNewRuleHasMaxTTL(t *testing.T) {
	t.Parallel()
	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+`
`+uiruleformHelpers+`
__domReady();
await new Promise((r) => setTimeout(r, 100));
const form = await openForm("fresh");
const sel = rowByLabel(form, "Max duration").querySelectorAll("SELECT")[0];
if (sel.value !== "3600") { throw new Error("the select shows " + sel.value); }
// Only the name and a field that is not the duration are touched.
const desc = rowByLabel(form, "Description").children[1];
desc.value = "x";
desc.dispatch("input");
const rule = draftRule("fresh");
if (!rule || rule.max_ttl !== 3600) {
  throw new Error("the model has no max_ttl of 3600: " + JSON.stringify(rule));
}
// Never allow drops it again; Needs approval brings it back.
const radios = form.querySelectorAll("INPUT").filter((i) => i.type === "radio");
const deny = radios.filter((r) => r.value === "deny")[0];
deny.checked = true; deny.dispatch("change");
if ("max_ttl" in draftRule("fresh")) { throw new Error("a deny rule keeps its max_ttl"); }
const ok = radios.filter((r) => r.value === "approve")[0];
ok.checked = true; ok.dispatch("change");
if (draftRule("fresh").max_ttl !== 3600) { throw new Error("the max_ttl did not come back"); }
`)
}

// TestDurationsFollowTheCeiling: with a known connector
// ceiling the list offers no longer duration; without one it keeps the list.
func TestDurationsFollowTheCeiling(t *testing.T) {
	t.Parallel()
	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+`
`+uiruleformHelpers+`
globalThis.__catalog.ttl_ceilings = { ssh: 1800, k8s: 7200 };
__domReady();
await new Promise((r) => setTimeout(r, 100));
const form = await openForm("capped");
const sel = rowByLabel(form, "Max duration").querySelectorAll("SELECT")[0];
const vals = sel.children.map((o) => o.value);
if (JSON.stringify(vals) !== JSON.stringify(["900", "1800", "custom"])) {
  throw new Error("the durations are " + JSON.stringify(vals));
}
if (sel.value !== "1800") { throw new Error("the preselected duration is " + sel.value); }
const desc = rowByLabel(form, "Description").children[1];
desc.value = "x"; desc.dispatch("input");
if (draftRule("capped").max_ttl !== 1800) {
  throw new Error("the model has " + JSON.stringify(draftRule("capped")));
}
`)
	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+`
`+uiruleformHelpers+`
__domReady();
await new Promise((r) => setTimeout(r, 100));
const form = await openForm("free");
const sel = rowByLabel(form, "Max duration").querySelectorAll("SELECT")[0];
const vals = sel.children.map((o) => o.value);
if (JSON.stringify(vals) !== JSON.stringify(["900", "1800", "3600", "14400", "custom"])) {
  throw new Error("the durations are " + JSON.stringify(vals));
}
`)
}

// TestReviewSummaryNamesTheChange: an edited rule's summary
// names the changed attributes and has no placeholder wording.
func TestReviewSummaryNamesTheChange(t *testing.T) {
	t.Parallel()
	out := ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+ceilingPolicy+`
`+uiruleformHelpers+`
__domReady();
await new Promise((r) => setTimeout(r, 100));
const list = els["rules-list-access"];
const edit = list.querySelectorAll("BUTTON").filter((b) => b.textContent === "Edit")[0];
edit.hidden = false;
edit.click();
await new Promise((r) => setTimeout(r, 50));
const form = document.getElementById("form-body");
const sel = rowByLabel(form, "Max duration").querySelectorAll("SELECT")[0];
sel.value = "1800"; sel.dispatch("change");
document.getElementById("draft-review").click();
await new Promise((r) => setTimeout(r, 100));
console.log(document.getElementById("review-summary").textContent);
`)
	if !strings.Contains(out, "lab-pods") || !strings.Contains(out, "max duration 1h → 30m") {
		t.Errorf("the summary does not name the changed duration: %q", out)
	}
	if strings.Contains(out, "new wording") {
		t.Errorf("the summary has placeholder text: %q", out)
	}
}

// TestDiffTextContrast: the diff text tokens keep 4.5:1 on
// the tinted diff background in every theme.
func TestDiffTextContrast(t *testing.T) {
	t.Parallel()
	blend := func(bg string, r, g, b int, a float64) string {
		h := strings.TrimPrefix(bg, "#")
		out := "#"
		for i, c := range []int{r, g, b} {
			v := ceilingHex(h[i*2 : i*2+2])
			n := int(a*float64(c) + (1-a)*float64(v) + 0.5)
			out += strings.ToUpper(ceilingPad(n))
		}
		return out
	}
	rgba := regexp.MustCompile(`rgba\((\d+), (\d+), (\d+), ([0-9.]+)\)`)
	blocks := []string{":root", `:root[data-theme="light"]`, `:root[data-theme="dark"]`, `:root[data-theme="system"]`}
	for _, sel := range blocks {
		tok := lightTokens(themeBlock(srcThemeCSS, sel))
		for _, kind := range []string{"add", "del"} {
			m := rgba.FindStringSubmatch(tok["--color-diff-"+kind+"-bg"])
			text := tok["--color-diff-"+kind+"-text"]
			if m == nil || text == "" {
				t.Errorf("%s: no diff %s tokens", sel, kind)
				continue
			}
			bg := blend(tok["--color-surface-raised"], ceilingAtoi(m[1]), ceilingAtoi(m[2]), ceilingAtoi(m[3]), 0.15)
			if r := lightContrast(text, bg); r < 4.5 {
				t.Errorf("%s: diff %s text %s on %s: %.2f:1, want 4.5:1", sel, kind, text, bg, r)
			}
		}
	}
	// The system theme in dark mode.
	i := strings.Index(srcThemeCSS, "@media (prefers-color-scheme: dark)")
	if i < 0 {
		t.Fatal("no prefers-color-scheme block")
	}
	rest := srcThemeCSS[i:]
	if !strings.Contains(rest[:strings.Index(rest, "@media (forced-colors")], "--color-diff-add-text") {
		t.Error("the system dark theme has no diff text tokens")
	}
	if !strings.Contains(srcAppCSS, "color: var(--color-diff-add-text)") ||
		!strings.Contains(srcAppCSS, "color: var(--color-diff-del-text)") {
		t.Error("app.css does not use the diff text tokens")
	}
	// The line numbers in the gutter of a tinted line use the same tokens,
	// so they have the same contrast (the faint text token is below 4.5:1
	// on the tint). The text test above covers every theme block.
	for _, kind := range []string{"add", "del"} {
		re := regexp.MustCompile(`(?s)\.prop-diff \.diff-line\.` + kind + ` \.diff-no\s*\{[^}]*color:\s*var\(--color-diff-` + kind + `-text\)`)
		if !re.MatchString(srcAppCSS) {
			t.Errorf("the %s line number does not use the diff %s text token", kind, kind)
		}
	}
}

func ceilingHex(s string) int {
	n := 0
	for _, c := range s {
		n *= 16
		switch {
		case c >= '0' && c <= '9':
			n += int(c - '0')
		case c >= 'a' && c <= 'f':
			n += int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			n += int(c-'A') + 10
		}
	}
	return n
}

func ceilingPad(n int) string {
	const d = "0123456789abcdef"
	return string([]byte{d[n/16], d[n%16]})
}

func ceilingAtoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

// TestNewRuleOpensNoDraft: opening the New rule form, and typing a
// name into it, creates no draft: the banner stays hidden until a real field
// changes the model.
func TestNewRuleOpensNoDraft(t *testing.T) {
	t.Parallel()
	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+`
`+uiruleformHelpers+`
__domReady();
await new Promise((r) => setTimeout(r, 100));
const banner = els["draft-banner"];
document.getElementById("new-rule").click();
await new Promise((r) => setTimeout(r, 50));
if (!banner.hidden) { throw new Error("the banner shows on open: " + els["draft-count"].textContent); }
const form = document.getElementById("form-body");
const name = rowByLabel(form, "Name").children[1];
name.value = "web";
name.dispatch("input");
await new Promise((r) => setTimeout(r, 50));
if (!banner.hidden) { throw new Error("the banner shows after only a name: " + els["draft-count"].textContent); }
// A real edit shows the banner; Discard -> Yes clears it, Discard -> No keeps it.
const desc = rowByLabel(form, "Description").children[1];
desc.value = "x";
desc.dispatch("input");
await new Promise((r) => setTimeout(r, 50));
if (banner.hidden) { throw new Error("a real edit shows no banner"); }
const discard = els["draft-discard"];
const confirmBox = banner.children.filter((c) => c.className === "confirm-inline")[0];
if (!confirmBox) { throw new Error("no inline confirm in the banner"); }
const btn = (t) => confirmBox.children.filter((c) => c.textContent === t)[0];
// Discard -> No keeps the draft and restores the button.
discard.click();
if (!discard.hidden || confirmBox.hidden) { throw new Error("Discard did not ask"); }
btn("No").click();
if (discard.hidden || !confirmBox.hidden) { throw new Error("No did not restore the button"); }
if (banner.hidden || !draftRule("web")) { throw new Error("No lost the draft"); }
// Discard -> Yes clears it.
discard.click();
btn("Yes").click();
await new Promise((r) => setTimeout(r, 50));
if (!banner.hidden) { throw new Error("Yes left the banner: " + els["draft-count"].textContent); }
if (draftRule("web")) { throw new Error("Yes left the draft rule"); }
`)
}

// ruleSummarySummaries runs changeSummaryItems for the two models and returns
// the sentences.
func ruleSummarySummaries(t *testing.T, base, next map[string]any) string {
	t.Helper()
	src := strings.TrimPrefix(harnessAccessJS, srcUtilJS+"\n")
	src = src[strings.Index(src, "{")+1 : strings.LastIndex(src, "}")]
	if i := strings.LastIndex(src, "document.addEventListener(\"DOMContentLoaded\""); i >= 0 {
		src = strings.TrimRight(src[:i], " \t\n")
	}
	out := reviewNode(t, src, `
globalThis.__out = changeSummaryItems(`+charterMustJSON(t, base)+`, `+charterMustJSON(t, next)+`).join(" | ");
`)
	return strings.Trim(strings.TrimPrefix(strings.TrimSuffix(out, "\n"), "__out = "), "\"")
}

// TestSummaryNamesEveryField: the review summary names a changed
// reason pattern, hint and notify flag, and never falls back to "other
// settings".
func TestSummaryNamesEveryField(t *testing.T) {
	t.Parallel()
	rule := func(extra map[string]any) map[string]any {
		r := map[string]any{"name": "web", "decision": "approve", "approvals": 1, "ssh": map[string]any{"hosts": []any{"web*"}}}
		for k, v := range extra {
			r[k] = v
		}
		return r
	}
	model := func(r map[string]any) map[string]any {
		return map[string]any{"groups": []any{}, "rules": []any{r}}
	}
	for _, c := range []struct {
		name  string
		extra map[string]any
		want  string
	}{
		{"pattern", map[string]any{"reason_pattern": "^[A-Z]+-[0-9]+"}, `reason pattern none → ^[A-Z]+-[0-9]+`},
		{"hint", map[string]any{"reason_hint": "ticket id"}, `hint none → ticket id`},
		{"notify", map[string]any{"notify": true}, `notify default → on`},
		{"unknown key", map[string]any{"future_field": 1}, `future field`},
	} {
		s := ruleSummarySummaries(t, model(rule(nil)), model(rule(c.extra)))
		// The JS prints the arrow as a character; compare with it decoded.
		want := strings.ReplaceAll(c.want, `→`, "→")
		if !strings.Contains(s, want) && !strings.Contains(s, c.want) {
			t.Errorf("%s: summary = %q, want it to contain %q", c.name, s, want)
		}
		if strings.Contains(s, "other settings") {
			t.Errorf("%s: summary still says other settings: %q", c.name, s)
		}
	}
	// A team change names what changed.
	g := func(members ...any) map[string]any {
		return map[string]any{"groups": []any{map[string]any{"name": "ops", "members": members}}, "rules": []any{}}
	}
	if s := ruleSummarySummaries(t, g("a"), g("a", "b")); !strings.Contains(s, "members a") {
		t.Errorf("team change: summary = %q, want the members named", s)
	}
}

// TestRuleFormReasonFields: the rule form has "Reason must match"
// and "Hint" fields that write reason_pattern / reason_hint to the model,
// are preloaded from an existing rule, and are removed again when emptied.
func TestRuleFormReasonFields(t *testing.T) {
	t.Parallel()
	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+`
`+uiruleformHelpers+`
__domReady();
await new Promise((r) => setTimeout(r, 100));
const form = await openForm("tickets");
const pat = rowByLabel(form, "Reason must match").children[1];
const hint = rowByLabel(form, "Hint").children[1];
pat.value = "^[A-Z]+-[0-9]+"; pat.dispatch("input");
hint.value = "Name the ticket"; hint.dispatch("input");
let r = draftRule("tickets");
if (!r || r.reason_pattern !== "^[A-Z]+-[0-9]+" || r.reason_hint !== "Name the ticket") {
  throw new Error("the model lacks the reason fields: " + JSON.stringify(r));
}
pat.value = ""; pat.dispatch("input");
hint.value = ""; hint.dispatch("input");
r = draftRule("tickets");
if ("reason_pattern" in r || "reason_hint" in r) {
  throw new Error("emptied fields stay in the model: " + JSON.stringify(r));
}
`)
	// An existing rule's values are shown and survive an unrelated edit.
	ruleFormNode(t, uiruleformGlobals+harnessAccessJS+`
`+uiruleformFetch+`
globalThis.__policy.model.rules = [{ name: "t", decision: "approve", agents: ["assistant"],
  ssh: { hosts: ["web*"], logins: ["deploy"] }, max_ttl: 3600, approvers: ["ops"], approvals: 1,
  reason_pattern: "TICKET-[0-9]+", reason_hint: "the ticket id" }];
`+uiruleformHelpers+`
__domReady();
await new Promise((r) => setTimeout(r, 100));
const edit = els["rules-list-access"].querySelectorAll("BUTTON").filter((b) => b.textContent === "Edit")[0];
edit.hidden = false; edit.click();
await new Promise((r) => setTimeout(r, 50));
const form = document.getElementById("form-body");
if (rowByLabel(form, "Reason must match").children[1].value !== "TICKET-[0-9]+") { throw new Error("pattern not preloaded"); }
if (rowByLabel(form, "Hint").children[1].value !== "the ticket id") { throw new Error("hint not preloaded"); }
const d = rowByLabel(form, "Description").children[1];
d.value = "x"; d.dispatch("input");
const r = draftRule("t");
if (r.reason_pattern !== "TICKET-[0-9]+" || r.reason_hint !== "the ticket id") { throw new Error("lost on edit: " + JSON.stringify(r)); }
`)
}

// TestInboxRangeIncludesUndecided: the date range filters on the
// time a request was created, so a request that was never decided (here an
// expired one) is in every range that covers its day.
func TestInboxRangeIncludesUndecided(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-post020b-_-")
	day := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	env.srv.SetNow(func() time.Time { return day })
	t.Cleanup(func() { env.srv.SetNow(time.Now) })
	approved := uidatesCreate(t, env, h)
	uidatesApprove(t, env, h, approved, reg)
	expired := uidatesCreate(t, env, h)
	// Much later: the unanswered request has expired.
	env.srv.SetNow(func() time.Time { return day.Add(48 * time.Hour) })
	cookie := signinSoftPasskey(t, env, h, reg)

	for _, q := range []string{"", "since=2026-10-01", "since=2026-10-01&until=2026-10-01"} {
		_, body := uidatesInbox(t, h, cookie, q)
		got := strings.Join(uidatesRecentIDs(t, body), ",")
		if !strings.Contains(got, approved) || !strings.Contains(got, expired) {
			t.Errorf("GET /api/inbox?%s: recent = %s, want both %s and %s", q, got, approved, expired)
		}
	}
	_, body := uidatesInbox(t, h, cookie, "since=2026-10-05")
	if got := uidatesRecentIDs(t, body); len(got) != 0 {
		t.Errorf("a range after the day shows %v", got)
	}
}

// After proposing a policy change the page confirms it (a toast) and
// the editor goes back to normal (the Review card closes, the one-line
// summary is cleared, the draft is discarded, the result line is emptied and
// the Changes tab is shown). The static test below checks the contract in
// access.js; the DOM test drives the real script in node (the editor
// harness) and checks what the person sees.

// editorConfirmGlobals is the DOM harness for running access.js in node: the page's
// elements, the app.js globals access.js uses (plural, meta,
// friendlyErrorText, reauthLink, getPasskey, postAssertion, window.ajaShow)
// and the toast/tab spies the test reads.
const editorConfirmGlobals = `
globalThis.__store = {};
const store = __store;
globalThis.localStorage = {
  getItem: (k) => (k in store ? store[k] : null),
  setItem: (k, v) => { store[k] = String(v); },
  removeItem: (k) => { delete store[k]; },
};
globalThis.__toasts = [];
globalThis.__selectedTab = "";
function mkEl() {
  const e = {
    tagName: "X",
    className: "",
    classList: { add: () => {}, remove: () => {} },
    _textContent: "",
    get textContent() {
      if (this.children && this.children.length > 0) {
        return this.children.map((c) => c.textContent).join("");
      }
      return this._textContent;
    },
    set textContent(v) { this._textContent = String(v); this.children = []; },
    hidden: false,
    value: "",
    checked: false,
    disabled: false,
    style: {},
    children: [],
    parent: null,
    _listeners: {},
    get firstChild() { return this.children[0] || null; },
    appendChild(c) { this.children.push(c); c.parent = this; return c; },
    removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) { this.children.splice(i, 1); c.parent = null; } return c; },
    addEventListener(ev, fn) { (this._listeners[ev] = this._listeners[ev] || []).push(fn); },
    removeEventListener() {},
    dispatch(ev) { (this._listeners[ev] || []).slice().forEach((fn) => fn.call(this, { preventDefault: () => {} })); },
    click() { if (!this.disabled) this.dispatch("click"); },
    querySelectorAll: function (sel) {
      const out = [];
      const tag = String(sel).toUpperCase();
      (function walk(n) {
        for (const c of (n.children || [])) {
          if (c.tagName && c.tagName === tag) out.push(c);
          walk(c);
        }
      })(this);
      return out;
    },
    querySelector: function (sel) {
      const all = this.querySelectorAll(sel);
      return all.length > 0 ? all[0] : null;
    },
    insertAdjacentElement: () => {},
    remove() { if (this.parent) this.parent.children.splice(this.parent.children.indexOf(this), 1); },
    _attrs: {},
    setAttribute(k, v) { this._attrs[k] = String(v); },
    removeAttribute(k) { delete this._attrs[k]; },
    getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; },
    scrollIntoView: () => {},
    focus() {},
    setSelectionRange() {},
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
  "edit": mkEl(),
  "edit-title": mkEl(),
  "edit-text": mkEl(),
  "edit-errors": mkEl(),
  "tab-edit": {},
  "tab-rules": {},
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
  "proposals-error": mkEl(),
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
  addEventListener: (ev, fn) => { if (ev === "DOMContentLoaded") globalThis.__domReady = fn; },
};
globalThis.__canChangePolicy = "1";
globalThis.meta = (k) => (k === "can_change_policy" ? globalThis.__canChangePolicy : k === "person" ? "gracie" : "");
globalThis.window = {
  ajaShow: function (el, text) { el.textContent = text; el.hidden = !text; },
  location: { href: "", pathname: "/rules" },
  ajaTabs: { select: (name) => { globalThis.__selectedTab = name; } },
};
globalThis.ajaTabs = globalThis.window.ajaTabs;
Object.defineProperty(globalThis, "navigator", {
  configurable: true,
  writable: true,
  value: {
    credentials: {
      get: () => Promise.resolve({
        rawId: new Uint8Array([1, 2, 3]),
        response: {
          rawId: new Uint8Array([1, 2, 3]),
          clientDataJSON: new Uint8Array([1]),
          authenticatorData: new Uint8Array([1]),
          signature: new Uint8Array([1]),
        },
      }),
    },
  },
});
// The toast (app.js) and the app.js globals access.js uses.
// Every toast is recorded, so "exactly one toast" also catches a stray earlier one.
globalThis.toast = function (text) { globalThis.__toasts.push(String(text)); };
function plural(n, one, many) { return n === 1 ? one : many; }
function getPasskey(rpId, challenge, allowIds) {
  return globalThis.navigator.credentials.get({ publicKey: { challenge: challenge, allowCredentials: allowIds } });
}
globalThis.__approveOut = { ok: true, error: null, out: { state: "applied" } };
function postAssertion(path, cred) {
  globalThis.__approvePath = path;
  return Promise.resolve(globalThis.__approveOut);
}
var ERROR_WORDS = { reauth_required: "For your safety, sign in again to do this." };
function friendlyErrorText(code) {
  if (!code) { return ""; }
  if (typeof code === "string" && ERROR_WORDS[code]) { return ERROR_WORDS[code]; }
  return String(code);
}
function reauthLink() {
  var el = document.createElement("span");
  el.textContent = "For your safety, ";
  var a = document.createElement("a");
  a.href = "/signin?next=" + encodeURIComponent(window.location.pathname);
  a.textContent = "sign in again";
  el.appendChild(a);
  el.appendChild(document.createTextNode(" to do this."));
  return el;
}
function reauthResult(result) {
  while (result.firstChild) {
    result.removeChild(result.firstChild);
  }
  result.appendChild(reauthLink());
  result.hidden = false;
  result.classList.add("error");
}
`

// editorConfirmFetch is the mock fetch: the policy and the pending proposals come
// from the real server, the proposal is created with a 201 and the grant is
// the proposal's bytes.
func editorConfirmFetch(t *testing.T, policyJSON string) string {
	t.Helper()
	return `
globalThis.__responses = {};
globalThis.__responses["/api/policy"] = ` + policyJSON + `;
globalThis.__responses["/api/catalog"] = {"groups":[],"rules":[]};
globalThis.__responses["/api/people"] = [];
globalThis.__responses["/api/policy/proposals"] = [];
globalThis.fetch = (url, opts) => {
  const u = String(url);
  const method = opts && opts.method ? String(opts.method) : "GET";
  if (u === "/api/policy/check") {
    // Accept the editor's text: echo it back as valid canonical text.
    const body = JSON.parse(String(opts && opts.body));
    const text = body && body.text ? String(body.text) : "";
    return Promise.resolve({
      ok: true,
      status: 200,
      json: () => Promise.resolve({ ok: true, text: text, summary: ["edited"] }),
    });
  }
  if (u === "/api/policy/proposals" && method === "POST") {
    const status = globalThis.__createStatus || 201;
    const body = globalThis.__createBody || { id: "prop-1", diff: [] };
    return Promise.resolve({
      ok: status === 201,
      status: status,
      json: () => Promise.resolve(body),
    });
  }
  const r = globalThis.__responses[u];
  if (!r) { throw new Error("unmocked url: " + u); }
  return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(r) });
};
`
}

// editorProposeJS drives the editor to a proposal: a change typed in,
// reviewed and given a one-line summary, then sent for approval.
const editorProposeJS = `
const ta = document.getElementById("edit-text");
ta.value = ta.value + "\n# a change";
document.getElementById("edit-review-btn").click();
await new Promise((r) => setTimeout(r, 100));
const summary = document.getElementById("propose-summary");
summary.value = "Add a team";
document.getElementById("propose-btn").click();
await new Promise((r) => setTimeout(r, 200));
const result = document.getElementById("propose-result");
`

// editorRedirectedJS: the proposal page is the place where the approval
// happens, so a created proposal sends the person there.
const editorRedirectedJS = `
if (window.location.href !== "/access/proposal/prop-1") throw new Error("the page stayed on " + window.location.href);
`

// TestEditorConfirmFlows: after the proposal page is its own screen, what a
// created proposal leaves on the Rules page, and what stays after a failure.
//
//   - non-approver: the person sends a change for approval: the draft is
//     discarded (the result line is empty, the banner hides and the Changes
//     tab is shown) and the page goes to the proposal page.
//   - approver: the same, for a policy approver: the draft is discarded and
//     the page goes to the proposal page, where the approval happens.
//   - error: the proposal fails: the message stays in the result line, the
//     one-line summary is kept and nothing is reset, so the person can fix
//     the change and try again.
//   - history: after a created proposal the policy history list is reloaded,
//     so a change that was applied shows up without a page reload.
func TestEditorConfirmFlows(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, pre, body string }{
		{"non-approver", `globalThis.__canChangePolicy = "0";`, `
// The first Review opens the editor with the current policy; the change is
// typed in and reviewed again.
const ta = document.getElementById("edit-text");
document.getElementById("edit-review-btn").click();
await new Promise((r) => setTimeout(r, 100));
ta.value = ta.value + "\n# a change";
document.getElementById("edit-review-btn").click();
await new Promise((r) => setTimeout(r, 100));
const summary = document.getElementById("propose-summary");
summary.value = "Add a team";
document.getElementById("propose-btn").click();
await new Promise((r) => setTimeout(r, 200));

const result = document.getElementById("propose-result");
if (result.firstChild !== null) throw new Error("the result line is not empty");
if (result.hidden !== true) throw new Error("the result line is still shown");
if (document.getElementById("draft-banner").hidden !== true) throw new Error("the unsaved-changes banner is still shown");
if (__selectedTab !== "changes") throw new Error("the Changes tab was not selected (got " + __selectedTab + ")");
if (summary.value !== "") throw new Error("the one-line summary was not cleared");
if (!document.getElementById("review").hidden) throw new Error("the Review card is still open");
if (!document.getElementById("propose-btn").disabled) throw new Error("Propose is not disabled for the next edit");
` + editorRedirectedJS},
		{"approver", ``, editorProposeJS + `
if (result.firstChild !== null) throw new Error("the result line is not empty");
if (result.hidden !== true) throw new Error("the result line is still shown");
if (document.getElementById("draft-banner").hidden !== true) throw new Error("the unsaved-changes banner is still shown");
if (__selectedTab !== "changes") throw new Error("the Changes tab was not selected (got " + __selectedTab + ")");
if (summary.value !== "") throw new Error("the one-line summary was not cleared");
if (!document.getElementById("review").hidden) throw new Error("the Review card is still open");
if (!document.getElementById("propose-btn").disabled) throw new Error("Propose is not disabled for the next edit");
` + editorRedirectedJS},
		{"error keeps the form", `globalThis.__createStatus = 400;
globalThis.__createBody = { ok: false, errors: [{ line: 3, col: 1, message: "the policy does not check" }] };`, editorProposeJS + `
if (result.hidden) throw new Error("the error message is not shown");
if (result.textContent.indexOf("the policy does not check") === -1) {
  throw new Error("the error message is missing: " + JSON.stringify(result.textContent));
}
if (summary.value !== "Add a team") throw new Error("the one-line summary was cleared on an error");
if (document.getElementById("review").hidden) throw new Error("the Review card was closed on an error");
if (document.getElementById("propose-btn").disabled) throw new Error("Propose stayed disabled on an error");
if (__toasts.length !== 0) throw new Error("an error showed a confirmation toast: " + JSON.stringify(__toasts));
if (window.location.href !== "") throw new Error("the page moved on after a failed proposal");
`},
		{"history reloaded", `globalThis.window.ajaReloadPolicyHistory = function () { globalThis.__historyReloaded = true; };`, editorProposeJS + `
if (globalThis.__historyReloaded !== true) {
  throw new Error("the policy history was not reloaded after the proposal");
}
`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			env, _, _ := setupTwoPersonServer(t, "")
			cookie := gracieCookie(t, env, env.srv.Routes())
			policy := editorConfirmPolicy(t, env, cookie)
			runNode(t, editorConfirmGlobals+harnessAccessJS+`
`+editorConfirmFetch(t, policy)+`
`+tc.pre+`
__domReady();
await new Promise((r) => setTimeout(r, 100));
`+tc.body)
		})
	}
}

// editorConfirmPolicy returns the /api/policy response of the test server.
func editorConfirmPolicy(t *testing.T, env *testEnv, cookie string) string {
	t.Helper()
	h := env.srv.Routes()
	req := httptest.NewRequest("GET", "/api/policy", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/policy: %d", rec.Code)
	}
	b, err := io.ReadAll(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Two fixes from the batch-2 browser check.
//
//  1. After Propose → Approve the Changes tab showed "Nothing here yet" in
//     "Policy history" until the page was reloaded: the policy history list
//     (static/policy_history.js) is now reloaded after the change.
//  2. The request page's sticky decision column left a 69 px gap below the
//     top of the window once the top bar had scrolled away: the top bar
//     now sticks to the top of the window on a wide screen, so the column
//     sits right below it.
//
// The tests below read the scripts and the stylesheet (static checks) and
// drive access.js in node (the DOM check, the editor harness).

// A proposal that is no longer pending shows no empty "Proposed by",
// "Proposed", "Summary" or "What changes" labels.
func TestPolishDecidedProposalHidesEmptyRows(t *testing.T) {
	t.Parallel()
	runNode(t, refreshDom+polishRealApp(t)+polishProposalPage+harnessProposalJS+`
globalThis.__pending = false;
__domReady();
await wait();
for (const id of ["proposal-by", "proposal-when", "proposal-summary-line"]) {
  const dd = document.getElementById(id);
  if (!dd.hidden || !dd.previousElementSibling.hidden) { throw new Error(id + " and its label are still shown"); }
}
if (!diffCard.hidden) { throw new Error("the empty diff card is still shown"); }
`)
}

// Approving a proposal after the policy changed shows plain words, marks the
// proposal with the state the server reports (superseded) and keeps the
// buttons hidden.
func TestPolishStaleProposalSaysWhatHappened(t *testing.T) {
	t.Parallel()
	runNode(t, refreshDom+polishRealApp(t)+polishProposalPage+harnessProposalJS+`
__domReady();
await wait();
for (const id of ["proposal-by", "proposal-summary-line"]) {
  if (document.getElementById(id).hidden) { throw new Error(id + " is hidden for a pending proposal"); }
}
globalThis.__decision = { ok: false, error: "stale", out: {} };
globalThis.__endState = "superseded";
document.getElementById("approve").listeners.click[0]();
await wait();
const want = "The policy changed after this was proposed. Propose the change again.";
const result = document.getElementById("result");
if (result.textContent !== want) { throw new Error("the result says " + result.textContent); }
if (__toasts.length !== 1 || __toasts[0] !== "error: stale") { throw new Error("the toast says " + JSON.stringify(__toasts)); }
const chip = document.getElementById("proposal-chip");
if (chip.textContent !== "superseded" || chip.className.indexOf("chip-expired") < 0) {
  throw new Error("the chip is " + chip.textContent + " / " + chip.className);
}
if (!document.getElementById("actions").hidden) { throw new Error("the decision buttons are still shown"); }
`)
}

// A created proposal goes to the proposal page: the draft is discarded like
// "Discard changes" and the page leaves the editor (the approval happens on
// the proposal page).
func TestPolishEditorCreatedProposalGoesToTheProposalPage(t *testing.T) {
	t.Parallel()
	runNode(t, editorViewGlobals+harnessAccessJS+`
`+editorViewFetch+`
__domReady();
await new Promise((r) => setTimeout(r, 150));
els["tab-edit"].hidden = false;
const ta = document.getElementById("edit-text");
ta.value = ta.value + "\n# a change";
document.getElementById("edit-review-btn").click();
await new Promise((r) => setTimeout(r, 150));
document.getElementById("propose-summary").value = "Add a team";
document.getElementById("propose-btn").click();
await new Promise((r) => setTimeout(r, 250));
if (window.location.href !== "/access/proposal/prop-1") {
  throw new Error("the page stayed on the editor (" + window.location.href + ")");
}
const draft = localStorage.getItem("aja-poc-policy-draft/gracie");
if (draft !== null) { throw new Error("the draft was not discarded: " + draft); }
if (document.getElementById("draft-banner").hidden !== true) {
  throw new Error("the unsaved-changes banner is still shown");
}
if (document.getElementById("review").hidden !== true) {
  throw new Error("the Review card is still open");
}
if (document.getElementById("propose-btn").disabled !== true) {
  throw new Error("Propose is not disabled for the next edit");
}
const result = document.getElementById("propose-result");
if (result.children.length !== 0 || result.hidden !== true) {
  throw new Error("the result line was not cleared");
}
`)
}

// TestReviewErrorsShowCountFirstAndRest: the Review card's error list shows
// "3 errors. The first:" and only the first error, the rest behind
// "Show all 3"; the "Fix the errors before proposing." line stays after the
// list and Propose stays disabled.
func TestReviewErrorsShowCountFirstAndRest(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	cookie := gracieCookie(t, env, env.srv.Routes())
	resp := ruleCheckResponses(t, env, cookie)
	runNode(t, ruleCheckGlobals+harnessAccessJS+`
`+resp+`
const realFetch = fetch;
globalThis.fetch = (url, opts) => {
  if (String(url) === "/api/policy/check" && opts && opts.method === "POST") {
    return Promise.resolve({ ok: true, status: 200,
      json: () => Promise.resolve({ ok: false, errors: [
        { line: 3, col: 5, message: "first error" },
        { line: 4, col: 1, message: "second error" },
        { line: 5, col: 2, message: "third error" },
      ] }) });
  }
  return realFetch(url, opts);
};
const get = (id) => document.getElementById(id);
get("edit-text").value = get("edit-text").value + "\n# a change";
__domReady();
await new Promise((r) => setTimeout(r, 100));
get("edit-review-btn").click();
await new Promise((r) => setTimeout(r, 150));
const box = get("review-errors");
if (box.hidden) { throw new Error("the review errors are hidden"); }
const kids = box.children;
const count = kids.find((c) => c.className === "err-count");
if (!count || count.textContent !== "3 errors. The first:") { throw new Error("count: " + (count && count.textContent)); }
const first = kids.find((c) => c.className === "err-line");
if (!first || first.textContent !== "3:5 first error") { throw new Error("first: " + (first && first.textContent)); }
// The rest is behind "Show all 3" and clicking reveals it.
const btn = kids.find((c) => c.tagName === "BUTTON");
if (!btn || btn.textContent !== "Show all 3") { throw new Error("button: " + (btn && btn.textContent)); }
const rest = kids.find((c) => c.className === "err-rest");
if (!rest || !rest.hidden) { throw new Error("no hidden rest"); }
// The other two errors are in the hidden rest, not in the visible list.
if (rest.textContent.indexOf("4:1 second error") < 0 || rest.textContent.indexOf("5:2 third error") < 0) {
  throw new Error("the rest: " + rest.textContent);
}
if (box.textContent.replace(rest.textContent, "").indexOf("second error") >= 0) {
  throw new Error("the other errors are shown: " + box.textContent);
}
btn.click();
await new Promise((r) => setTimeout(r, 20));
if (rest.hidden) { throw new Error("the rest is still hidden after the click"); }
// The fix line stays after the list.
const fix = kids.find((c) => c.textContent === "Fix the errors before proposing.");
if (!fix) { throw new Error("the fix line is missing"); }
if (kids.indexOf(fix) !== kids.length - 1) { throw new Error("the fix line is not last"); }
if (!get("propose-btn").disabled) { throw new Error("Propose is enabled with errors"); }
`)
}

// TestProposeErrorsShowCountFirstAndRest: a refused proposal with 3 errors
// shows "3 errors. The first:" and only the first error in the result line,
// the rest behind "Show all 3"; the form is kept for another try.
func TestProposeErrorsShowCountFirstAndRest(t *testing.T) {
	t.Parallel()
	env, _, _ := setupTwoPersonServer(t, "")
	cookie := gracieCookie(t, env, env.srv.Routes())
	policy := editorConfirmPolicy(t, env, cookie)
	runNode(t, editorConfirmGlobals+harnessAccessJS+`
`+editorConfirmFetch(t, policy)+`
globalThis.__createStatus = 400;
globalThis.__createBody = { ok: false, errors: [
  { line: 3, col: 1, message: "first error" },
  { line: 4, col: 2, message: "second error" },
  { line: 5, col: 3, message: "third error" },
] };
__domReady();
await new Promise((r) => setTimeout(r, 100));
const ta = document.getElementById("edit-text");
ta.value = ta.value + "\n# a change";
document.getElementById("edit-review-btn").click();
await new Promise((r) => setTimeout(r, 100));
document.getElementById("propose-summary").value = "Add a team";
document.getElementById("propose-btn").click();
await new Promise((r) => setTimeout(r, 200));
const box = document.getElementById("propose-result");
if (box.hidden) { throw new Error("the result line is hidden"); }
const count = box.children.find((c) => c.className === "err-count");
if (!count || count.textContent !== "3 errors. The first:") { throw new Error("count: " + (count && count.textContent)); }
const first = box.children.find((c) => c.className === "err-line");
if (!first || first.textContent !== "3:1 first error") { throw new Error("first: " + (first && first.textContent)); }
const rest = box.children.find((c) => c.className === "err-rest");
if (!rest || !rest.hidden) { throw new Error("no hidden rest"); }
if (box.textContent.replace(rest.textContent, "").indexOf("second error") >= 0) {
  throw new Error("the other errors are shown: " + box.textContent);
}
// The form is kept: the summary is there, Propose is enabled, no toast.
if (document.getElementById("propose-summary").value !== "Add a team") { throw new Error("the summary was cleared"); }
if (document.getElementById("propose-btn").disabled) { throw new Error("Propose stayed disabled"); }
if (__toasts.length !== 0) { throw new Error("a toast was shown: " + JSON.stringify(__toasts)); }
if (window.location.href !== "") { throw new Error("the page moved on"); }
`)
}
