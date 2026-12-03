package server_test

import (
	_ "embed"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// pageScriptList returns the shared scripts (in head order) plus the
// page-specific scripts the page handler passes to the template
// (PageScript, then PageScripts) for the given page. It mirrors
// server.go's per-page pageData and the layout template, which always
// loads theme.js in <head> and nav.js, util.js, app.js and tabs.js before the page
// scripts.
func pageScriptList(page string) []string {
	list := []string{"theme.js", "nav.js", "util.js", "app.js", "tabs.js"}
	switch page {
	case "inbox":
		list = append(list, "inbox.js")
	case "teams":
		list = append(list, "access.js", "people.js", "agents.js")
	case "rules":
		list = append(list, "access.js", "policy_history.js")
	case "proposal":
		list = append(list, "proposal.js")
	case "request":
		list = append(list, "request.js")
	case "charter":
		list = append(list, "charter.js")
	case "history":
		list = append(list, "history.js")
	case "report":
		list = append(list, "report.js")
	case "settings":
		list = append(list, "passkeys.js")
	case "signin":
		list = append(list, "signin.js")
	case "setup":
		list = append(list, "setup.js")
	case "invite":
		list = append(list, "invite.js")
	}
	return list
}

// TestPageScriptsNoGlobalClashes: for every page the server renders,
// collect the column-0 declarations (function NAME(, var NAME, let NAME,
// const NAME, class NAME) of each loaded script and fail if the same NAME
// is declared at column 0 by two scripts loaded on the same page. Before the
// fix, /rules loaded access.js and policy_history.js, both of which
// declared a column-0 function load(), so the test failed.
func TestPageScriptsNoGlobalClashes(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	var (
		funcRe    = regexp.MustCompile(`^function (\w+)`)
		classRe   = regexp.MustCompile(`^class (\w+)`)
		bindingRe = regexp.MustCompile(`^(?:var|let|const) ([\w$]+)`)
	)

	fetchScript := func(name string) string {
		req := httptest.NewRequest("GET", "/static/"+name, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /static/%s: status = %d, want 200", name, rec.Code)
		}
		body, err := io.ReadAll(rec.Body)
		if err != nil {
			t.Fatalf("GET /static/%s: read body: %v", name, err)
		}
		return string(body)
	}

	scriptDecls := func(src string) map[string]bool {
		decls := map[string]bool{}
		for _, line := range splitLines(src) {
			var m []string
			switch {
			case funcRe.MatchString(line):
				m = funcRe.FindStringSubmatch(line)
			case classRe.MatchString(line):
				m = classRe.FindStringSubmatch(line)
			case bindingRe.MatchString(line):
				m = bindingRe.FindStringSubmatch(line)
			default:
				continue
			}
			decls[m[1]] = true
		}
		return decls
	}

	for _, page := range []string{
		"inbox", "teams", "rules", "proposal", "request", "charter",
		"history", "report", "settings", "signin", "setup", "invite",
	} {
		seen := map[string]string{} // NAME -> first script that declared it
		for _, name := range pageScriptList(page) {
			decls := scriptDecls(fetchScript(name))
			for n := range decls {
				if prev, ok := seen[n]; ok {
					t.Errorf("page %s: name %q declared at column 0 by both %s and %s", page, n, prev, name)
				}
				seen[n] = name
			}
		}
	}
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

// ---------------------------------------------------------------------------
// The agents that asked to join appear in the Inbox.
//
// The Inbox reads the pending enrollments (GET /api/agents/enrollments) on
// every load and every refresh. A member is not an admin, so the endpoint
// answers 403 for them: that means "show nothing" (no card, no error). The
// cards go to "Needs you" for the people who may approve the enrollment
// (the server says who may: can_approve) and to "Waiting on others" for
// everybody else. The badges count them.

// enrolCardDom is a small DOM mock: the elements of the Inbox page, the
// globals app.js gives the page (meta, the formatters, the toast) and the
// spies the test reads (the badge counters and the toasts). The intervals
// are captured instead of run, so the test drives the page itself.
const enrolCardDom = `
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
    hidden: false,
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
    classList: { add: function () {}, remove: function () {} },
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; },
    querySelectorAll(sel) { return descendants(this).filter((el) => matchSel(el, sel)); },
    addEventListener: function () {},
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

globalThis.window = {
  ajaShow: function (el, text) { el.textContent = text; el.hidden = !text; },
  location: {
    href: "",
    pathname: "/",
    replace: function (url) { globalThis.__replaced = url; },
  },
  ajaTabs: { setCount: function (name, n) { globalThis.__counts[name] = n; } },
};
globalThis.ajaTabs = globalThis.window.ajaTabs;

globalThis.meta = (k) => (k === "person" ? "gracie" : "");
function plural(n, one, many) { return n === 1 ? one : many; }
function fmtDuration(s) { return String(s); }
function fmtWhen(t) { return String(t); }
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

function friendlyErrorText(code) { return String(code || ""); }
globalThis.__attention = 0;
globalThis.window.refreshAttention = () => { globalThis.__attention += 1; };
function toast(text) { globalThis.__toasts.push(String(text)); }
function toastError(code) { globalThis.__toasts.push("error: " + String(code)); }

globalThis.setInterval = function (fn, ms) { return { fn: fn, ms: ms }; };
globalThis.wait = () => new Promise((r) => setTimeout(r, 30));
`

// enrolCardPage is the Inbox page: its elements, the pending enrollment the
// server answers with and the answers of the other endpoints.
const enrolCardPage = `
for (const id of ["needs-list", "waiting-list", "recent-list", "standing-list",
                  "charter-waiting-list", "charter-active-list", "needs-empty",
                  "needs-hint", "inbox-error", "charter-waiting-title",
                  "charter-waiting-hint", "charter-active-title"]) {
  globalThis.__els[id] = mkEl("div");
}
globalThis.__els["inbox-error"].hidden = true;
globalThis.__els["needs-empty"].hidden = true;

// The agent that asked to join: one pending enrollment the viewer may
// approve.
globalThis.__enrollments = [
  {
    id: "enr_1",
    name: "helper",
    description: "a helper agent",
    token_fingerprint: "0123456789ab",
    ip: "10.0.0.9",
    requested_at: 1700000000,
    expires_at: 1700086400,
    can_approve: true,
  },
];
// The status the enrollments endpoint answers with (403: the viewer is not
// an admin and may not see the enrollments).
globalThis.__enrollmentsStatus = 200;

globalThis.fetch = (url) => {
  const u = String(url);
  const copy = (v) => JSON.parse(JSON.stringify(v));
  if (u === "/api/inbox") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ pending: [], recent: [] }) });
  }
  if (u === "/api/agents/enrollments") {
    if (globalThis.__enrollmentsStatus !== 200) {
      return Promise.resolve({
        ok: false,
        status: globalThis.__enrollmentsStatus,
        json: () => Promise.resolve({ error: "not_an_admin" }),
      });
    }
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(copy(globalThis.__enrollments)) });
  }
  if (u === "/api/policy/proposals" || u === "/api/standing" || u === "/api/charters") {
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

// TestUtilJSServedAndLoadedFirst: util.js is served as JavaScript and the
// layout loads it before app.js and every page script.
func TestUtilJSServedAndLoadedFirst(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	for _, path := range []string{"/signin", "/setup"} {
		page := fetchStatic(t, h, path)
		iUtil := strings.Index(page, `/static/util.js`)
		iApp := strings.Index(page, `/static/app.js`)
		if iUtil < 0 || iApp < 0 || iUtil > iApp {
			t.Errorf("%s: util.js must be loaded before app.js (util at %d, app at %d)", path, iUtil, iApp)
		}
	}

	layout, err := os.ReadFile("ui_templates.html")
	if err != nil {
		t.Fatal(err)
	}
	src := string(layout)
	iUtil := strings.Index(src, `/static/util.js`)
	for _, later := range []string{`/static/app.js`, `/static/tabs.js`, `{{.PageScript}}`, `{{range .PageScripts}}`} {
		if i := strings.Index(src, later); i < 0 || iUtil < 0 || iUtil > i {
			t.Errorf("layout: util.js must come before %s", later)
		}
	}
}

// utilNode runs prog after util.js, with a tiny fake DOM and fetch, in node.
// The prog prints its result with console.log.
func utilNode(t *testing.T, prog string) string {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not on PATH")
	}
	util, err := os.ReadFile(filepath.Join("static", "util.js"))
	if err != nil {
		t.Fatal(err)
	}
	prelude := `
const made = [];
function fakeNode(tag) {
  const n = { tag, children: [], attrs: {}, listeners: {}, className: "", textContent: "" };
  n.setAttribute = (k, v) => { n.attrs[k] = v; };
  n.addEventListener = (k, f) => { n.listeners[k] = f; };
  n.appendChild = (c) => { n.children.push(c); return c; };
  made.push(n);
  return n;
}
global.document = {
  createElement: fakeNode,
  createTextNode: (s) => ({ text: String(s) }),
  getElementById: (id) => ({ id }),
};
global.window = { location: { href: "", pathname: "/rules", search: "?tab=2" } };
global.console = { log: console.log, error: () => {} };
`
	out, err := exec.Command("node", "-e", prelude+string(util)+"\n"+prog).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

// TestUtilHNeverParsesHTML: h() puts strings in as text nodes; textContent
// and attributes are plain values, and listeners are attached by name.
func TestUtilHNeverParsesHTML(t *testing.T) {
	t.Parallel()
	got := utilNode(t, `
let clicked = 0;
const p = aja.h("p", { textContent: "<b>x</b>", className: "a b", "aria-label": "L", type: "button", onclick: () => { clicked++; } },
  "<i>y</i>", 7, null, false, aja.h("span", {}, "z"));
p.listeners.click();
console.log(JSON.stringify({
  tag: p.tag, text: p.textContent, cls: p.className, aria: p.attrs["aria-label"], type: p.attrs.type,
  clicked, kids: p.children.map((c) => c.text !== undefined ? "text:" + c.text : "el:" + c.tag),
  innerHTMLSet: Object.prototype.hasOwnProperty.call(p, "innerHTML"),
  frozen: Object.isFrozen(aja), elId: aja.el("main").id,
}));`)
	want := `{"tag":"p","text":"<b>x</b>","cls":"a b","aria":"L","type":"button","clicked":1,"kids":["text:<i>y</i>","text:7","el:span"],"innerHTMLSet":false,"frozen":true,"elId":"main"}`
	if got != want {
		t.Errorf("h() result:\n got %s\nwant %s", got, want)
	}
}

// TestUtilAPIErrorShapeAndRedirect: api() sends the right request, resolves
// to parsed JSON, rejects with status/code/message and sends a 401 to sign-in.
func TestUtilAPIErrorShapeAndRedirect(t *testing.T) {
	t.Parallel()
	got := utilNode(t, `
const calls = [];
const replies = [
  { status: 200, body: '{"ok":true}' },
  { status: 204, body: "" },
  { status: 403, body: '{"error":"not_an_approver","message":"You may not."}' },
  { status: 500, body: "<html>oops</html>" },
  { status: 401, body: '{"error":"unauthenticated"}' },
];
global.fetch = (path, init) => {
  calls.push({ path, init });
  const r = replies.shift();
  return Promise.resolve({ status: r.status, ok: r.status >= 200 && r.status < 300, text: () => Promise.resolve(r.body) });
};
const fail = (p) => p.then(() => "resolved", (e) => ({ status: e.status, code: e.code, message: e.message, isError: e instanceof Error }));
(async () => {
  const out = {};
  out.get = await aja.api("/api/x");
  out.post = await aja.api("/api/y", { method: "POST", json: { a: 1 } });
  out.e403 = await fail(aja.api("/api/z", { method: "DELETE" }));
  out.e500 = await fail(aja.api("/api/w"));
  out.e401 = await fail(aja.api("/api/v"));
  out.redirect = window.location.href;
  out.get1 = calls[0].init;
  out.post1 = calls[1].init;
  out.del = calls[2].init.headers;
  console.log(JSON.stringify(out));
})();`)
	want := `{"get":{"ok":true},"post":null,` +
		`"e403":{"status":403,"code":"not_an_approver","message":"You may not.","isError":true},` +
		`"e500":{"status":500,"code":"","message":"The server could not do that (error 500). Try again.","isError":true},` +
		`"e401":{"status":401,"code":"unauthenticated","message":"The server could not do that (error 401). Try again.","isError":true},` +
		`"redirect":"/signin?next=%2Frules%3Ftab%3D2",` +
		`"get1":{"method":"GET","credentials":"same-origin","headers":{}},` +
		`"post1":{"method":"POST","credentials":"same-origin","headers":{"X-Aja":"1","Content-Type":"application/json"},"body":"{\"a\":1}"},` +
		`"del":{"X-Aja":"1"}}`
	if got != want {
		t.Errorf("api() result:\n got %s\nwant %s", got, want)
	}
}

// TestUtilToastError: toastError shows err.message through the page's toast.
func TestUtilToastError(t *testing.T) {
	t.Parallel()
	got := utilNode(t, `
const shown = [];
global.toast = (s) => shown.push(s);
aja.toastError(new Error("Nope."));
aja.toastError(undefined);
console.log(JSON.stringify(shown));`)
	want := `["Nope.","Something went wrong. Try again."]`
	if got != want {
		t.Errorf("toastError shows %s, want %s", got, want)
	}
}

// TestNoDuplicateHelpersOrSilentCatches: no script but util.js defines its
// own el(), and no .catch with an empty body remains without a comment.
func TestNoDuplicateHelpersOrSilentCatches(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob(filepath.Join("static", "*.js"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no scripts found: %v", err)
	}
	elDef := regexp.MustCompile(`function el\(|(?:const|let|var) el = \(`)
	emptyCatch := regexp.MustCompile(`\.catch\((?:\(\w*\)|function\s*\(\w*\))\s*(?:=>)?\s*\{\s*\}\)`)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		base := filepath.Base(f)
		if base != "util.js" && elDef.MatchString(src) {
			t.Errorf("%s defines its own el(); use aja.el", base)
		}
		if loc := emptyCatch.FindStringIndex(src); loc != nil {
			t.Errorf("%s has an empty .catch with no comment: %q", base, src[loc[0]:loc[1]])
		}
	}
}

// TestAccessJSBuildsNoInlineApproveButton: after a created proposal the
// editor goes to the proposal page, so access.js no longer offers the
// approval in place.
func TestAccessJSBuildsNoInlineApproveButton(t *testing.T) {
	t.Parallel()
	access, err := os.ReadFile(filepath.Join("static", "access.js"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(access), "Approve with passkey") {
		t.Error("access.js still mentions the inline \"Approve with passkey\" button")
	}
}

// TestTemplatesSendForApprovalButtons: the People, Targets and Rules
// editors all offer their proposal as "Send for approval".
func TestTemplatesSendForApprovalButtons(t *testing.T) {
	t.Parallel()
	layout, err := os.ReadFile("ui_templates.html")
	if err != nil {
		t.Fatal(err)
	}
	src := string(layout)
	want := `<button type="button" class="primary" id="propose-btn">Send for approval</button>`
	if got := strings.Count(src, want); got != 3 {
		t.Errorf("the layout has %d \"Send for approval\" propose buttons, want 3", got)
	}
	if strings.Contains(src, `id="propose-btn">Propose</button>`) {
		t.Error("the layout still offers a \"Propose\" button")
	}
}
