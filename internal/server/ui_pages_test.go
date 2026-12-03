package server_test

import (
	_ "embed"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestPagesServed: every page renders with status 200 (or redirects to
// /signin when signed out) and contains the rp_id.
func TestPagesServed(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	// Signed out: the authed pages redirect to /signin.
	// (On a fresh install with no passkeys, "/" shows the not-set-up page
	// instead of redirecting; that is covered in TestFreshInstallPages.)
	for _, path := range []string{"/history", "/settings", "/people", "/targets", "/rules", "/access/proposal/pol_abc"} {
		req := httptest.NewRequest("GET", path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("GET %s: status = %d, want 302", path, rec.Code)
		}
		loc := rec.Header().Get("Location")
		if !strings.HasPrefix(loc, "/signin") {
			t.Fatalf("GET %s: Location = %q, want /signin", path, loc)
		}
	}

	// Signed out: the old URLs 302-redirect to the new pages.
	for path, want := range map[string]string{
		"/access":         "/rules",
		"/teams":          "/people",
		"/passkeys":       "/settings#passkeys",
		"/policy-history": "/rules#changes",
	} {
		req := httptest.NewRequest("GET", path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("GET %s: status = %d, want 302", path, rec.Code)
		}
		loc := rec.Header().Get("Location")
		if loc != want {
			t.Fatalf("GET %s: Location = %q, want %q", path, loc, want)
		}
	}

	// Signed out: the signin and setup pages render with 200; the request
	// page of a non-pending (or unknown) id redirects to /signin.
	// The server is empty here, so both show the not-set-up / not-valid
	// state instead of a form, but still render as 200 with the rp_id.
	for _, path := range []string{"/signin", "/setup?token=sometoken"} {
		req := httptest.NewRequest("GET", path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status = %d, want 200", path, rec.Code)
		}
		body, _ := io.ReadAll(rec.Body)
		if !strings.Contains(string(body), testRPID) {
			t.Errorf("GET %s: page does not contain the rp_id", path)
		}
	}

	// Signed in: the authed pages render with 200.
	cookie := signinWithSession(t, env, h)
	for _, path := range []string{"/", "/history", "/settings", "/people", "/targets", "/rules", "/access/proposal/pol_abc"} {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Cookie", "aja_session="+cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s (signed in): status = %d, want 200", path, rec.Code)
		}
		body, _ := io.ReadAll(rec.Body)
		if !strings.Contains(string(body), testRPID) {
			t.Errorf("GET %s (signed in): page does not contain the rp_id", path)
		}
	}
}

// signinWithSession registers a soft passkey and signs in, returning the
// session cookie value.
func signinWithSession(t *testing.T, env *testEnv, h http.Handler) string {
	t.Helper()
	reg := registerSoftPasskey(t, env, h, "cred-pages_-")
	cookie := signinSoftPasskey(t, env, h, reg)
	if cookie == "" {
		t.Fatal("no session cookie")
	}
	return cookie
}

// TestRequestPageUsesMetaTags: page data the scripts need goes in
// <meta name="aja-…"> tags; there is no inline script body.
func TestRequestPageUsesMetaTags(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-meta-_-")
	cookie := signinSoftPasskey(t, env, h, reg)

	req := httptest.NewRequest("GET", "/r/req_abc", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	body, _ := io.ReadAll(rec.Body)
	text := string(body)

	// rp_id and request id come from meta tags.
	if !strings.Contains(text, `<meta name="aja-rp_id" content="`+testRPID+`">`) {
		t.Error("page does not carry rp_id in a meta tag")
	}
	if !strings.Contains(text, `<meta name="aja-id" content="req_abc">`) {
		t.Error("page does not carry the request id in a meta tag")
	}
	// Credential ids as a JSON array in a meta tag. html/template escapes
	// double quotes to &#34; inside double-quoted attribute values.
	want := `<meta name="aja-credential_ids" content='[&#34;` + reg.credID + `&#34;]'>`
	if !strings.Contains(text, want) {
		t.Errorf("page does not carry credential ids as a JSON array in a meta tag; want %s", want)
	}
}

// TestServedHTMLHasNoInlineScriptsOrStyles: no served HTML contains a
// <script> without src, a style= attribute, or an inline on*= handler.
func TestServedHTMLHasNoInlineScriptsOrStyles(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	cookie := signinWithSession(t, env, h)

	// {path, signedIn}
	cases := []struct {
		path     string
		signedIn bool
	}{
		{"/", true},
		{"/r/req_abc", true},
		{"/history", true},
		{"/settings", true},
		{"/people", true},
		{"/targets", true},
		{"/rules", true},
		{"/access/proposal/pol_abc", true},
		{"/signin", false},
		{"/setup?token=tok", false},
	}
	for _, c := range cases {
		req := httptest.NewRequest("GET", c.path, nil)
		if c.signedIn {
			req.Header.Set("Cookie", "aja_session="+cookie)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status = %d, want 200", c.path, rec.Code)
		}
		body, _ := io.ReadAll(rec.Body)
		text := string(body)

		// Every <script> tag must carry src.
		for _, m := range regexp.MustCompile(`(?is)<script\b[^>]*>`).FindAllString(text, -1) {
			if !strings.Contains(m, "src=") {
				t.Errorf("GET %s: <script> without src: %s", c.path, m)
			}
		}
		if regexp.MustCompile(`(?i)style=`).MatchString(text) {
			t.Errorf("GET %s: contains a style= attribute", c.path)
		}
		if regexp.MustCompile(`(?i)\son[a-z]+\s*=`).MatchString(text) {
			t.Errorf("GET %s: contains an inline event handler", c.path)
		}
	}
}

// TestAccountButtonShowsPerson: the account button in the top bar shows the
// session person's name, not the passkey name ("gracie ▾"): the
// signed-in page carries the person in the aja-person meta tag, and nav.js
// replaces the button's text with "<person> ▾".
func TestAccountButtonShowsPerson(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-initials-_-")
	cookie := signinSoftPasskey(t, env, h, reg)
	if cookie == "" {
		t.Fatal("no session cookie")
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /: status = %d, want 200", rec.Code)
	}
	body, _ := io.ReadAll(rec.Body)
	text := string(body)
	// The page carries the person's name in the aja-person meta tag.
	if !strings.Contains(text, `<meta name="aja-person" content="gracie">`) {
		t.Error("page does not carry the person's name in the aja-person meta tag")
	}
	// The account button exists (its text is set to the person's name by
	// nav.js in the browser).
	if !strings.Contains(text, `id="account-btn"`) {
		t.Error("page does not contain the account button")
	}
}

// TestServedJSPassesNodeCheck: every static/*.js file passes node --check.
func TestServedJSPassesNodeCheck(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not on PATH")
	}
	env := setupServer(t)
	h := env.srv.Routes()
	files, err := filepath.Glob("static/*.js")
	if err != nil || len(files) == 0 {
		t.Fatalf("no static/*.js files found: %v", err)
	}
	for _, f := range files {
		path := "/static/" + filepath.Base(f)
		req := httptest.NewRequest("GET", path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status = %d, want 200", path, rec.Code)
		}
		body, _ := io.ReadAll(rec.Body)
		cmd := exec.Command("node", "--check", "-")
		cmd.Stdin = strings.NewReader(string(body))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("node --check %s failed: %v\n%s", path, err, out)
		}
	}
}

// A proper sign-in page. The sign-in page (and the not-set-up page)
// are two panels: what aja is (left) and the sign-in card (right).

// TestNotSetUpPage: the not-set-up page keeps its text. /signin shows it
// when no passkeys exist.
func TestNotSetUpPage(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	req := httptest.NewRequest("GET", "/signin", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /signin (no passkeys): status = %d, want 200", rec.Code)
	}
	body, _ := io.ReadAll(rec.Body)
	page := string(body)

	// The original not-set-up text is kept.
	for _, want := range []string{
		"This aja server isn't set up yet. Open the setup link printed by the installer to create the first passkey.",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("GET /signin (no passkeys): page does not contain %q", want)
		}
	}
}

// Tests of the 0.3.11 UX round: the reauth link on every message that can
// carry reauth_required, the "no owner yet" note of the Waiting to join tab,
// and the optional reason of Suspend on the agent page.

// TestReauthRequiredAlwaysCarriesTheSignInLink: every page script that can
// show reauth_required builds the message with reauthLink() (a link to
// /signin?next=<this page>), and so does the toast.
func TestReauthRequiredAlwaysCarriesTheSignInLink(t *testing.T) {
	env := setupServer(t)
	h := env.srv.Routes()
	// Any script that tests for reauth_required must also build the link.
	for _, name := range []string{"people", "passkeys", "agents", "agent", "charter", "proposal", "request", "access"} {
		js := fetchStaticBody(t, h, "/static/"+name+".js")
		if strings.Contains(js, `"reauth_required"`) && !strings.Contains(js, "reauthLink()") && !strings.Contains(js, "reauthResult(") && !strings.Contains(js, "showReauth(") {
			t.Errorf("%s.js handles reauth_required without a sign-in link", name)
		}
	}
}

// settingsSignedInPage GETs the given path with a fresh signed-in session and
// returns the rendered page.
func settingsSignedInPage(t *testing.T, env *testEnv, h http.Handler, path string) string {
	t.Helper()
	reg := registerSoftPasskey(t, env, h, "cred-qa11-_-")
	cookie := signinSoftPasskey(t, env, h, reg)
	if cookie == "" {
		t.Fatal("no session cookie")
	}
	req := httptest.NewRequest("GET", path, nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: status = %d, want 200", path, rec.Code)
	}
	body, _ := io.ReadAll(rec.Body)
	return string(body)
}

// TestHistoryAndSettingsPagesCarryPerson: /history and
// /settings carry the aja-person meta tag with the person's name, exactly
// like the Inbox page, so the account button shows the person (not the
// passkey name).
func TestHistoryAndSettingsPagesCarryPerson(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-qa11-_-")
	cookie := signinSoftPasskey(t, env, h, reg)
	if cookie == "" {
		t.Fatal("no session cookie")
	}
	for _, path := range []string{"/history", "/settings"} {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Cookie", "aja_session="+cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status = %d, want 200", path, rec.Code)
		}
		body, _ := io.ReadAll(rec.Body)
		if !strings.Contains(string(body), `<meta name="aja-person" content="gracie">`) {
			t.Errorf("GET %s does not carry `<meta name=\"aja-person\" content=\"gracie\">`", path)
		}
	}
}

// TestDiscardClosesTheReviewCard: "Discard changes" then Yes also closes the
// Review card and disables Propose, so a draft that was thrown away can never
// be proposed.
func TestDiscardClosesTheReviewCard(t *testing.T) {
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
if (document.getElementById("review").hidden) {
  throw new Error("the Review card did not open");
}
if (document.getElementById("propose-btn").disabled) {
  throw new Error("Propose is not enabled before the discard");
}
document.getElementById("propose-summary").value = "A change";

document.getElementById("draft-discard").click();
const confirm = document.getElementById("draft-banner").children.find((c) => c.className === "confirm-inline");
const yes = confirm.children.find((c) => c.id === "draft-discard-yes");
yes.click();

if (!document.getElementById("draft-banner").hidden) {
  throw new Error("the banner is still shown after the discard");
}
if (!document.getElementById("review").hidden) {
  throw new Error("the Review card is still open after the discard");
}
if (!document.getElementById("propose-btn").disabled) {
  throw new Error("Propose is still enabled after the discard");
}
if (document.getElementById("propose-summary").value !== "") {
  throw new Error("the one-line summary was kept after the discard");
}
// Even a direct click must send nothing.
const before = globalThis.__fetches.length;
document.getElementById("propose-btn").dispatch("click");
await new Promise((r) => setTimeout(r, 150));
const posts = globalThis.__fetches.slice(before).filter((f) => f === "/api/policy/proposals POST");
if (posts.length !== 0) {
  throw new Error("a discarded draft was proposed");
}
`)
}

const pagePrelude = `
const listeners = {};
const byId = {};
function mkEl(tag) {
  const e = { tag, children: [], hidden: false, disabled: false, value: "", style: {}, handlers: {},
    classList: { add() {}, remove() {} },
    appendChild(c) { c.parent = e; e.children.push(c); return c; },
    insertBefore(c) { e.children.push(c); return c; },
    addEventListener(n, f) { e.handlers[n] = f; },
    setAttribute(k, v) { e[k] = v; },
    querySelectorAll() { return []; },
    get firstChild() { return e.children[0] || null; },
    removeChild(c) { e.children = e.children.filter((x) => x !== c); },
    focus() {},
    set textContent(v) { e._t = v; if (v === "") e.children = []; },
    get textContent() { return e._t || ""; },
  };
  return e;
}
function walk(e, f) { f(e); (e.children || []).forEach((c) => walk(c, f)); }
globalThis.document = {
  getElementById(id) { if (!byId[id]) byId[id] = mkEl("div"); return byId[id]; },
  createElement: mkEl,
  createTextNode(t) { return { textContent: t }; },
  addEventListener(n, f) { listeners[n] = f; },
};
globalThis.window = { location: {}, ajaShow(el, t) { el.textContent = t; el.hidden = false; } };
globalThis.meta = () => "localhost";
globalThis.b64url = () => "x";
globalThis.fmtWhen = () => "now";
globalThis.fmtWhenTitle = () => "now";
globalThis.friendlyErrorText = (e) => "err " + e;
globalThis.reauthLink = () => mkEl("a");
Object.defineProperty(globalThis, "crypto", { value: { getRandomValues: (a) => a }, configurable: true });
globalThis.assert = (c, m) => { if (!c) { console.error("FAIL: " + m); process.exit(1); } };
`

func pageNode(t *testing.T, script string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available")
	}
	cmd := exec.Command(node, "--input-type=module", "-e", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
}

func pageHandler(t *testing.T) (*testEnv, http.Handler) {
	t.Helper()
	env := setupServer(t)
	return env, env.srv.Routes()
}

// TestCSPHeaders: every response carries the security headers.
func TestCSPHeaders(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	for _, path := range []string{
		"/api/requests/nonexistent/grant",
		"/r/req_abc",
		"/setup?token=x",
	} {
		req := httptest.NewRequest("GET", path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		csp := rec.Header().Get("Content-Security-Policy")
		if csp != "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'" {
			t.Errorf("%s: CSP = %q", path, csp)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: missing X-Content-Type-Options", path)
		}
		if rec.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%s: missing Referrer-Policy", path)
		}
	}
}
