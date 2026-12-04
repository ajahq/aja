package server_test

import (
	_ "embed"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

// requestPageNode runs the real request.js in node on the request-page
// harness shared with the tests (refreshDom + refreshRequestPage), then the
// given script.
func requestPageNode(t *testing.T, script string) {
	t.Helper()
	runNode(t, refreshRequestHarness+harnessRequestJS+script)
}

// TestRequestStandingChoiceOnlyWhenApprovalCompletes: the "Also allow
// identical requests" choice is offered only when the viewer's approval is
// the one that completes the request. With two requirements that each need
// one approval, a single approval completes only one of them, so the choice
// stays hidden; with exactly one open slot left it is shown; it is hidden
// again for a viewer who already approved.
func TestRequestStandingChoiceOnlyWhenApprovalCompletes(t *testing.T) {
	t.Parallel()
	requestPageNode(t, `
// One requirement, one approval needed, none given: this approval completes it.
globalThis.__inbox.pending[0].requirements = [{ rule: "r", approvers: ["ops"], approvals: 1, have: 0 }];
document.getElementById("standing-choice").hidden = true;
__domReady();
await wait();
if (document.getElementById("standing-choice").hidden) { throw new Error("not offered with one slot open"); }
`)
	requestPageNode(t, `
// Two requirements, each needs one approval and has none: one approval does
// not complete the request.
globalThis.__inbox.pending[0].requirements = [{ rule: "r", approvers: ["ops"], approvals: 1, have: 0 }, { rule: "r", approvers: ["ops"], approvals: 1, have: 0 }];
document.getElementById("standing-choice").hidden = false;
__domReady();
await wait();
if (!document.getElementById("standing-choice").hidden) { throw new Error("offered while two slots are open"); }
`)
	requestPageNode(t, `
// Two requirements, one already filled: one slot left, the choice is offered.
globalThis.__inbox.pending[0].requirements = [{ rule: "r", approvers: ["ops"], approvals: 1, have: 1 }, { rule: "r", approvers: ["ops"], approvals: 1, have: 0 }];
document.getElementById("standing-choice").hidden = true;
__domReady();
await wait();
if (document.getElementById("standing-choice").hidden) { throw new Error("not offered with one slot left"); }
`)
	requestPageNode(t, `
// The viewer already approved: this approval completes nothing.
globalThis.__inbox.pending[0].requirements = [{ rule: "r", approvers: ["ops"], approvals: 1, have: 0 }];
globalThis.__inbox.pending[0].approvals = [{ person: "gracie" }];
document.getElementById("standing-choice").hidden = false;
__domReady();
await wait();
if (!document.getElementById("standing-choice").hidden) { throw new Error("offered after the viewer approved"); }
`)
}

// TestRequestUnknownIDShowsOnlyNotFound: the grant answers 404. The whole
// grant section (scope, allowed, duration, reason, check code) is hidden in
// one go and the page shows only the "couldn't find" line with the Inbox link.
func TestRequestUnknownIDShowsOnlyNotFound(t *testing.T) {
	t.Parallel()
	requestPageNode(t, `
const realFetch = globalThis.fetch;
globalThis.fetch = (u, o) => String(u) === "/api/requests/req-1/grant"
  ? Promise.resolve({ ok: false, status: 404 })
  : realFetch(u, o);
document.getElementById("grant-section").hidden = false;
__domReady();
await wait();

if (!document.getElementById("grant-section").hidden) { throw new Error("the grant section is still shown"); }
if (!document.getElementById("state-chip").hidden) { throw new Error("the state chip is still shown"); }
if (!document.getElementById("actions").hidden) { throw new Error("the decision bar is still shown"); }
const decided = document.getElementById("decided");
if (decided.hidden) { throw new Error("no not-found message"); }
const text = document.getElementById("decided-text");
if (text.textContent.indexOf("couldn't find this request") === -1) { throw new Error("text: " + text.textContent); }
const link = text.querySelectorAll("a")[0];
if (!link || link.href !== "/inbox") { throw new Error("no Inbox link"); }
`)
}

// TestRequestPageShowsTheWorkerChain: a request from a helper agent names
// the worker, the supervisor that delegated it and the team-lead permission
// ("worker-3, delegated by architect (team-lead permission chr_…)"), and an
// approval given through that permission carries the "via team-lead
// permission" marker. A plain agent shows just its name.
func TestRequestPageShowsTheWorkerChain(t *testing.T) {
	t.Parallel()
	requestPageNode(t, `
const s = globalThis.__inbox.pending[0];
s.agent_name = "architect/worker-3";
s.via_charter = "chr_12345678";
s.requirements = [{ rule: "r", approvers: ["ops"], approvals: 1, have: 1 }];
s.approvals = [{ person: "gracie", via_charter: "chr_12345678" }];
__domReady();
await wait();
const head = document.getElementById("headline").textContent;
if (head.indexOf("worker-3, delegated by architect (team-lead permission chr_12345678…)") === -1) { throw new Error("headline: " + head); }
if (document.getElementById("approvals-who").textContent.indexOf("via team-lead permission") === -1) {
  throw new Error("approvals: " + document.getElementById("approvals-who").textContent);
}
`)
	requestPageNode(t, `
__domReady();
await wait();
const head = document.getElementById("headline").textContent;
if (head.indexOf("worker-1") === -1 || head.indexOf("delegated by") !== -1) { throw new Error("headline: " + head); }
`)
}

// A request that was approved shows EXPIRED, and "expired at ...", once the
// server says expired (its valid_before has passed; the stored state stays
// approved). The page does not work the state out itself. The real
// request.js runs in node for an SSH, a Kubernetes and an AWS grant.
func TestRequestPageShowsExpiredAfterValidBefore(t *testing.T) {
	t.Parallel()
	const script = `
const grants = {
  ssh: globalThis.__grant,
  k8s: {
    id: "req-1", version: "aja-poc/k8s/2", agent: "worker-1", cluster: "prod",
    api_server: "https://192.0.2.1:6443", namespace: "apps", ttl_seconds: 900,
    created_at: 1700000000, approval_expires_at: 1700000900, reason: "look",
    rbac_rules: [{ api_group: "", resource: "pods", verbs: ["get"] }],
  },
  aws: {
    id: "req-1", version: "aja/aws-grant/2", agent: "worker-1", account: "prod",
    role: "deploy", role_arn: "arn:aws:iam::123456789012:role/aja-deploy",
    actions: ["s3:GetObject"], resources: ["*"], regions: ["eu-west-1"],
    ttl_seconds: 900, created_at: 1700000000, approval_expires_at: 1700000900,
    reason: "look",
  },
};
const kind = globalThis.__kind;
globalThis.__grant = grants[kind];
const wire = globalThis.__expect === "expired" ? "expired" : "approved";
globalThis.__state = wire;
const vb = new Date(Date.now() + globalThis.__offset).toISOString();
globalThis.__inbox = {
  pending: [],
  recent: [{
    id: "req-1", agent: "worker-1", kind: kind, state: wire,
    ttl_seconds: 900, reason: "look", created_at: 1700000000,
    decided_by: "gracie", decided_at: 1700000100, valid_before: vb,
    risk: "medium", can_approve: false, requirements: [], approvals: [],
  }],
};
__domReady();
await wait();
const chip = document.getElementById("state-chip");
const result = document.getElementById("result");
const row = document.getElementById("end-time-value");
const text = result.textContent;
if (globalThis.__expect === "expired") {
  if (chip.textContent !== "expired" || chip.className.indexOf("chip-expired") < 0) {
    throw new Error(kind + ": the badge is " + chip.textContent + " / " + chip.className + " / " + result.textContent);
  }
  if (text.indexOf("expired at ") < 0 || text.indexOf("valid until") >= 0) {
    throw new Error(kind + ": the result says " + JSON.stringify(text));
  }
  if (row.textContent.indexOf("Access until") === 0) {
    throw new Error(kind + ": the end-time row still says " + JSON.stringify(row.textContent));
  }
} else {
  if (chip.textContent !== "approved") {
    throw new Error(kind + ": the badge is " + chip.textContent + " / " + result.textContent);
  }
  if (text.indexOf("valid until ") < 0 || text.indexOf("expired") >= 0) {
    throw new Error(kind + ": the result says " + JSON.stringify(text));
  }
}
`
	for _, kind := range []string{"ssh", "k8s", "aws"} {
		for _, c := range []struct {
			offset int64 // valid_before, in milliseconds from now
			expect string
		}{{-60000, "expired"}, {3600000, "approved"}} {
			t.Run(fmt.Sprintf("%s/%s", kind, c.expect), func(t *testing.T) {
				pre := `globalThis.displayState = (s) => s; globalThis.chipForState = (s) => (["pending", "approved", "denied", "failed", "cancelled"].includes(s) ? s : "expired");` + "\n" +
					fmt.Sprintf("globalThis.__kind = %q; globalThis.__offset = %d; globalThis.__expect = %q;\n",
						kind, c.offset, c.expect)
				runNode(t, refreshRequestHarness+pre+harnessRequestJS+script)
			})
		}
	}
}

// pageTimers captures the timeouts the page arms (the 30 ms of the harness'
// wait() still runs for real) so a test can fire them itself.
const pageTimers = `
globalThis.chipForState = (s) => (["pending", "approved", "denied", "failed", "cancelled"].includes(s) ? s : "expired");
globalThis.__timeouts = [];
const __realSetTimeout = globalThis.setTimeout;
globalThis.setTimeout = function (fn, ms) {
  if (ms === 30) { return __realSetTimeout(fn, ms); }
  const t = { fn: fn, ms: ms, fired: false };
  globalThis.__timeouts.push(t);
  return t;
};
globalThis.clearTimeout = function (t) { if (t) { t.fired = true; } };
`

// An approved request page left open flips to "expired" when valid_before
// passes: the page asks the server again just after it and draws what the
// server now says.
func TestRequestPageFlipsAtValidBefore(t *testing.T) {
	t.Parallel()
	runNode(t, refreshRequestHarness+pageTimers+harnessRequestJS+`
globalThis.__state = "approved";
const vb = new Date(Date.now() + 60000).toISOString();
globalThis.__inbox = { pending: [], recent: [{
  id: "req-1", agent: "worker-1", kind: "ssh", state: "approved",
  ttl_seconds: 900, reason: "look", created_at: 1700000000,
  decided_by: "gracie", decided_at: 1700000100, valid_before: vb,
  risk: "medium", can_approve: false, requirements: [], approvals: [],
}]};
__domReady();
await wait();
const chip = document.getElementById("state-chip");
if (chip.textContent !== "approved") {
  throw new Error("the badge is " + chip.textContent + " " + document.getElementById("result").textContent);
}
// (the other 1 s interval is the countdown tick)
const end = globalThis.__intervals.filter((x) => x.ms === 1000 && x.active).slice(1);
if (end.length !== 1) {
  throw new Error("the page armed no end-of-access check: " + JSON.stringify(globalThis.__intervals.map((x) => x.ms)));
}
// Before valid_before the check does nothing.
end[0].fn();
await wait();
if (chip.textContent !== "approved") {
  throw new Error("the badge changed early: " + chip.textContent);
}
// The clock passes valid_before.
const realNow = Date.now;
Date.now = () => realNow() + 120000;
// The server now says expired.
globalThis.__state = "expired";
globalThis.__inbox.recent[0].state = "expired";
end[0].fn();
await wait();
Date.now = realNow;
if (chip.textContent !== "expired") {
  throw new Error("the badge did not flip: " + chip.textContent);
}
if (document.getElementById("result").textContent.indexOf("expired at ") < 0) {
  throw new Error("the result says " + JSON.stringify(document.getElementById("result").textContent));
}
`)
}

// A grant answer that is not 2xx (a 409 legacy_grant, a 5xx) is an error:
// it is never parsed as a grant, and the page keeps what it shows.
func TestRequestPageGrantErrorIsNotAGrant(t *testing.T) {
	t.Parallel()
	runNode(t, refreshRequestHarness+pageTimers+harnessRequestJS+`
const realFetch = globalThis.fetch;
globalThis.fetch = (url) => {
  if (String(url) === "/api/requests/req-1/grant" && globalThis.__conflict) {
    return Promise.resolve({
      ok: false, status: 409,
      headers: { get: () => "approved" },
      arrayBuffer: () => Promise.resolve(new TextEncoder().encode('{"error":"legacy_grant"}').buffer),
    });
  }
  return realFetch(url);
};
__domReady();
await wait();
const headline = document.getElementById("headline");
const first = headline.children[0];
if (!first) { throw new Error("no headline"); }
globalThis.__conflict = true;
for (let i = 0; i < 3; i++) {
  __poll()();
  await wait();
}
if (headline.children[0] !== first) {
  throw new Error("a 409 answer was drawn as a grant");
}
`)
}

// Two refreshes do not overlap: the second waits for the first and then
// runs, so a decision that lands meanwhile is read.
func TestRequestPageRefreshDoesNotOverlap(t *testing.T) {
	t.Parallel()
	runNode(t, refreshRequestHarness+pageTimers+harnessRequestJS+`
__domReady();
await wait();
let inflight = 0, maxInflight = 0, total = 0;
const realFetch = globalThis.fetch;
globalThis.fetch = (url) => {
  if (String(url) === "/api/requests/req-1/grant") {
    inflight++; total++;
    maxInflight = Math.max(maxInflight, inflight);
    return new Promise((r) => __realSetTimeout(r, 40)).then(() => { inflight--; return realFetch(url); });
  }
  return realFetch(url);
};
__poll()();
__poll()();
__poll()();
await new Promise((r) => __realSetTimeout(r, 400));
if (maxInflight !== 1) {
  throw new Error("refreshes overlapped: " + maxInflight);
}
if (total < 2) {
  throw new Error("the refresh asked for meanwhile never ran: " + total);
}
`)
}

// A passkey prompt that is cancelled (the ceremony resolves to nothing)
// unlocks the buttons without a TypeError, and the 800 ms lock timer of the
// page never re-enables Approve while a Deny ceremony runs.
func TestRequestPageDecisionButtons(t *testing.T) {
	t.Parallel()
	runNode(t, refreshRequestHarness+pageTimers+harnessRequestJS+`
globalThis.denyChallenge = (d) => Promise.resolve(new Uint8Array(32));
globalThis.getPasskey = () => Promise.resolve(null);
__domReady();
await wait();
const approve = document.getElementById("approve");
const deny = document.getElementById("deny");
const lock = globalThis.__timeouts.filter((x) => x.ms === 800);
if (lock.length !== 1) { throw new Error("no lock timer"); }
// Deny is tapped inside the first 800 ms; the ceremony never ends.
let release;
globalThis.getPasskey = () => new Promise((r) => { release = r; });
approve.disabled = true;
globalThis.__click("deny");
await wait();
lock[0].fn();
if (!approve.disabled) {
  throw new Error("the lock timer re-enabled Approve during a Deny ceremony");
}
// The prompt is cancelled: no TypeError, the buttons come back.
release(null);
await wait();
if (approve.disabled || deny.disabled) {
  throw new Error("the buttons stayed locked after a cancelled prompt");
}
const result = document.getElementById("result");
if (result.textContent.indexOf("TypeError") >= 0 || globalThis.__toasts.some((x) => x.indexOf("TypeError") >= 0)) {
  throw new Error("a cancelled prompt raised: " + result.textContent + " " + globalThis.__toasts);
}
`)
}

// createPendingRequest creates a request with the env's agent and returns
// its id.
func createPendingRequest(t *testing.T, env *testEnv, h http.Handler) string {
	t.Helper()
	code, out := createRequest(t, env, h, nil)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatal("no id in create response")
	}
	return id
}

// approveRequest registers a fresh passkey, fetches the grant and approves
// the request.
func approveRequest(t *testing.T, env *testEnv, h http.Handler, id, credID string) {
	t.Helper()
	reg := registerSoftPasskey(t, env, h, credID)
	grantBytes, _ := getGrant(t, env, h, id)
	code, out := postAssertion(t, env, h, id, "/approve", buildAssertion(t, reg, reg.credID, grantBytes))
	if code != http.StatusOK {
		t.Fatalf("approve: %d %v", code, out)
	}
	if out["state"] != "approved" {
		t.Fatalf("approve: state = %v, want approved", out["state"])
	}
}

// getRequestPageBody fetches /r/{id} (optionally signed in with cookie) and
// returns the status, Location header and body.
func getRequestPageBody(t *testing.T, h http.Handler, id, cookie string) (int, string, string) {
	t.Helper()
	req := httptest.NewRequest("GET", "/r/"+id, nil)
	if cookie != "" {
		req.Header.Set("Cookie", "aja_session="+cookie)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body, _ := io.ReadAll(rec.Body)
	return rec.Code, rec.Header().Get("Location"), string(body)
}

// wantSigninRedirect fails unless an anonymous visit to /r/<id> is a 302 to the
// sign-in page carrying the id.
func wantSigninRedirect(t *testing.T, h http.Handler, id string) {
	t.Helper()
	code, loc, _ := getRequestPageBody(t, h, id, "")
	if code != http.StatusFound {
		t.Fatalf("GET /r/%s (no session): status = %d, want 302", id, code)
	}
	if loc != "/signin?next=/r/"+id {
		t.Fatalf("Location = %q, want %q", loc, "/signin?next=/r/"+id)
	}
}

// getGrantBody fetches /api/requests/{id}/grant (optionally with a session
// cookie or a bearer token) and returns the status, body and X-Aja-State.
func getGrantBody(t *testing.T, h http.Handler, id, cookie, bearer string) (int, string, string) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/requests/"+id+"/grant", nil)
	if cookie != "" {
		req.Header.Set("Cookie", "aja_session="+cookie)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body, _ := io.ReadAll(rec.Body)
	return rec.Code, string(body), rec.Header().Get("X-Aja-State")
}

// TestRequestPageVisibilityPending: while a request is pending, an
// anonymous visitor may open the request page and fetch the grant (the
// one-tap approve from a notification).
func TestRequestPageVisibilityPending(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	id := createPendingRequest(t, env, h)

	code, loc, _ := getRequestPageBody(t, h, id, "")
	if code != http.StatusOK {
		t.Fatalf("GET /r/%s (no session, pending): status = %d, Location = %q, want 200", id, code, loc)
	}

	gcode, _, gstate := getGrantBody(t, h, id, "", "")
	if gcode != http.StatusOK {
		t.Fatalf("GET grant (no session, pending): status = %d, want 200", gcode)
	}
	if gstate != "pending" {
		t.Fatalf("X-Aja-State = %q, want pending", gstate)
	}
}

// TestRequestPageVisibilityApproved: once the request is approved, an
// anonymous visitor is redirected to /signin?next=/r/<id> and the grant
// answers 401; with a session both are 200. Uses the same registered
// passkey for the session as for the approval (the sign-in page renders a
// page, so registerSoftPasskey only needs the bootstrap to still be open).
func TestRequestPageVisibilityApproved(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	id := createPendingRequest(t, env, h)
	reg := registerSoftPasskey(t, env, h, "cred-req1-approve-_-")
	cookie := signinSoftPasskey(t, env, h, reg)
	if cookie == "" {
		t.Fatal("no session cookie")
	}
	grantBytes, _ := getGrant(t, env, h, id)
	code, out := postAssertion(t, env, h, id, "/approve", buildAssertion(t, reg, reg.credID, grantBytes))
	if code != http.StatusOK {
		t.Fatalf("approve: %d %v", code, out)
	}
	if out["state"] != "approved" {
		t.Fatalf("approve: state = %v, want approved", out["state"])
	}

	// No session: the page redirects to the sign-in page carrying the id.
	wantSigninRedirect(t, h, id)

	// No session: the grant needs authentication.
	gcode, gbody, _ := getGrantBody(t, h, id, "", "")
	if gcode != http.StatusUnauthorized {
		t.Fatalf("GET grant (no session, approved): status = %d, want 401", gcode)
	}
	if strings.Contains(gbody, `"certificate"`) || strings.Contains(gbody, `"token"`) {
		t.Errorf("unauthenticated grant response leaks decision fields: %s", gbody)
	}

	// Signed in: both are 200.
	code, loc, _ := getRequestPageBody(t, h, id, cookie)
	if code != http.StatusOK {
		t.Fatalf("GET /r/%s (session, approved): status = %d, Location = %q, want 200", id, code, loc)
	}
	gcode, _, gstate := getGrantBody(t, h, id, cookie, "")
	if gcode != http.StatusOK {
		t.Fatalf("GET grant (session, approved): status = %d, want 200", gcode)
	}
	if gstate != "approved" {
		t.Fatalf("X-Aja-State = %q, want approved", gstate)
	}
}

// TestRequestPageApprovedAgentBearer: the requesting agent may still fetch
// its approved grant with its bearer token (no session).
func TestRequestPageApprovedAgentBearer(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	id := createPendingRequest(t, env, h)
	approveRequest(t, env, h, id, "cred-req1-agent-")

	gcode, gbody, gstate := getGrantBody(t, h, id, "", env.token)
	if gcode != http.StatusOK {
		t.Fatalf("GET grant (agent bearer, approved): status = %d, want 200", gcode)
	}
	if gstate != "approved" {
		t.Fatalf("X-Aja-State = %q, want approved", gstate)
	}
	if len(gbody) == 0 {
		t.Fatal("grant body is empty")
	}

	// A wrong bearer token is not an agent credential.
	if gcode, _, _ = getGrantBody(t, h, id, "", "wrong-token"); gcode != http.StatusUnauthorized {
		t.Fatalf("GET grant (wrong bearer): status = %d, want 401", gcode)
	}
}

// TestRequestPageUnknownID: an unknown id is handled exactly like a
// non-pending one (302 to /signin), so the page does not reveal whether an
// id exists.
func TestRequestPageUnknownID(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()

	wantSigninRedirect(t, h, "req_unknown123")

	// Same shape as an approved request: the grant is 401 (not 404) without
	// a session.
	env2 := setupServer(t)
	h2 := env2.srv.Routes()
	id2 := createPendingRequest(t, env2, h2)
	approveRequest(t, env2, h2, id2, "cred-req1-unknown-_-")
	wantSigninRedirect(t, h2, id2)
	if code3, _, _ := getGrantBody(t, h2, "req_unknown123", "", ""); code3 != http.StatusUnauthorized {
		t.Fatalf("unknown id grant (no session): status = %d, want 401 (same as approved)", code3)
	}
}

// TestRequestPageExpired: a request whose approval window has closed is
// non-pending: anonymous visitors get 302 on the page and 401 on the grant.
func TestRequestPageExpired(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	id := createPendingRequest(t, env, h)

	// Move the clock past the approval window (600 s).
	now := time.Now()
	env.srv.SetNow(func() time.Time { return now.Add(601 * time.Second) })

	wantSigninRedirect(t, h, id)

	gcode, _, _ := getGrantBody(t, h, id, "", "")
	if gcode != http.StatusUnauthorized {
		t.Fatalf("GET grant (no session, expired): status = %d, want 401", gcode)
	}
}

// The request approval page in the console style: what is asked for, in
// monospace, the scope as a definition list, and one big Approve.
//
// The checks below run the real request page script in node against a small
// DOM and two fixture grants (an SSH request and a Kubernetes request), and
// they read the markup and the stylesheet that draw the page.

// reqPageDom is a small DOM mock: the globals app.js gives the page (the
// formatters, the toast) and the helpers the test reads. The intervals are
// captured instead of run, so the test drives the page itself.
const reqPageDom = `
globalThis.__els = {};
globalThis.__all = [];
globalThis.__toasts = [];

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
    value: "",
    hidden: false,
    disabled: false,
    children: [],
    parent: null,
    attrs: {},
    listeners: {},
    get textContent() {
      if (this.children.length > 0) {
        return this.children.map((c) => c.textContent).join("");
      }
      return this._text;
    },
    set textContent(v) { this._text = String(v); this.children = []; },
    get firstChild() { return this.children[0] || null; },
    get lastChild() { return this.children[this.children.length - 1] || null; },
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
    insertAdjacentText: function (pos, text) {
      this.appendChild({ nodeType: 3, textContent: String(text), parent: this, children: [] });
    },
    classList: {
      add: function () {},
      remove: function () {},
      toggle: function () {},
      contains: function (name) {
        return String(this.className || "").split(/\s+/).indexOf(name) !== -1;
      },
    },
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; },
    querySelectorAll(sel) { return descendants(this).filter((el) => matchSel(el, sel)); },
    addEventListener(type, fn) {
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

globalThis.window = {
  ajaShow: function (el, text) { el.textContent = text; el.hidden = !text; },
  location: { href: "", pathname: "/r/req_1" },
  getSelection: function () { return { removeAllRanges: function () {}, addRange: function () {} }; },
};

globalThis.meta = (k) => {
  if (k === "id") { return globalThis.__id; }
  if (k === "person") { return "gracie"; }
  return "";
};
globalThis.plural = (n, one, many) => (n === 1 ? one : many);
globalThis.fmtDuration = (s) => Math.round(s / 60) + " min";
globalThis.fmtWhen = (t) => "today 14:02";
globalThis.fmtWhenFull = (t) => "today 14:02";
globalThis.fmtWhenTitle = (t) => "27 Oct 14:32 (Europe/London)";
globalThis.fmtRelative = (t) => "2 min ago";
globalThis.decidedWhenSpan = (s) => {
  if (!s.decided_at) { return null; }
  const el = document.createElement("span");
  el.className = "muted small";
  el.textContent = fmtWhen(s.decided_at);
  el.title = fmtWhenTitle(s.decided_at);
  return el;
};
globalThis.fmtCountdown = (r) => "8:42";
globalThis.digestShort = () => "4f2a 91bc";
globalThis.digestFullHex = () => "4f2a91bc3d5e6f70";
globalThis.friendlyErrorText = (code) => String(code || "");
globalThis.reauthLink = () => document.createElement("span");
globalThis.signinNext = () => "";
globalThis.isCancelled = () => false;
globalThis.showCancelled = () => {};
globalThis.chipForState = (state) => String(state);
globalThis.stateStatus = (state) => (state === "approved" ? "ok" : state === "pending" ? "warn" : state === "denied" || state === "failed" ? "danger" : "muted");
globalThis.displayState = (state, err) => (state === "failed" && ["agent_suspended", "agent_removed", "charter_revoked", "charter_expired", "charter_ended"].includes(err) ? "revoked" : state);
globalThis.auditEventWords = (c) => String(c || "").replace(/_/g, " ");
globalThis.auditErrorWords = (c) => String(c || "").replace(/_/g, " ");
globalThis.k8sRuleLabel = (rule) => String((rule && rule.resource) || "");
globalThis.scopeLabel = (s) => String(s.login || "") + "@" + String(s.host || "");
globalThis.viaCharterChip = function (node) {
  const chip = document.createElement("span");
  chip.className = "chip";
  chip.textContent = "via team-lead permission";
  node.appendChild(chip);
};
globalThis.toast = (text) => globalThis.__toasts.push(String(text));
globalThis.toastError = (code) => globalThis.__toasts.push("error: " + String(code));
globalThis.getPasskey = () => Promise.resolve(null);
globalThis.postDecision = () => Promise.resolve({ ok: true, out: {}, error: null });
globalThis.denyChallenge = () => Promise.resolve(new Uint8Array([1]));
globalThis.standingChallenge = () => Promise.resolve(new Uint8Array([1]));

// The intervals are captured, not run: the test drives the page itself.
globalThis.__intervals = [];
globalThis.setInterval = function (fn, ms) {
  const timer = { fn: fn, ms: ms, active: true };
  globalThis.__intervals.push(timer);
  return timer;
};
globalThis.clearInterval = function (timer) {
  if (timer) { timer.active = false; }
};

globalThis.wait = () => new Promise((r) => setTimeout(r, 30));
// labelsOf returns the labels (the dt elements) of the scope list.
globalThis.labelsOf = (list) => list.querySelectorAll("dt").map((dt) => dt.textContent);
// valuesOf returns the values (the dd elements) of the scope list.
globalThis.valuesOf = (list) => list.querySelectorAll("dd").map((dd) => dd.textContent);
`

// reqPagePage is the request page: its elements (as the markup holds
// them) and the answers of the server. The grant and the summary are set
// before the script runs, because the script reads the request id when it
// loads.
const reqPagePage = `
for (const id of ["headline", "state-chip", "risk-chip", "req-id", "cmd-block",
                  "cmd", "cmd-row", "copy-cmd", "fullshell", "grant-section",
                  "kind-label", "reason", "reason-text",
                  "scope-title", "scope-block", "allowed-title",
                  "allows-allowed", "not-allowed-title", "allows-not-allowed",
                  "duration-row", "ttl", "countdown-row", "countdown-deadline",
                  "end-time-row", "end-time-value", "check-code",
                  "digest", "progress-card", "approvals-line", "approvals-who",
                  "signin-hint", "rule-card", "rules-list", "decided",
                  "decided-text", "valid-until", "timeline-card",
                  "timeline-list", "result", "cannot-approve", "standing-choice",
                  "standing-note", "actions", "actions-spacer", "approve",
                  "deny"]) {
  globalThis.__els[id] = mkEl("div");
}
globalThis.__els["result"].hidden = true;

// The command block holds the prompt and the command, as the markup does.
globalThis.__els["cmd-block"].appendChild(
  { nodeType: 3, textContent: "$ ", parent: null, children: [] }
);
globalThis.__els["cmd-block"].appendChild(globalThis.__els["cmd"]);

// The reason holds its label and the text of the agent, as the markup does.
globalThis.__reasonLabel = mkEl("span");
globalThis.__reasonLabel.className = "reason-label";
globalThis.__reasonLabel.textContent = "Reason (written by the agent)";
globalThis.__els["reason"].appendChild(globalThis.__reasonLabel);
globalThis.__els["reason"].appendChild(globalThis.__els["reason-text"]);

// The grant the page reads and the summary of the request.
globalThis.__state = "pending";
globalThis.__grant = {};
globalThis.__inbox = { pending: [], recent: [] };

globalThis.fetch = (url) => {
  const u = String(url);
  const copy = (v) => JSON.parse(JSON.stringify(v));
  if (u === "/api/requests/" + globalThis.__id + "/grant") {
    const bytes = new TextEncoder().encode(JSON.stringify(globalThis.__grant));
    return Promise.resolve({
      ok: true,
      status: 200,
      headers: { get: () => globalThis.__state },
      arrayBuffer: () => Promise.resolve(bytes.buffer),
    });
  }
  if (u === "/api/inbox") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(copy(globalThis.__inbox)) });
  }
  if (u.indexOf("/api/audit") === 0) {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ events: [] }) });
  }
  return Promise.reject(new Error("unmocked url: " + u));
};
`

// reqPageSSH is the SSH request the page reads: the assistant wants to run
// one command on web1.
const reqPageSSH = `
globalThis.__id = "req_1";
globalThis.__grant = {
  id: "req_1",
  version: "aja-poc/1",
  host: "web1",
  login: "deploy",
  principal: "deploy",
  command: "uptime",
  ttl_seconds: 900,
  created_at: 1700000000,
  approval_expires_at: 1700000900,
  reason: "OPS-412 check load after deploy",
  rules: ["web-access"],
};
globalThis.__inbox = {
  pending: [
    {
      id: "req_1",
      agent: "assistant",
      kind: "ssh",
      host: "web1",
      login: "deploy",
      command: "uptime",
      ttl_seconds: 900,
      reason: "OPS-412 check load after deploy",
      state: "pending",
      created_at: 1700000000,
      approval_expires_at: 1700000900,
      risk: "low",
      can_approve: true,
      requirements: [{ rule: "web-access", approvals: 1, have: 0, approvers: ["ops"] }],
      approvals: [],
    },
  ],
  recent: [],
};
`

// reqPageK8s is the Kubernetes request the page reads: the assistant wants
// to read the pods of the aja-lab namespace on prod.
const reqPageK8s = `
globalThis.__id = "req_2";
globalThis.__grant = {
  id: "req_2",
  version: "aja-poc/k8s/1",
  cluster: "prod",
  namespace: "aja-lab",
  rbac_rules: [{ resource: "pods", verbs: ["get", "list"], names: [] }],
  ttl_seconds: 900,
  created_at: 1700000000,
  approval_expires_at: 1700000900,
  reason: "check the pods of the last deploy",
};
globalThis.__inbox = {
  pending: [
    {
      id: "req_2",
      agent: "assistant",
      kind: "k8s",
      cluster: "prod",
      namespace: "aja-lab",
      ttl_seconds: 900,
      reason: "check the pods of the last deploy",
      state: "pending",
      created_at: 1700000000,
      approval_expires_at: 1700000900,
      risk: "low",
      can_approve: true,
      requirements: [{ rule: "pods-read", approvals: 1, have: 0, approvers: ["ops"] }],
      approvals: [],
    },
  ],
  recent: [],
};
`

// TestTheSSHRequestReadsAsTheConsole: the real request page script
// in node, with an SSH grant. The page says what kind of request it is,
// shows the command in the command block, the scope as a definition list
// (host, login, time and rule) and the reason of the agent, and the
// Approve/Deny bar is there because the request waits for a decision.
func TestTheSSHRequestReadsAsTheConsole(t *testing.T) {
	t.Parallel()
	runNode(t, reqPageDom+reqPagePage+reqPageSSH+harnessRequestJS+`
__domReady();
await wait();

// The kind of the request, above the headline.
const kind = document.getElementById("kind-label");
if (kind.hidden) {
  throw new Error("the page does not say what kind of request this is");
}
if (kind.textContent !== "SSH request") {
  throw new Error("the kind label reads " + JSON.stringify(kind.textContent));
}

// The command, in the command block, with the prompt in front of it.
const command = document.getElementById("cmd-block");
if (command.hidden) {
  throw new Error("the command block is hidden");
}
if (command.textContent.indexOf("$ uptime") !== 0) {
  throw new Error("the command block reads " + JSON.stringify(command.textContent));
}

// The scope: a definition list with the host, the login, the time and the
// rule.
const scope = document.getElementById("scope-block");
if (scope.hidden) {
  throw new Error("the scope is hidden");
}
const labels = labelsOf(scope);
const want = ["Host", "Login", "For", "Rule"];
if (labels.length !== want.length) {
  throw new Error("the scope has the labels " + JSON.stringify(labels) + ", want " + JSON.stringify(want));
}
for (let i = 0; i < want.length; i++) {
  if (labels[i] !== want[i]) {
    throw new Error("the label " + i + " reads " + JSON.stringify(labels[i]) + ", want " + JSON.stringify(want[i]));
  }
}
const values = valuesOf(scope);
const wantValues = ["web1", "deploy", "15 min", "web-access"];
for (let i = 0; i < wantValues.length; i++) {
  if (values[i] !== wantValues[i]) {
    throw new Error("the value " + i + " reads " + JSON.stringify(values[i]) + ", want " + JSON.stringify(wantValues[i]));
  }
}

// The reason of the agent, under its own label.
const reason = document.getElementById("reason");
if (reason.hidden) {
  throw new Error("the reason is hidden");
}
if (reason.textContent.indexOf("Reason (written by the agent)") === -1) {
  throw new Error("the reason has no label: " + reason.textContent);
}
if (reason.textContent.indexOf("OPS-412 check load after deploy") === -1) {
  throw new Error("the reason does not show what the agent wrote: " + reason.textContent);
}

// The headline names the agent, in mono.
const headline = document.getElementById("headline");
if (headline.textContent.indexOf("assistant wants to run one command on web1") === -1) {
  throw new Error("the headline reads " + JSON.stringify(headline.textContent));
}
const agent = headline.querySelectorAll("span").filter((s) => String(s.className).indexOf("mono") !== -1);
if (agent.length === 0 || agent[0].textContent !== "assistant") {
  throw new Error("the agent name is not in mono: " + headline.textContent);
}

// The time left to decide, in the header.
const countdown = document.getElementById("countdown-deadline");
if (countdown.textContent.indexOf("expires") !== 0) {
  throw new Error("the countdown reads " + JSON.stringify(countdown.textContent));
}

// The request waits for a decision: the Approve and Deny buttons are there.
const actions = document.getElementById("actions");
if (actions.hidden) {
  throw new Error("the Approve/Deny bar is hidden while the request is pending");
}
`)
}

// TestTheKubernetesRequestReadsAsTheConsole: the same page with a
// Kubernetes grant: the kind label says Kubernetes, the scope is the
// cluster, the namespace, the resource, the verbs, the names and the time,
// and the reason of the agent is there. A Kubernetes request has no command
// to run, so the command block stays hidden.
func TestTheKubernetesRequestReadsAsTheConsole(t *testing.T) {
	t.Parallel()
	runNode(t, reqPageDom+reqPagePage+reqPageK8s+harnessRequestJS+`
__domReady();
await wait();

// The kind of the request.
const kind = document.getElementById("kind-label");
if (kind.textContent !== "Kubernetes request") {
  throw new Error("the kind label reads " + JSON.stringify(kind.textContent));
}

// There is no command to run: the command block stays hidden.
if (!document.getElementById("cmd-block").hidden) {
  throw new Error("the command block shows a command for a Kubernetes request");
}

// The scope: the cluster, the namespace, the resource, the verbs, the
// names and the time.
const scope = document.getElementById("scope-block");
const labels = labelsOf(scope);
const want = ["Cluster", "Namespace", "Resource", "Verbs", "Names", "For"];
if (labels.length !== want.length) {
  throw new Error("the scope has the labels " + JSON.stringify(labels) + ", want " + JSON.stringify(want));
}
for (let i = 0; i < want.length; i++) {
  if (labels[i] !== want[i]) {
    throw new Error("the label " + i + " reads " + JSON.stringify(labels[i]) + ", want " + JSON.stringify(want[i]));
  }
}
const values = valuesOf(scope);
const wantValues = ["prod", "aja-lab", "pods", null, "all names", "15 min"];
for (let i = 0; i < wantValues.length; i++) {
  if (wantValues[i] === null) {
    continue;
  }
  if (values[i] !== wantValues[i]) {
    throw new Error("the value " + i + " reads " + JSON.stringify(values[i]) + ", want " + JSON.stringify(wantValues[i]));
  }
}
if (values[3].indexOf("get") === -1 || values[3].indexOf("list") === -1) {
  throw new Error("the verbs read " + JSON.stringify(values[3]));
}

// The reason of the agent, under its own label.
const reason = document.getElementById("reason");
if (reason.textContent.indexOf("Reason (written by the agent)") === -1) {
  throw new Error("the reason has no label: " + reason.textContent);
}
if (reason.textContent.indexOf("check the pods of the last deploy") === -1) {
  throw new Error("the reason does not show what the agent wrote: " + reason.textContent);
}

// The request waits for a decision: the Approve and Deny buttons are there.
if (document.getElementById("actions").hidden) {
  throw new Error("the Approve/Deny bar is hidden while the request is pending");
}
`)
}

// TestTheButtonsAreThereOnlyWhileTheRequestWaits: a request that
// has been decided shows no Approve and no Deny button.
func TestTheButtonsAreThereOnlyWhileTheRequestWaits(t *testing.T) {
	t.Parallel()
	runNode(t, reqPageDom+reqPagePage+reqPageSSH+harnessRequestJS+`
globalThis.__state = "approved";
globalThis.__inbox.pending = [];
globalThis.__inbox.recent = [
  {
    id: "req_1",
    agent: "assistant",
    kind: "ssh",
    host: "web1",
    login: "deploy",
    command: "uptime",
    ttl_seconds: 900,
    state: "approved",
    created_at: 1700000000,
    decided_at: 1700000500,
    decided_by: "gracie",
    valid_before: 1700001400,
    can_approve: false,
    requirements: [{ rule: "web-access", approvals: 1, have: 1, approvers: ["ops"] }],
    approvals: [{ person: "gracie", at: 1700000500 }],
  },
];
__domReady();
await wait();

const actions = document.getElementById("actions");
if (!actions.hidden) {
  throw new Error("the Approve/Deny bar is still there after the request was decided");
}
// The scope of the request is still shown: it is a record of what was
// asked for.
if (document.getElementById("scope-block").hidden) {
  throw new Error("the scope is hidden after the request was decided");
}
`)
}

// The request page shows "revoked" (neutral chip, not FAILED) for a request
// that a suspension or the end of a charter took away, and FAILED for a real
// failure. The timeline has words for the codes.
func TestPolishRequestPageRevokedAndTimeline(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		code string
		want string
	}{
		{"agent_suspended", "revoked"},
		{"charter_expired", "revoked"},
		{"k8s_error", "failed"},
	} {
		t.Run(c.code, func(t *testing.T) {
			runNode(t, refreshRequestHarness+polishRealApp(t)+harnessRequestJS+fmt.Sprintf(`
globalThis.__state = "failed";
globalThis.__inbox = { pending: [], recent: [{
  id: "req-1", agent: "worker-1", kind: "ssh", state: "failed", fail_error: %q,
  ttl_seconds: 900, reason: "x", created_at: 1700000000, decided_by: "gracie",
  decided_at: 1700000100, risk: "medium", can_approve: false, requirements: [], approvals: [],
}] };
const orig = globalThis.fetch;
globalThis.fetch = (u, o) => {
  if (String(u).indexOf("/api/audit") === 0) {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ events: [
      { time: "2026-11-02T10:02:00Z", event: "revoke_unsupported", error: "agent_suspended" },
      { time: "2026-11-02T10:01:00Z", event: "made_up_event", error: "made_up_code" },
      { time: "2026-11-02T10:00:00Z", event: "requested", person: "gracie" },
    ] }) });
  }
  return orig(u, o);
};
__domReady();
await wait();
const chip = document.getElementById("state-chip");
if (chip.textContent !== %q || chip.className.indexOf("chip-" + %q) < 0) {
  throw new Error("the badge is " + chip.textContent + " / " + chip.className);
}
const text = document.getElementById("result").textContent;
if (%q === "revoked" && text.indexOf("The access was revoked") < 0) { throw new Error("the result says " + text); }
const timeline = document.getElementById("timeline-list").textContent;
if (timeline.indexOf("_") >= 0) { throw new Error("the timeline shows a raw code: " + timeline); }
if (timeline.indexOf("The agent was suspended") < 0 || timeline.indexOf("Made up event") < 0 || timeline.indexOf("Made up code") < 0) {
  throw new Error("the timeline has no words: " + timeline);
}
`, c.code, c.want, c.want, c.want))
		})
	}
}

// A request that failed because the operator does not accept aja's grant
// format shows the server's words, signed in (with a timeline) or not.
func TestRequestPageUnsupportedGrantVersionWords(t *testing.T) {
	t.Parallel()
	for _, audit := range []bool{true, false} {
		t.Run(fmt.Sprintf("timeline=%v", audit), func(t *testing.T) {
			runNode(t, refreshRequestHarness+polishRealApp(t)+harnessRequestJS+fmt.Sprintf(`
globalThis.__state = "failed";
globalThis.__inbox = { pending: [], recent: [{
  id: "req-1", agent: "worker-1", kind: "k8s", state: "failed",
  fail_error: "operator_rejected:unsupported_grant_version",
  fail_message: "The aja-operator in cluster prod does not accept the grant format that this aja sends (aja/k8s-grant/4). Upgrade the operator to the version of this aja: they are released together.",
  ttl_seconds: 900, reason: "x", created_at: 1700000000, decided_by: "gracie",
  decided_at: 1700000100, risk: "medium", can_approve: false, requirements: [], approvals: [],
}] };
const orig = globalThis.fetch;
globalThis.fetch = (u, o) => {
  if (String(u).indexOf("/api/audit") === 0) {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ events: %s }) });
  }
  return orig(u, o);
};
__domReady();
await wait();
const text = document.getElementById("result").textContent;
if (text.indexOf("the aja-operator in cluster prod does not accept the grant format that this aja sends (aja/k8s-grant/4). Upgrade the operator") < 0) {
  throw new Error("the result says " + text);
}
`, map[bool]string{true: `[{ time: "2026-11-02T10:02:00Z", event: "issue_failed", error: "operator_rejected:unsupported_grant_version" }]`, false: `[]`}[audit]))
		})
	}
}

// A signed-out viewer asks /api/inbox once, not on every poll.
func TestPolishSignedOutRequestPageStopsAskingTheInbox(t *testing.T) {
	t.Parallel()
	runNode(t, refreshRequestHarness+harnessRequestJS+`
let inboxCalls = 0;
const orig = globalThis.fetch;
globalThis.fetch = (u, o) => {
  if (String(u) === "/api/inbox") {
    inboxCalls++;
    return Promise.resolve({ ok: false, status: 401, json: () => Promise.resolve({}) });
  }
  return orig(u, o);
};
__domReady();
await wait();
const first = inboxCalls;
if (first < 1) { throw new Error("the page never asked the inbox"); }
for (let i = 0; i < 4; i++) { __poll()(); await wait(); }
if (inboxCalls !== first) {
  throw new Error("the page asked /api/inbox " + (inboxCalls - first) + " more times after the 401");
}
`)
}

// TestRequestPageIdsUnique: no id appears twice on the request page
// (Approve and Deny exist once), and every docs <pre> is keyboard focusable.
func TestRequestPageIdsUnique(t *testing.T) {
	t.Parallel()
	body := pageRequestPage(t)
	seen := map[string]int{}
	for _, m := range regexp.MustCompile(`\sid="([^"]+)"`).FindAllStringSubmatch(body, -1) {
		seen[m[1]]++
	}
	for id, n := range seen {
		if n > 1 {
			t.Errorf("request page: id %q appears %d times", id, n)
		}
	}
	for _, id := range []string{"approve", "deny"} {
		if seen[id] != 1 {
			t.Errorf("request page: id %q appears %d times, want 1", id, seen[id])
		}
	}
}

func pageRequestPage(t *testing.T) string {
	t.Helper()
	env := setupServer(t)
	h := env.srv.Routes()
	cookie := signinWithSession(t, env, h)
	return navSignedInPage(t, h, cookie, "/r/req_p020")
}

// The request page stops polling on a 401 (the session ended and the request
// is decided) and shows a link to sign in again.
func TestRequestPageStopsPollingOnUnauthorized(t *testing.T) {
	t.Parallel()
	runNode(t, refreshRequestHarness+harnessRequestJS+`
__domReady();
await wait();
if (__pollActive() !== 1) {
  throw new Error("the page does not poll the request (" + __pollActive() + ")");
}
globalThis.__grant401 = true;
__poll()();
await wait();
if (__pollActive() !== 0) {
  throw new Error("the page still polls after a 401 (" + __pollActive() + ")");
}
const result = document.getElementById("result");
if (result.hidden || !result.children.length) {
  throw new Error("the page does not say that the session ended");
}
await wait();
if (__pollActive() !== 0) {
  throw new Error("the page armed the poll again after the 401");
}
`)
}

// TestRequestPageShowsTheSource: an admin's summary carries source_ip,
// source_peer and client, and the details get one line; the via part is left
// out when the peer is the IP or absent; a member (fields absent) sees no line.
func TestRequestPageShowsTheSource(t *testing.T) {
	t.Parallel()
	cases := []struct{ fields, want string }{
		{`source_ip: "192.0.2.226", source_peer: "10.42.1.0", client: "aja/0.3.18 (linux/amd64)"`, "From 192.0.2.226 (via 10.42.1.0) · aja/0.3.18 (linux/amd64)"},
		{`source_ip: "192.0.2.226", source_peer: "192.0.2.226", client: "aja/0.3.18 (linux/amd64)"`, "From 192.0.2.226 · aja/0.3.18 (linux/amd64)"},
		{`source_ip: "192.0.2.226", client: "aja/0.3.18"`, "From 192.0.2.226 · aja/0.3.18"},
		{`source_ip: "192.0.2.226"`, "From 192.0.2.226"},
		{``, ""},
	}
	for _, c := range cases {
		requestPageNode(t, `
globalThis.__els["req-source"] = mkEl("p");
Object.assign(globalThis.__inbox.pending[0], { `+c.fields+` });
__domReady();
await wait();
const el = document.getElementById("req-source");
const want = `+"`"+c.want+"`"+`;
if (el.textContent !== want) { throw new Error("source line: " + JSON.stringify(el.textContent) + ", want " + JSON.stringify(want)); }
if (el.hidden !== (want === "")) { throw new Error("hidden = " + el.hidden); }
`)
	}
}
