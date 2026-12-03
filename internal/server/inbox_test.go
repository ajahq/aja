package server_test

import (
	"crypto/sha256"
	"encoding/json"
	"github.com/ajahq/aja/internal/grant"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestInboxActiveListHoldsTheAccessInUse: "active" in GET /api/inbox lists
// every approved request whose valid_before is in the future, whatever the
// day filter says (recent follows it), and no pending, denied or ended
// request. The access that ends first is first.
func TestInboxActiveListHoldsTheAccessInUse(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-active-038-")
	cookie := signinSoftPasskey(t, env, h, reg)

	base := time.Now().UTC()
	env.srv.SetNow(func() time.Time { return base })
	t.Cleanup(func() { env.srv.SetNow(time.Now) })

	a := uidatesCreate(t, env, h)
	uidatesApprove(t, env, h, a, reg)
	b := uidatesCreate(t, env, h)
	uidatesApprove(t, env, h, b, reg)
	pending := uidatesCreate(t, env, h)

	ids := func(body map[string]any) []string {
		list, _ := body["active"].([]any)
		out := []string{}
		for _, item := range list {
			m, _ := item.(map[string]any)
			if m["state"] != "approved" || m["valid_before"] == nil {
				t.Errorf("active item is not an approved request with valid_before: %v", m)
			}
			id, _ := m["id"].(string)
			out = append(out, id)
		}
		return out
	}

	code, body := uidatesInbox(t, h, cookie, "")
	if code != http.StatusOK {
		t.Fatalf("GET /api/inbox: %d", code)
	}
	got := ids(body)
	if len(got) != 2 || !strings.Contains(strings.Join(got, ","), a) || !strings.Contains(strings.Join(got, ","), b) {
		t.Errorf("active = %v, want %s and %s (and not the pending %s)", got, a, b, pending)
	}

	// A day range with no decisions empties recent but not active.
	code, body = uidatesInbox(t, h, cookie, "since=2099-01-01")
	if code != http.StatusOK {
		t.Fatalf("GET /api/inbox since: %d", code)
	}
	if r := uidatesRecentIDs(t, body); len(r) != 0 {
		t.Errorf("recent = %v, want none", r)
	}
	if got := ids(body); len(got) != 2 {
		t.Errorf("active with a day filter = %v, want 2 requests", got)
	}

	// Once the access ended, the request leaves the list.
	env.srv.SetNow(func() time.Time { return base.Add(400 * 24 * time.Hour) })
	cookie = signinSoftPasskey(t, env, h, reg)
	_, body = uidatesInbox(t, h, cookie, "")
	if got := ids(body); len(got) != 0 {
		t.Errorf("active after the access ended = %v, want none", got)
	}
	if list, ok := body["active"].([]any); !ok || list == nil {
		t.Errorf("active must be an empty list, got %v", body["active"])
	}
}

// inboxActiveNode runs the real inbox.js in node with the Inbox page mock,
// an /api/inbox answer that carries the given active list, and the script.
func inboxActiveNode(t *testing.T, activeJSON, script string) {
	t.Helper()
	page := strings.Replace(enrolCardPage,
		`Promise.resolve({ pending: [], recent: [] })`,
		`Promise.resolve({ pending: [], recent: [], active: `+activeJSON+` })`, 1)
	runNode(t, enrolCardDom+page+`
__els["active-use-list"] = mkEl("div");
{
  const byReg = document.getElementById;
  document.getElementById = (id) => byReg(id) || __all.find((e) => e.id === id) || null;
}
if (!__els["inbox-side"]) { __els["inbox-side"] = mkEl("aside"); }
`+harnessInboxJS+script)
}

const inboxActiveItems = `(() => {
  const now = Math.floor(Date.now() / 1000);
  const mk = (id, agent, secs, extra) => Object.assign({
    id: id, agent: agent, kind: "ssh", command: "uptime", host: "web1", login: "deploy",
    ttl_seconds: 600, state: "approved", decided_by: "gracie", decided_at: now - 60,
    valid_before: new Date((now + secs) * 1000).toISOString(), created_at: now - 90,
    approvals: [], risk: "low",
  }, extra || {});
  return [mk("r_one", "builder", 300), mk("r_two", "deployer", 1200, { allow_rule: "r1", decided_by: "" }),
          mk("r_gone", "stale", -30)];
})()`

// TestInboxActiveSectionListsTheAccessInUse: the Active tab lists the
// approved requests that are in use, the badge counts them,
// and a request whose end passed is left out.
func TestInboxActiveSectionListsTheAccessInUse(t *testing.T) {
	t.Parallel()
	inboxActiveNode(t, inboxActiveItems, `
__domReady();
await wait();

const list = document.getElementById("active-use-list");
const rows = list.querySelectorAll("tr").filter((r) => r.querySelectorAll("td").length > 0);
if (rows.length !== 2) { throw new Error("rows: " + rows.length); }
const text = rows[0].textContent;
for (const w of ["builder", "uptime", "deploy@web1", "gracie", "left", "ends"]) {
  if (text.indexOf(w) === -1) { throw new Error("row 1 lacks " + w + ": " + text); }
}
if (rows[1].textContent.indexOf("Automatic approval") === -1) { throw new Error("row 2: " + rows[1].textContent); }
if (rows[0].getAttribute("data-href") !== "/r/r_one") { throw new Error("data-href " + rows[0].getAttribute("data-href")); }
const link = rows[0].querySelectorAll("a")[0];
if (!link || link.href !== "/r/r_one") { throw new Error("link " + (link && link.href)); }
if (list.textContent.indexOf("stale") !== -1) { throw new Error("an ended request is listed"); }
const live = document.querySelectorAll("[data-ends]");
if (live.length !== 2) { throw new Error("live countdowns: " + live.length); }
if (__counts["active"] !== 2) { throw new Error("Active badge: " + __counts["active"]); }
`)
}

// TestInboxActiveSectionEmptyState: with nothing in use the section says so,
// and the badge is 0.
func TestInboxActiveSectionEmptyState(t *testing.T) {
	t.Parallel()
	inboxActiveNode(t, `[]`, `
__domReady();
await wait();

const list = document.getElementById("active-use-list");
if (list.textContent !== "No access in use now.") { throw new Error("text: " + list.textContent); }
if (list.querySelectorAll(".empty").length !== 1) { throw new Error("no .empty line"); }
if (__counts["active"] !== 0) { throw new Error("Active badge: " + __counts["active"]); }
`)
}

// inboxPageNode runs the real inbox.js on the Inbox harness. The setup
// runs first (it changes __inbox and may replace fetch through
// __answer(url, opts), which returns a JSON body or undefined to fall
// through), then the page loads and the script runs.
func inboxPageNode(t *testing.T, setup, script string) {
	t.Helper()
	runNode(t, refreshInboxHarness+`
globalThis.__posts = [];
globalThis.__answer = () => undefined;
{
  const realFetch = globalThis.fetch;
  globalThis.fetch = (url, opts) => {
    if (opts && opts.method === "POST") { __posts.push({ url: String(url), headers: opts.headers }); }
    const body = __answer(String(url), opts);
    if (body !== undefined) {
      return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(JSON.parse(JSON.stringify(body))) });
    }
    return realFetch(url, opts);
  };
}
`+setup+harnessInboxJS+`
__domReady();
await wait();
const hidden = (id) => document.getElementById(id).hidden;
`+script)
}

const inboxPendingCharter = `{ id: "chr_1", supervisor: "architect", state: "pending", rules: ["deploy"], max_workers: 3, hours: 8, created_at: 1700000000 }`
const inboxActiveCharter = `{ id: "chr_2", supervisor: "planner", state: "active", rules: ["deploy"], workers: ["w-1", "w-2"], max_workers: 3, hours: 8, expires_at: 4102444800 }`

// TestInboxEmptyNeedsYouIsOneLine: with nothing waiting at all the "Needs
// you" tab shows only "Nothing needs you right now." (the hint and the
// team-lead sections go); a waiting request or a waiting team-lead
// permission brings the hint and the section back.
func TestInboxEmptyNeedsYouIsOneLine(t *testing.T) {
	t.Parallel()
	inboxPageNode(t, `globalThis.__inbox.pending = [];`, `
if (hidden("needs-empty")) { throw new Error("the empty line is hidden although nothing needs you"); }
if (!hidden("needs-hint")) { throw new Error("the hint is shown although nothing needs you"); }
if (!hidden("charter-waiting-title") || !hidden("charter-active-title")) { throw new Error("an empty team-lead section is shown"); }
`)
	inboxPageNode(t, ``, `
if (!hidden("needs-empty")) { throw new Error("the empty line is shown with a request waiting"); }
if (hidden("needs-hint")) { throw new Error("the hint is hidden with a request waiting"); }
`)
	inboxPageNode(t, `globalThis.__inbox.pending = []; __answer = (u) => u === "/api/charters" ? [`+inboxPendingCharter+`] : undefined;`, `
if (!hidden("needs-empty")) { throw new Error("the empty line is shown with a team-lead permission waiting"); }
if (hidden("charter-waiting-title")) { throw new Error("the team-lead waiting heading is hidden although one waits"); }
`)
}

// TestInboxCharterSections: a waiting team-lead permission and an active one
// are listed in their own sections; Revoke needs a second tap (no
// window.confirm) and then POSTs to /api/charters/{id}/revoke with X-Aja.
func TestInboxCharterSections(t *testing.T) {
	t.Parallel()
	inboxPageNode(t, `__answer = (u) => u === "/api/charters" ? [`+inboxPendingCharter+`, `+inboxActiveCharter+`] : undefined;`, `
const waiting = document.getElementById("charter-waiting-list");
const active = document.getElementById("charter-active-list");
if (hidden("charter-waiting-title") || hidden("charter-active-title")) { throw new Error("a section with items is hidden"); }
const wt = waiting.textContent;
if (wt.indexOf("architect") === -1 || wt.indexOf("team-lead permission") === -1 || wt.indexOf("up to 3 helper agents") === -1) { throw new Error("waiting card: " + wt); }
if (waiting.querySelectorAll("a")[0].href !== "/charters/chr_1") { throw new Error("waiting card does not link to the charter"); }
const at = active.textContent;
if (at.indexOf("planner") === -1 || at.indexOf("w-1, w-2") === -1) { throw new Error("active item: " + at); }

const btn = active.querySelectorAll("button")[0];
const tap = () => btn.listeners.click[0]({ currentTarget: btn });
tap();
if (__posts.length !== 0) { throw new Error("the first tap revoked"); }
if (btn.textContent !== "Tap again to revoke") { throw new Error("first tap label: " + btn.textContent); }
tap();
await wait();
if (__posts.length !== 1 || __posts[0].url !== "/api/charters/chr_2/revoke" || __posts[0].headers["X-Aja"] !== "1") {
  throw new Error("revoke request: " + JSON.stringify(__posts));
}
`)
}

// TestInboxPageHasTheElementsTheScriptFills: the served Inbox page carries
// every element the node tests above stand in for, so inbox.js finds them in
// the real page.
func TestInboxPageHasTheElementsTheScriptFills(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	page := settingsSignedInPage(t, env, env.srv.Routes(), "/")
	for _, id := range []string{
		"needs-empty", "needs-hint", "charter-waiting-title", "charter-waiting-hint", "charter-waiting-list",
		"charter-active-title", "charter-active-list",
	} {
		if !strings.Contains(page, `id="`+id+`"`) {
			t.Errorf("Inbox page has no #%s", id)
		}
	}
}

// inboxFinishSetupNode runs inbox.js with the "Finish setup" card and a fake
// server for it: /api/me says how many people approve policy, /api/policy
// answers the policy text, and POST /api/policy/proposals answers
// __proposalReply. The script clicks at once, with no wait for the page to
// load: the first click must work.
func inboxFinishSetupNode(t *testing.T, approvers int, reply, script string) {
	t.Helper()
	runNode(t, refreshInboxHarness+`
for (const id of ["finish-setup", "finish-setup-btn", "finish-setup-result"]) { globalThis.__els[id] = mkEl("div"); }
globalThis.__proposals = [];
globalThis.__proposalReply = `+reply+`;
{
  const realFetch = globalThis.fetch;
  const ok = (status, body) => Promise.resolve({ ok: status < 400, status: status, json: () => Promise.resolve(body) });
  globalThis.fetch = (url, opts) => {
    const u = String(url);
    if (u === "/api/me") { return ok(200, { person: "gracie", policy_approver_count: `+strconv.Itoa(approvers)+` }); }
    if (u === "/api/policy?text=people") { return ok(200, { version: 7, text: "team \"ops\" {\n  members = [\"gracie\"]\n}\n\ngovernance {\n  rules_approvers = [\"ops\"]\n}\n", model: {} }); }
    if (u === "/api/policy/proposals" && opts && opts.method === "POST") {
      __proposals.push(JSON.parse(opts.body));
      return ok(__proposalReply.status, __proposalReply.body);
    }
    return realFetch(url, opts);
  };
}
`+harnessInboxJS+`
__domReady();
__click("finish-setup-btn");
await wait();
const result = document.getElementById("finish-setup-result");
`+script)
}

// TestInboxFinishSetupFirstClick: the first click on "Make yourself the
// owner" posts the bootstrap proposal and goes to its page; in a one-person
// install the text also writes two_person = false, with two approvers it
// does not; a refusal is shown in the card's result line and the button works
// again.
func TestInboxFinishSetupFirstClick(t *testing.T) {
	t.Parallel()
	inboxFinishSetupNode(t, 1, `{ status: 201, body: { id: "prop-9" } }`, `
if (__proposals.length !== 1) { throw new Error("proposals: " + __proposals.length); }
const p = __proposals[0];
if (p.base_version !== 7 || p.summary !== "Make myself the owner") { throw new Error("proposal: " + JSON.stringify(p)); }
if (p.text_name !== "people") { throw new Error("the bootstrap proposal is for the People text: " + JSON.stringify(p)); }
if (p.text.indexOf("roles {") !== 0) { throw new Error("the canonical People text starts with the roles block: " + p.text); }
if (p.text.indexOf('owners = ["gracie"]') === -1) { throw new Error("no owner in the roles block: " + p.text); }
if (p.text.indexOf("two_person = false") === -1) { throw new Error("a one-person install does not write two_person = false: " + p.text); }
if (window.location.href !== "/access/proposal/prop-9") { throw new Error("went to " + window.location.href); }
`)
	inboxFinishSetupNode(t, 2, `{ status: 201, body: { id: "prop-9" } }`, `
if (__proposals.length !== 1) { throw new Error("proposals: " + __proposals.length); }
if (__proposals[0].text.indexOf("two_person") !== -1) { throw new Error("two_person written with two approvers: " + __proposals[0].text); }
`)
	inboxFinishSetupNode(t, 1, `{ status: 409, body: { error: "stale" } }`, `
if (result.hidden || result.textContent.indexOf("Could not create the proposal: ") !== 0) { throw new Error("no error shown: " + result.textContent); }
if (document.getElementById("finish-setup-btn").disabled) { throw new Error("the button stays disabled after an error"); }
if (window.location.href !== "") { throw new Error("navigated after a refusal: " + window.location.href); }
`)
}

// inboxFiguresSetup answers the Inbox page with a mix of everything that
// counts: 2 requests the viewer may decide (and 1 they may not), 1 agent that
// asked to join (the default mock), 2 policy changes (the viewer may decide
// 1), 1 team-lead permission waiting, 1 active, 1 automatic approval.
var inboxFiguresSetup = `
{
  const realFetch = globalThis.fetch;
  const now = Math.floor(Date.now() / 1000);
  const req = (id, can) => ({ id: id, agent: "builder", kind: "ssh", command: "uptime", host: "web1", login: "deploy",
    ttl_seconds: 600, state: "pending", created_at: now - 30, approvals: [], risk: "low", can_approve: can, expires_at: now + 600 });
  const answers = {
    "/api/policy/proposals": [
      { id: "p1", proposed_by: "alice", summary: "s1", approvals: [], need: 1, can_approve: true, already_approved: false },
      { id: "p2", proposed_by: "alice", summary: "s2", approvals: [], need: 1, can_approve: false, already_approved: false },
    ],
    "/api/charters": [
      { id: "chr_1", supervisor: "architect", state: "pending", rules: ["deploy"], max_workers: 3, hours: 8, created_at: now },
      { id: "chr_2", supervisor: "planner", state: "active", rules: ["deploy"], workers: ["w-1"], max_workers: 3, hours: 8, expires_at: 4102444800 },
    ],
    "/api/standing": [
      { id: "s1", agent: "builder", kind: "ssh", host: "web1", login: "deploy", command: "uptime", expires_at: 4102444800 },
    ],
  };
  globalThis.fetch = (url, opts) => {
    const u = String(url);
    if (u === "/api/inbox") {
      const active = ` + inboxActiveItems + `;
      return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({
        pending: [req("r1", true), req("r2", true), req("r3", false)], recent: [], active: active }) });
    }
    if (answers[u]) {
      return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(JSON.parse(JSON.stringify(answers[u]))) });
    }
    return realFetch(url, opts);
  };
}
`

// TestInboxBadgesCountEverythingThatWaitsOnYou: the Needs badge counts the
// requests, joins, policy changes and team-lead permissions you may decide;
// the Active badge counts the access in use, the team-lead permissions and
// the automatic approvals.
func TestInboxBadgesCountEverythingThatWaitsOnYou(t *testing.T) {
	t.Parallel()
	inboxActiveNode(t, inboxActiveItems, inboxFiguresSetup+`
__domReady();
await wait();
// 2 requests + 1 join + 1 policy change + 1 team-lead permission.
if (__counts["needs"] !== 5) { throw new Error("Needs badge: " + __counts["needs"]); }
// 2 in use, plus 1 team-lead permission and 1 automatic approval.
if (__counts["active"] !== 4) { throw new Error("Active badge: " + __counts["active"]); }
`)
}

// A member's Inbox does not ask for the enrollments (403 every refresh);
// an admin's does.
func TestInboxSkipsEnrollmentsForMembers(t *testing.T) {
	t.Parallel()
	run := func(me string, wantCalls string) {
		runNode(t, refreshInboxHarness+`
globalThis.__enrollCalls = 0;
const __baseFetch = globalThis.fetch;
globalThis.fetch = (url) => {
  const u = String(url);
  if (u === "/api/agents/enrollments") {
    globalThis.__enrollCalls++;
    return Promise.resolve({ ok: false, status: 403, json: () => Promise.resolve({ error: "not_an_admin" }) });
  }
  if (u === "/api/me") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(`+me+`) });
  }
  return __baseFetch(url);
};
`+harnessInboxJS+`
__domReady();
await wait();
__poll()();
await wait();
__poll()();
await wait();
if (globalThis.__enrollCalls !== `+wantCalls+`) {
  throw new Error("enrollment calls: " + globalThis.__enrollCalls + ", want `+wantCalls+`");
}
`)
	}
	run(`{ person: "sam", role: "member", is_admin: false, is_owner: false }`, "0")
	run(`{ person: "gracie", role: "owner", is_admin: true, is_owner: true }`, "3")
}

// TestInboxContents: pending newest first; recent = last 50 non-pending,
// newest decision first.
func TestInboxContents(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-inbox_-")
	cookie := signinSoftPasskey(t, env, h, reg)

	// Create 3 requests.
	ids := make([]string, 3)
	for i := range ids {
		code, out := createRequest(t, env, h, nil)
		if code != 201 {
			t.Fatalf("create %d: %d %v", i, code, out)
		}
		ids[i] = out["id"].(string)
	}

	// Approve the oldest, deny the middle.
	gb1, _ := getGrant(t, env, h, ids[0])
	a1 := buildAssertion(t, reg, "cred-inbox_-", gb1)
	if code, out := postAssertion(t, env, h, ids[0], "/approve", a1); code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}
	gb2, _ := getGrant(t, env, h, ids[1])
	gb2Digest := sha256.Sum256(gb2)
	a2 := buildAssertionChallenge(t, reg, "cred-inbox_-", grant.DenyChallenge(gb2Digest[:]))
	if code, out := postAssertion(t, env, h, ids[1], "/deny", a2); code != 200 {
		t.Fatalf("deny: %d %v", code, out)
	}

	req := httptest.NewRequest("GET", "/api/inbox", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("inbox: %d %s", rec.Code, rec.Body.String())
	}
	var inbox struct {
		Pending []map[string]any `json:"pending"`
		Recent  []map[string]any `json:"recent"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &inbox); err != nil {
		t.Fatal(err)
	}
	if len(inbox.Pending) != 1 {
		t.Fatalf("pending = %d, want 1", len(inbox.Pending))
	}
	if inbox.Pending[0]["id"] != ids[2] {
		t.Fatalf("pending id = %v, want %s", inbox.Pending[0]["id"], ids[2])
	}
	if inbox.Pending[0]["state"] != "pending" {
		t.Fatalf("pending state = %v", inbox.Pending[0]["state"])
	}
	if len(inbox.Recent) != 2 {
		t.Fatalf("recent = %d, want 2", len(inbox.Recent))
	}
	// Both decisions are in the same second, so check both are present with
	// the correct state.
	states := map[string]string{}
	for _, r := range inbox.Recent {
		states[r["id"].(string)] = r["state"].(string)
	}
	if states[ids[0]] != "approved" {
		t.Fatalf("ids[0] state = %v, want approved", states[ids[0]])
	}
	if states[ids[1]] != "denied" {
		t.Fatalf("ids[1] state = %v, want denied", states[ids[1]])
	}
	// Both should have decided_by and decided_at.
	for _, r := range inbox.Recent {
		if r["decided_by"] == nil {
			t.Fatal("missing decided_by")
		}
		if r["decided_at"] == nil {
			t.Fatal("missing decided_at")
		}
	}
	// The approved request should have valid_before.
	for _, r := range inbox.Recent {
		if r["id"] == ids[0] && r["valid_before"] == nil {
			t.Fatal("approved request has no valid_before")
		}
	}
}

// TestInboxSummarySSH: the request summary S of an SSH request carries
// kind "ssh" and the SSH scope fields (host, login, principal, command) and
// omits the K8s fields.
func TestInboxSummarySSH(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-sum-ssh")
	cookie := signinSoftPasskey(t, env, h, reg)

	code, out := createRequest(t, env, h, map[string]any{"command": "echo hello"})
	if code != 201 {
		t.Fatalf("create: %d %v", code, out)
	}
	id := out["id"].(string)

	req := httptest.NewRequest("GET", "/api/inbox", nil)
	req.Header.Set("Cookie", "aja_session="+cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("inbox: %d %s", rec.Code, rec.Body.String())
	}
	var inbox struct {
		Pending []map[string]any `json:"pending"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &inbox); err != nil {
		t.Fatal(err)
	}
	if len(inbox.Pending) != 1 {
		t.Fatalf("pending = %d, want 1", len(inbox.Pending))
	}
	s := inbox.Pending[0]
	if s["id"] != id {
		t.Fatalf("id = %v, want %s", s["id"], id)
	}
	if s["kind"] != "ssh" {
		t.Fatalf("kind = %v, want ssh", s["kind"])
	}
	if s["host"] != "web1" {
		t.Fatalf("host = %v, want web1", s["host"])
	}
	if s["login"] != "deploy" {
		t.Fatalf("login = %v, want deploy", s["login"])
	}
	if s["principal"] != "deploy@web1" {
		t.Fatalf("principal = %v, want deploy@web1", s["principal"])
	}
	if s["command"] != "echo hello" {
		t.Fatalf("command = %v, want echo hello", s["command"])
	}
	// K8s fields must be absent from an SSH summary.
	for _, k := range []string{"cluster", "namespace", "rules"} {
		if _, ok := s[k]; ok {
			t.Fatalf("SSH summary has K8s field %q = %v", k, s[k])
		}
	}
}

// TestInboxSideColumn: the real inbox.js in node. The wide screen shows
// the steps, the notifications item ticks without a token, the fold of the
// completed checklist is remembered, and a phone shows the checklist as one
// line (and nothing at all once all 5 are done).
func TestInboxSideColumn(t *testing.T) {
	t.Parallel()
	runNode(t, homeDom+harnessInboxJS+`
__domReady();
await wait();

// The side column is built.
const side = document.getElementById("inbox-side");
if (!side) { throw new Error("the side column was not built"); }

// Item 1: the steps are visible on a wide screen (the toggle is open).
const steps = document.getElementById("inbox-steps-toggle");
if (!steps) { throw new Error("the steps toggle is missing"); }
if (steps.open !== true) { throw new Error("the steps are hidden on a wide screen"); }

// Item 2: the notifications item ticks: a channel is configured, the token
// is optional.
const notify = document.getElementById("inbox-check-notify");
if (!notify.classList.contains("inbox-check-done")) {
  throw new Error("the notifications item did not tick without an access token");
}

// All 5 items are done, so the checklist folds to the one line
// "Setup complete" and the list is hidden.
const list = document.getElementById("inbox-checklist");
const complete = document.getElementById("inbox-check-complete");
if (list.hidden !== true) { throw new Error("the completed checklist is not folded"); }
if (complete.hidden !== false) { throw new Error("the \"Setup complete\" line is not shown"); }

// Item 3: "Show" brings the list back and remembers the choice.
__click("inbox-check-show");
if (list.hidden !== false) { throw new Error("\"Show\" did not bring the list back"); }
if (globalThis.__store["aja.inbox.checklistFolded"] !== "0") {
  throw new Error("the fold was not remembered: " + globalThis.__store["aja.inbox.checklistFolded"]);
}
// "Hide" folds it away again and remembers that too.
__click("inbox-check-hide");
if (list.hidden !== true) { throw new Error("\"Hide\" did not fold the list away"); }
if (globalThis.__store["aja.inbox.checklistFolded"] !== "1") {
  throw new Error("the fold was not remembered: " + globalThis.__store["aja.inbox.checklistFolded"]);
}
`)
}

// TestChecklistFoldIsReadOnLoad: the fold of the completed checklist is
// read when the page loads: the list is where the person left it.
func TestChecklistFoldIsReadOnLoad(t *testing.T) {
	t.Parallel()
	// The person unfolded the list before: it is unfolded on load.
	runNode(t, homeDom+`
globalThis.__store["aja.inbox.checklistFolded"] = "0";
`+harnessInboxJS+`
__domReady();
await wait();
const list = document.getElementById("inbox-checklist");
if (list.hidden !== false) { throw new Error("the remembered fold was not read: the list is hidden"); }
`)
	// The person folded the list before: it is folded on load.
	runNode(t, homeDom+`
globalThis.__store["aja.inbox.checklistFolded"] = "1";
`+harnessInboxJS+`
__domReady();
await wait();
const list = document.getElementById("inbox-checklist");
if (list.hidden !== true) { throw new Error("the remembered fold was not read: the list is shown"); }
`)
}

// TestInboxPhoneSideColumn: on a phone the checklist is one line, and
// it is not there at all once all 5 are done.
func TestInboxPhoneSideColumn(t *testing.T) {
	t.Parallel()
	runNode(t, homeDom+harnessInboxJS+`
// The window is a phone's width.
globalThis.__media["(max-width: 699px)"].matches = true;

__domReady();
await wait();

const card = document.getElementById("inbox-check-card");
const list = document.getElementById("inbox-checklist");
const line = document.getElementById("inbox-check-summary");
if (!line) { throw new Error("the phone line is missing"); }
if (line.textContent !== "Getting started: 5 of 5 done \u203a") {
  throw new Error("the phone line reads: " + line.textContent);
}
// All 5 are done: a phone shows nothing of the checklist.
if (card.hidden !== true) { throw new Error("the completed checklist is shown on a phone"); }

// One item is not done: the phone shows the one line, and the list is
// hidden until it is expanded.
globalThis.__catalog = { hosts: [], clusters: [] };
globalThis.__prefs = { ntfy: null };
const timers = globalThis.__intervals.filter((i) => i.ms === 3000);
timers[0].fn();
await wait();
if (card.hidden !== false) { throw new Error("the checklist is not shown on a phone"); }
if (line.textContent !== "Getting started: 3 of 5 done \u203a") {
  throw new Error("the phone line reads: " + line.textContent);
}
if (list.hidden !== true) { throw new Error("the list is not collapsed on a phone"); }
__click("inbox-check-summary");
if (list.hidden !== false) { throw new Error("the phone line did not expand the list"); }
`)
}

// TestInboxEnrollmentCardForTheOwner: the real inbox.js in node. An owner
// sees the card of the agent that asked to join in "Needs you", with the
// name, the description, the age and the link to the approval; the badge
// counts it.
func TestInboxEnrollmentCardForTheOwner(t *testing.T) {
	t.Parallel()
	runNode(t, enrolCardDom+enrolCardPage+harnessInboxJS+`
__domReady();
await wait();

const needs = document.getElementById("needs-list");
if (needs.children.length !== 1) {
  throw new Error("the enrollment card is not in Needs you (" + needs.children.length + " cards)");
}
const card = needs.children[0];
if (card.textContent.indexOf("helper") === -1) {
  throw new Error("the row does not name the agent: " + card.textContent);
}
if (card.textContent.indexOf("join as agent") === -1) {
  throw new Error("the row does not say that the agent wants to join: " + card.textContent);
}
if (card.textContent.indexOf("a helper agent") === -1) {
  throw new Error("the card does not show the description: " + card.textContent);
}
const links = card.querySelectorAll("a");
if (links.length !== 1) {
  throw new Error("the card has " + links.length + " links, want 1 (Review)");
}
if (links[0].textContent !== "Review") {
  throw new Error("the link reads: " + links[0].textContent);
}
if (links[0].href !== "/agents#waiting") {
  throw new Error("the Review link goes to " + links[0].href);
}
// The badges count the card.
if (__counts["needs"] !== 1) {
  throw new Error("the Needs you badge counts " + __counts["needs"] + ", want 1");
}
if (!(__attention >= 1)) {
  throw new Error("the page did not refresh the menu counts: " + __attention);
}
// The page does not say that nothing needs you.
const empty = document.getElementById("needs-empty");
if (empty.hidden !== true) {
  throw new Error("the page says that nothing needs you");
}
`)
}

// TestInboxEnrollmentCardForAMember: the real inbox.js in node. A member is
// not an admin: the endpoint answers 403, which means "show nothing". The
// page shows no card, no error and no toast.
func TestInboxEnrollmentCardForAMember(t *testing.T) {
	t.Parallel()
	runNode(t, enrolCardDom+enrolCardPage+harnessInboxJS+`
globalThis.__enrollmentsStatus = 403;
__domReady();
await wait();

const needs = document.getElementById("needs-list");
if (needs.children.length !== 0) {
  throw new Error("the member sees " + needs.children.length + " cards, want none");
}
const err = document.getElementById("inbox-error");
if (!err.hidden || err.textContent !== "") {
  throw new Error("the 403 showed an error: " + err.textContent);
}
if (__toasts.length !== 0) {
  throw new Error("the 403 showed a toast: " + JSON.stringify(__toasts));
}
if (__counts["needs"] !== 0) {
  throw new Error("the Needs you badge counts " + __counts["needs"] + ", want 0");
}
if (!(__attention >= 1)) {
  throw new Error("the page did not refresh the menu counts: " + __attention);
}
`)
}

// TestInboxEnrollmentCardForAnAdmin: the real inbox.js in node. An admin
// may see the enrollments but not approve them, so the card waits on an
// owner: it is in "Waiting on others", not in "Needs you".
func TestInboxEnrollmentCardForAnAdmin(t *testing.T) {
	t.Parallel()
	runNode(t, enrolCardDom+enrolCardPage+harnessInboxJS+`
globalThis.__enrollments[0].can_approve = false;
__domReady();
await wait();

const needs = document.getElementById("needs-list");
if (needs.children.length !== 0) {
  throw new Error("the admin sees " + needs.children.length + " cards in Needs you, want none");
}
const waiting = document.getElementById("waiting-list");
if (waiting.children.length !== 1) {
  throw new Error("the card is not in Waiting on others (" + waiting.children.length + " cards)");
}
if (waiting.children[0].textContent.indexOf("join as agent") === -1) {
  throw new Error("the row does not say that the agent wants to join: " + waiting.children[0].textContent);
}
if (__counts["needs"] !== 0) {
  throw new Error("the Needs you badge counts " + __counts["needs"] + ", want 0");
}
if (__counts["waiting"] !== 1) {
  throw new Error("the Waiting badge counts " + __counts["waiting"] + ", want 1");
}
`)
}

// TestInboxSendsTheTeamsAgentsPathToTheAgentsPage: an older Review link of an
// enrollment card points at /teams/agents. That path is not a page of its
// own (the catch-all serves the Inbox there), so the Inbox passes it on to
// the Waiting to join tab of the Agents page, where the agent that asked to
// join waits to be approved.
func TestInboxSendsTheTeamsAgentsPathToTheAgentsPage(t *testing.T) {
	t.Parallel()
	runNode(t, enrolCardDom+enrolCardPage+`
globalThis.window.location.pathname = "/teams/agents";
`+harnessInboxJS+`
if (globalThis.__replaced !== "/agents#waiting") {
  throw new Error("the page did not send /teams/agents to the Waiting to join tab: " + globalThis.__replaced);
}
`)
}

// TestEnrollmentsListSaysWhoMayApprove: the list of the pending
// enrollments says who may approve it: an owner may, an admin
// may not, and a member may not see the list at all (403).
func TestEnrollmentsListSaysWhoMayApprove(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, rolesPolicyText, "")
	h := e.env.srv.Routes()

	code, out := enrollPost(t, h, "10.20.0.1", enrollBody("helper", "enrolling-token"))
	if code != 202 {
		t.Fatalf("enroll: %d %v", code, out)
	}

	// The owner may approve the enrollment: the list says so.
	code, out, body := enrollSessionReq(t, h, e.cookie(t, h, "gracie"), "GET", "/api/agents/enrollments", nil)
	if code != 200 {
		t.Fatalf("list (owner): %d %v", code, out)
	}
	list := enrolCardEnrollmentList(t, body)
	if len(list) != 1 {
		t.Fatalf("list (owner): %d entries, want 1", len(list))
	}
	if list[0]["can_approve"] != true {
		t.Errorf("list (owner): can_approve = %v, want true", list[0]["can_approve"])
	}

	// An admin may see the list but not approve the enrollment.
	code, out, body = enrollSessionReq(t, h, e.cookie(t, h, "alice"), "GET", "/api/agents/enrollments", nil)
	if code != 200 {
		t.Fatalf("list (admin): %d %v", code, out)
	}
	list = enrolCardEnrollmentList(t, body)
	if len(list) != 1 {
		t.Fatalf("list (admin): %d entries, want 1", len(list))
	}
	if list[0]["can_approve"] != false {
		t.Errorf("list (admin): can_approve = %v, want false", list[0]["can_approve"])
	}

	// A member may not see the list at all.
	code, out, _ = enrollSessionReq(t, h, e.cookie(t, h, "bob"), "GET", "/api/agents/enrollments", nil)
	if code != 403 || out["error"] != "not_an_admin" {
		t.Errorf("list (member): %d %v, want 403 not_an_admin", code, out)
	}
}

// TestEnrollmentsListHasOnlyThePendingOnes: the list carries the pending
// enrollments only, so an approved, a denied and an expired enrollment
// show no card in the Inbox.
func TestEnrollmentsListHasOnlyThePendingOnes(t *testing.T) {
	t.Parallel()
	env := setupServer(t)
	h := env.srv.Routes()
	owner, ownerCookie := enrollOwner(t, env, h, "cred-owner_-")

	// The clock is injected: an enrollment waits 24 hours for a decision.
	now := time.Now().Truncate(time.Second)
	env.srv.SetNow(func() time.Time { return now })
	t.Cleanup(func() { env.srv.SetNow(time.Now) })

	// A pending enrollment is in the list.
	code, out := enrollPost(t, h, "10.21.0.1", enrollBody("helper", "enrolling-token"))
	if code != 202 {
		t.Fatalf("enroll: %d %v", code, out)
	}
	pendingID, _ := out["id"].(string)
	code, out, body := enrollSessionReq(t, h, ownerCookie, "GET", "/api/agents/enrollments", nil)
	if code != 200 {
		t.Fatalf("list: %d %v", code, out)
	}
	if list := enrolCardEnrollmentList(t, body); len(list) != 1 {
		t.Fatalf("list: %d entries, want 1", len(list))
	}

	// An approved enrollment is not in the list any more.
	code, out = enrollPost(t, h, "10.22.0.1", enrollBody("helper2", "enrolling-token-2"))
	if code != 202 {
		t.Fatalf("enroll: %d %v", code, out)
	}
	approvedID, _ := out["id"].(string)
	doc := enrollDocument(t, h, ownerCookie, approvedID)
	assertion := signDoc(t, owner, doc)
	code, out, _ = enrollSessionReq(t, h, ownerCookie, "POST", "/api/agents/enrollments/"+approvedID+"/approve", assertion)
	if code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}

	// A denied enrollment is not in the list any more.
	code, out = enrollPost(t, h, "10.23.0.1", enrollBody("helper3", "enrolling-token-3"))
	if code != 202 {
		t.Fatalf("enroll: %d %v", code, out)
	}
	deniedID, _ := out["id"].(string)
	code, out, _ = enrollSessionReq(t, h, ownerCookie, "POST", "/api/agents/enrollments/"+deniedID+"/deny", nil)
	if code != 200 {
		t.Fatalf("deny: %d %v", code, out)
	}

	// Only the pending one is left.
	code, out, body = enrollSessionReq(t, h, ownerCookie, "GET", "/api/agents/enrollments", nil)
	if code != 200 {
		t.Fatalf("list: %d %v", code, out)
	}
	list := enrolCardEnrollmentList(t, body)
	if len(list) != 1 {
		t.Fatalf("list: %d entries, want 1 (the pending one)", len(list))
	}
	if list[0]["id"] != pendingID {
		t.Errorf("list: the entry is %v, want the pending enrollment %q", list[0]["id"], pendingID)
	}

	// An expired enrollment is not in the list either: the enrollment
	// waits 24 hours, and after that it is expired.
	code, out = enrollPost(t, h, "10.24.0.1", enrollBody("helper4", "enrolling-token-4"))
	if code != 202 {
		t.Fatalf("enroll: %d %v", code, out)
	}
	now = now.Add(24 * time.Hour)
	// The session of the first sign-in has expired with the clock.
	ownerCookie = signinSoftPasskeyHTTP(t, env, h, owner)
	code, out, body = enrollSessionReq(t, h, ownerCookie, "GET", "/api/agents/enrollments", nil)
	if code != 200 {
		t.Fatalf("list after the expiry: %d %v", code, out)
	}
	if list := enrolCardEnrollmentList(t, body); len(list) != 0 {
		t.Errorf("list after the expiry: %d entries, want none", len(list))
	}
}

// enrolCardEnrollmentList decodes the answer of the enrollments endpoint.
func enrolCardEnrollmentList(t *testing.T, body []byte) []map[string]any {
	t.Helper()
	var list []map[string]any
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("the enrollments list is not a JSON array: %v (%s)", err, body)
	}
	return list
}
