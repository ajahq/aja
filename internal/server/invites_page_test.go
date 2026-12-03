package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// peopleInvitePage runs the real people.js on the People-tab harness
// (homeDom + homePeopleExtra) with POST /api/invites answering as the test's
// __inviteReply says (an HTTP status and a body), then the given script.
func peopleInvitePage(t *testing.T, script string) {
	t.Helper()
	runNode(t, homeDom+homePeopleExtra+`
globalThis.__canInvite = "1";
globalThis.__posts = [];
globalThis.__inviteReply = { status: 200, body: { url: "https://aja.example/join/abc", expires_at: 1700000000 } };
{
  const realFetch = globalThis.fetch;
  globalThis.fetch = (url, opts) => {
    if (String(url) === "/api/invites" && opts && opts.method === "POST") {
      __posts.push(JSON.parse(opts.body));
      const r = __inviteReply;
      if (r.reject) { return Promise.reject(new Error("the network is down")); }
      return new Promise((resolve) => { globalThis.__finish = () => resolve({ ok: r.status < 400, status: r.status, json: () => Promise.resolve(r.body) }); });
    }
    return realFetch(url, opts);
  };
}
`+harnessPeopleJS+`
__domReady();
await wait();
const btn = document.getElementById("invite-btn");
const name = document.getElementById("invite-name");
async function sendInvite(who) {
  name.value = who;
  __click("invite-btn");
  if (!btn.disabled) { throw new Error("the Invite button is not disabled while the POST is in flight"); }
  __finish();
  await wait();
}
`+script)
}

// TestInviteButtonReenabledAfterEveryResponse: the Invite button is disabled
// while the POST is in flight and enabled again after a success, a refusal
// and a network failure, so a second person can be invited without a reload.
func TestInviteButtonReenabledAfterEveryResponse(t *testing.T) {
	t.Parallel()
	peopleInvitePage(t, `
await sendInvite("sam");
if (btn.disabled) { throw new Error("still disabled after a successful invite"); }
if (__posts[0].person !== "sam") { throw new Error("posted " + JSON.stringify(__posts)); }
if (document.getElementById("invite-link").value !== "https://aja.example/join/abc") { throw new Error("no link shown"); }

__inviteReply = { status: 409, body: { error: "person_has_passkeys" } };
await sendInvite("alice");
if (btn.disabled) { throw new Error("still disabled after a refused invite"); }
if (document.getElementById("invite-msg").textContent.indexOf("alice") === -1) { throw new Error("no refusal shown"); }

__inviteReply = { reject: true };
name.value = "bob";
__click("invite-btn");
await wait();
if (btn.disabled) { throw new Error("still disabled after a network failure"); }
if (document.getElementById("invite-msg").textContent.indexOf("Could not create the invite") !== 0) { throw new Error("no failure shown"); }
`)
}

// TestInviteFormSendsTheChosenLifetime: the "Link works for" choice is sent
// as ttl_hours, the choices above the server's cap (the
// X-Aja-Invite-Max-Hours header) are switched off, and a pending invite
// shows its expiry.
func TestInviteFormSendsTheChosenLifetime(t *testing.T) {
	t.Parallel()
	runNode(t, homeDom+homePeopleExtra+`
globalThis.__canInvite = "1";
{
  const sel = mkEl("select");
  sel.value = "24";
  sel.options = ["1", "24", "72", "168"].map((v) => { const o = mkEl("option"); o.value = v; o.disabled = false; o.selected = v === "24"; return o; });
  globalThis.__els["invite-ttl"] = sel;
}
globalThis.__posts = [];
{
  const prev = globalThis.fetch;
  globalThis.fetch = (url, opts) => {
    if (String(url) === "/api/invites" && opts && opts.method === "POST") {
      __posts.push(JSON.parse(opts.body));
      return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ url: "https://aja.example/invite?token=x", expires_at: 1700000000 }) });
    }
    if (String(url) === "/api/invites") {
      return Promise.resolve({
        ok: true, status: 200,
        headers: { get: (k) => (k === "X-Aja-Can-Invite" ? "1" : k === "X-Aja-Invite-Max-Hours" ? "72" : null) },
        json: () => Promise.resolve([{ name: "sam", created_at: 1699990000, expires_at: 1700003600 }]),
      });
    }
    return prev(url, opts);
  };
}
`+harnessPeopleJS+`
__domReady();
await wait();
const sel = __els["invite-ttl"];
const flags = sel.options.map((o) => o.disabled);
if (JSON.stringify(flags) !== "[false,false,false,true]") { throw new Error("choices over the cap not switched off: " + JSON.stringify(flags)); }
const meta = __els["invites-list"].children[0].children[0].children[1].textContent;
if (meta.indexOf("expires") === -1) { throw new Error("the pending invite shows no expiry: " + meta); }
sel.value = "72";
document.getElementById("invite-name").value = "alice";
__click("invite-btn");
await wait();
if (__posts.length !== 1 || __posts[0].person !== "alice" || __posts[0].ttl_hours !== 72) { throw new Error("posted " + JSON.stringify(__posts)); }
`)
}

// TestInviteRefusalAnswersWithTheMessage: the server answers a refused
// invite with the error code and the sentence (the People tab shows the
// same words).
func TestInviteRefusalAnswersWithTheMessage(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, rolesPolicyText, "")
	h := e.env.srv.Routes()

	// bob is a member: he cannot invite.
	body, _ := json.Marshal(map[string]any{"person": "carol"})
	req := httptest.NewRequest("POST", "/api/invites", strings.NewReader(string(body)))
	req.Header.Set("Cookie", "aja_session="+e.cookie(t, h, "bob"))
	req.Header.Set("X-Aja", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("member invite: status = %d, want 403", rec.Code)
	}
	out := map[string]any{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("member invite: the answer is not JSON: %v", err)
	}
	if out["error"] != "not_an_admin" {
		t.Errorf("member invite: error = %v, want not_an_admin", out["error"])
	}
	if out["message"] != "Only admins can send or cancel invites." {
		t.Errorf("member invite: message = %v, want the sentence", out["message"])
	}

	// Cancelling an invite is refused the same way.
	req = httptest.NewRequest("DELETE", "/api/invites/carol", nil)
	req.Header.Set("Cookie", "aja_session="+e.cookie(t, h, "bob"))
	req.Header.Set("X-Aja", "1")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("member cancels an invite: status = %d, want 403", rec.Code)
	}
	out = map[string]any{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("member cancels an invite: the answer is not JSON: %v", err)
	}
	if out["error"] != "not_an_admin" {
		t.Errorf("member cancels an invite: error = %v, want not_an_admin", out["error"])
	}
	if out["message"] != "Only admins can send or cancel invites." {
		t.Errorf("member cancels an invite: message = %v, want the sentence", out["message"])
	}
}

// TestPeopleTabSaysWhoMayInvite: the People tab shows the sentence to a
// person who is not an admin, where the invite form would be, and the
// invite form to an admin. The invite section starts hidden for everybody
// who is not an admin: a policy approver who is not an admin cannot send
// invites (the server refuses with 403 not_an_admin), so the page must not
// show a form that cannot work.
func TestPeopleTabSaysWhoMayInvite(t *testing.T) {
	t.Parallel()
	e := rolesSetup(t, rolesPolicyText, "")
	h := e.env.srv.Routes()

	// bob is a member (and not an admin): the sentence is on his page and
	// the invite section is hidden.
	_, page := rolesGetPage(t, h, "/people", e.cookie(t, h, "bob"))
	if !strings.Contains(page, "Only admins can send or cancel invites.") {
		t.Error("the People tab does not tell a person who is not an admin that only admins can invite")
	}
	if !strings.Contains(page, `<div id="invite-section" hidden>`) {
		t.Error("the People tab shows the invite section to a person who is not an admin")
	}

	// gracie is the owner: he gets the invite form, not the sentence.
	_, page = rolesGetPage(t, h, "/people", e.cookie(t, h, "gracie"))
	if strings.Contains(page, "Only admins can send or cancel invites.") {
		t.Error("the People tab tells an admin that only admins can invite")
	}
	if strings.Contains(page, `<div id="invite-section" hidden>`) {
		t.Error("the People tab hides the invite section from an admin")
	}
	if !strings.Contains(page, "Invite someone") {
		t.Error("the People tab does not show the invite form to an admin")
	}
}

// TestInviteHeaderSaysWhoMayInvite: GET /api/invites answers with the
// X-Aja-Can-Invite header: "1" for the people who may send or cancel
// invites (an admin, and the bootstrap person while the policy has no
// roles block), "0" for everybody else. It is the same check the invite
// endpoints use, so the page and the API always agree.
func TestInviteHeaderSaysWhoMayInvite(t *testing.T) {
	t.Parallel()
	// A policy with a roles block: gracie is the owner, alice an admin and
	// bob a member.
	e := rolesSetup(t, rolesPolicyText, "")
	h := e.env.srv.Routes()
	for _, tc := range []struct {
		person string
		want   string
	}{
		{"gracie", "1"},
		{"alice", "1"},
		{"bob", "0"},
	} {
		req := httptest.NewRequest("GET", "/api/invites", nil)
		req.Header.Set("Cookie", "aja_session="+e.cookie(t, h, tc.person))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("%s GET /api/invites: %d", tc.person, rec.Code)
		}
		if got := rec.Header().Get("X-Aja-Can-Invite"); got != tc.want {
			t.Errorf("%s: X-Aja-Can-Invite = %q, want %q", tc.person, got, tc.want)
		}
	}

	// A policy with no roles block: nobody is an admin, but the bootstrap
	// person may still invite.
	e2 := rolesSetup(t, rolesNoRolesPolicyText, "")
	h2 := e2.env.srv.Routes()
	for _, tc := range []struct {
		person string
		want   string
	}{
		{"gracie", "1"}, // the bootstrap person
		{"alice", "0"},
		{"bob", "0"},
	} {
		req := httptest.NewRequest("GET", "/api/invites", nil)
		req.Header.Set("Cookie", "aja_session="+e2.cookie(t, h2, tc.person))
		rec := httptest.NewRecorder()
		h2.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("%s GET /api/invites: %d", tc.person, rec.Code)
		}
		if got := rec.Header().Get("X-Aja-Can-Invite"); got != tc.want {
			t.Errorf("%s (no roles block): X-Aja-Can-Invite = %q, want %q", tc.person, got, tc.want)
		}
	}
}

// TestPeopleTabInviteSection: the real people.js in node. The invite
// section is shown to the people the server says may invite, and everybody
// else reads the sentence instead.
func TestPeopleTabInviteSection(t *testing.T) {
	t.Parallel()
	// The server says no: the invite section stays hidden and the sentence
	// shows.
	runNode(t, homeDom+homePeopleExtra+harnessPeopleJS+`
globalThis.__canInvite = "0";
__domReady();
await wait();
if (document.getElementById("invite-section").hidden !== true) {
  throw new Error("the invite section is shown to a person who may not invite");
}
if (document.getElementById("invite-note").hidden !== false) {
  throw new Error("the sentence is not shown to a person who may not invite");
}
`)
	// The server says yes (an admin, or the bootstrap person of a policy
	// with no roles block): the invite section shows and the sentence does
	// not.
	runNode(t, homeDom+homePeopleExtra+harnessPeopleJS+`
globalThis.__canInvite = "1";
__domReady();
await wait();
if (document.getElementById("invite-section").hidden !== false) {
  throw new Error("the invite section is hidden from a person who may invite");
}
if (document.getElementById("invite-note").hidden !== true) {
  throw new Error("the sentence is shown to a person who may invite");
}
`)
}

// TestInviteLoadFailure: the server does not answer. The invite form
// stays with the people it was rendered for (an admin) and the error is
// visible; a person who may not invite sees the sentence instead and no
// form. A failure to load the pending invites is never silent.
func TestInviteLoadFailure(t *testing.T) {
	t.Parallel()
	// An admin: the server rendered the invite section (not hidden) and
	// did not render the sentence (it is only for everybody else).
	runNode(t, homeDom+homePeopleExtra+`
globalThis.__els["invite-section"].hidden = false;
delete globalThis.__els["invite-note"];
globalThis.fetch = (url) => {
  const u = String(url);
  if (u === "/api/people") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve([]) });
  }
  return Promise.reject(new Error("the network is down"));
};
`+harnessPeopleJS+`
__domReady();
await wait();
const section = document.getElementById("invite-section");
if (section.hidden !== false) { throw new Error("the invite form was taken away from the admin"); }
const err = document.getElementById("invites-error");
if (err.hidden !== false) { throw new Error("the failure is not visible"); }
if (err.textContent.indexOf("Could not load the pending invites") !== 0) {
  throw new Error("the error reads: " + err.textContent);
}
`)
	// A person who may not invite: the server rendered the section hidden
	// and the sentence; the failure shows the sentence and no form.
	runNode(t, homeDom+homePeopleExtra+`
globalThis.fetch = (url) => {
  const u = String(url);
  if (u === "/api/people") {
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve([]) });
  }
  return Promise.reject(new Error("the network is down"));
};
`+harnessPeopleJS+`
__domReady();
await wait();
if (document.getElementById("invite-section").hidden !== true) {
  throw new Error("the invite section is shown to a person who may not invite");
}
if (document.getElementById("invite-note").hidden !== false) {
  throw new Error("the sentence is not shown to a person who may not invite");
}
const err = document.getElementById("invites-error");
if (err.hidden !== false) { throw new Error("the failure is not visible"); }
`)
}

// TestInviteRefusalsAreVisible: the invite message line lives outside the
// hidden link box, so a refusal (empty name, 400 bad_name) is visible, and a
// success after a failure shows the link and clears the error state.
func TestInviteRefusalsAreVisible(t *testing.T) {
	t.Parallel()
	runNode(t, homeDom+homePeopleExtra+harnessPeopleJS+`
globalThis.__canInvite = "1";
// The message sits outside the link box, as in the template.
globalThis.__els["invite-result"].hidden = true;
globalThis.__els["invite-msg"].hidden = true;
globalThis.__resp = null;
const baseFetch = globalThis.fetch;
globalThis.fetch = (url, opts) => {
  if (String(url) === "/api/invites" && opts && opts.method === "POST") {
    const r = globalThis.__resp;
    return Promise.resolve({ ok: r.status === 200, status: r.status, json: () => Promise.resolve(r.body) });
  }
  return baseFetch(url, opts);
};
__domReady();
await wait();
const msg = document.getElementById("invite-msg");
const box = document.getElementById("invite-result");
const name = document.getElementById("invite-name");
const click = () => document.getElementById("invite-btn").listeners.click[0]();

// Empty name: the message is visible.
name.value = "";
click();
if (msg.hidden !== false || msg.textContent !== "Enter a name first.") {
  throw new Error("empty name: message not visible: " + msg.hidden + " " + msg.textContent);
}
// Server 400 bad_name: the server's text is visible, link box hidden.
name.value = "Sam Jones";
globalThis.__resp = { status: 400, body: { error: "bad_name", message: "Names are lowercase." } };
click();
await wait();
if (msg.hidden !== false || msg.textContent !== "Names are lowercase." || !msg.classList.contains("error")) {
  throw new Error("bad_name: message not shown: " + msg.hidden + " " + msg.textContent);
}
if (box.hidden !== true) { throw new Error("bad_name: link box still shown"); }
// Success after a failure: link box shown, message not in error state.
name.value = "sam";
globalThis.__resp = { status: 200, body: { url: "https://x/invite/abc", expires_at: "soon" } };
click();
await wait();
if (box.hidden !== false || document.getElementById("invite-link").value !== "https://x/invite/abc") {
  throw new Error("success: link box not shown");
}
if (msg.hidden !== false || msg.classList.contains("error")) {
  throw new Error("success: message hidden or still in error state");
}
`)
}
