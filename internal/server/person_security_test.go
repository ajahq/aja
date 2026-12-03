// Tests for 0.4.6 person security: rogue passkeys (pending additions, the
// owner's list and removal), sessions (sign out everywhere, an owner ends
// them, lifetimes, a lost role), a member's one pause, what a member may
// read, re-key, the CSRF check on PUT, and the pushes.

package server_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/passkey/softkey"
	"github.com/ajahq/aja/internal/policy"
)

// psEnv is the environment (owner gracie, admin alice, member bob, who
// is on the ops team) with a ntfy endpoint: every person has a channel named
// <person>-topic.
type psEnv struct {
	*agentAdminEnv
	te *testEnv

	mu    sync.Mutex
	notes []string // "<topic>|<title>|<body>"
}

func (e *psEnv) noteCount(topic, title string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, s := range e.notes {
		p := strings.SplitN(s, "|", 3)
		if p[0] == topic && p[1] == title {
			n++
		}
	}
	return n
}

// waitNote waits for a push with the title on the person's channel.
func (e *psEnv) waitNote(t *testing.T, person, title string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for e.noteCount("/"+person+"-topic", title) == 0 {
		if time.Now().After(deadline) {
			e.mu.Lock()
			defer e.mu.Unlock()
			t.Fatalf("no %q push for %s; got %v", title, person, e.notes)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func setupPS(t *testing.T, policyText string) *psEnv {
	t.Helper()
	e := &psEnv{}
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		e.mu.Lock()
		e.notes = append(e.notes, r.URL.Path+"|"+r.Header.Get("Title")+"|"+string(b))
		e.mu.Unlock()
		w.WriteHeader(200)
	}))
	t.Cleanup(ntfy.Close)
	e.agentAdminEnv = setupAgentAdminServerWith(t, func(cfg map[string]any) {
		cfg["ntfy"] = map[string]any{"allowed_hosts": []string{ntfyHostOf(t, ntfy.URL)}}
		if policyText != "" {
			if err := os.WriteFile(cfg["policy_file"].(string), []byte(policyText), 0600); err != nil {
				t.Fatal(err)
			}
		}
	})
	e.te = &testEnv{srv: e.srv, regToken: e.srv.RegistrationToken()}
	for _, p := range []string{"gracie", "alice", "bob"} {
		e.srv.SetNotifyPrefForTest(p, ntfy.URL, p+"-topic", "")
	}
	return e
}

// newKey makes a passkey that is not registered yet.
func newKey(t *testing.T, label string) *softPasskey {
	t.Helper()
	spki, priv, err := softkey.NewEd25519()
	if err != nil {
		t.Fatal(err)
	}
	return &softPasskey{spki: spki, credID: canonID(label), priv: priv}
}

// addKey asks for another passkey for the cookie's person.
func (e *psEnv) addKey(t *testing.T, cookie, name string, k *softPasskey) (int, map[string]any) {
	t.Helper()
	code, out, _ := enrollSessionReq(t, e.h, cookie, "POST", "/api/passkeys", withAtt(map[string]any{"name": name}, attest(t, e.h, "add", cookie, k.priv, k.credID)))
	return code, out
}

// signedPost fetches the document at docPath and posts its assertion to path.
func (e *psEnv) signedPost(t *testing.T, cookie string, reg *softPasskey, docPath, path string, extra map[string]any) (int, map[string]any) {
	t.Helper()
	code, _, doc := enrollSessionReq(t, e.h, cookie, "GET", docPath, nil)
	if code != 200 {
		t.Fatalf("GET %s = %d %s", docPath, code, doc)
	}
	body := signDoc(t, reg, doc)
	for k, v := range extra {
		body[k] = v
	}
	code, out, _ := enrollSessionReq(t, e.h, cookie, "POST", path, body)
	return code, out
}

func (e *psEnv) signInCode(t *testing.T, reg *softPasskey) int {
	t.Helper()
	code, _, _ := finishSignin(t, e.h, reg, beginSignin(t, e.h))
	return code
}

func (e *psEnv) me(t *testing.T, cookie string) int {
	t.Helper()
	code, _ := meGet(t, e.h, cookie)
	return code
}

func (e *psEnv) auditNamed(t *testing.T, names ...string) []map[string]any {
	t.Helper()
	return pauseAuditEvents(t, e.auditFile, names...)
}

func pendingOf(t *testing.T, e *psEnv, cookie string) []map[string]any {
	t.Helper()
	code, _, raw := enrollSessionReq(t, e.h, cookie, "GET", "/api/passkey-additions", nil)
	if code != 200 {
		t.Fatalf("GET /api/passkey-additions = %d %s", code, raw)
	}
	var out []map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// H1: a passkey added to a person who has one waits for an owner; the owner
// sees every passkey and can remove the rogue one.
func TestPersonRoguePasskeyNeedsAnOwnerAndAnOwnerCanRemoveIt(t *testing.T) {
	e := setupPS(t, "")
	rogue := newKey(t, "rogue-iphone")

	code, out := e.addKey(t, e.memberCookie, "iPhone", rogue)
	if code != 200 || out["state"] != "pending" || out["needs"] != "owner" {
		t.Fatalf("add = %d %v, want pending, needs owner", code, out)
	}
	// It is not a credential yet: no sign-in with it, and bob lists one key.
	if c := e.signInCode(t, rogue); c != 403 {
		t.Fatalf("sign-in with a pending passkey = %d, want 403", c)
	}
	// A second request while one waits is refused: nothing piles up.
	if code, out := e.addKey(t, e.memberCookie, "iPhone2", newKey(t, "rogue-second")); code != 409 {
		t.Fatalf("second pending addition = %d %v, want 409", code, out)
	}

	// Bob and the owner see it; the admin (not an owner) does not.
	if got := pendingOf(t, e, e.memberCookie); len(got) != 1 || got[0]["can_approve"] != false || got[0]["can_cancel"] != true {
		t.Fatalf("bob's pending = %v", got)
	}
	got := pendingOf(t, e, e.ownerCookie)
	if len(got) != 1 || got[0]["can_approve"] != true || got[0]["person"] != "bob" {
		t.Fatalf("owner's pending = %v", got)
	}
	if got := pendingOf(t, e, e.adminCookie); len(got) != 0 {
		t.Fatalf("admin's pending = %v, want none", got)
	}
	id := got[0]["id"].(string)

	// Bob cannot approve his own; an admin who is not an owner cannot either.
	if code, _, _ := enrollSessionReq(t, e.h, e.memberCookie, "GET", "/api/passkey-additions/"+id+"/decision-document", nil); code != 403 {
		t.Fatalf("bob's approval document = %d, want 403", code)
	}
	if code, _, _ := enrollSessionReq(t, e.h, e.adminCookie, "GET", "/api/passkey-additions/"+id+"/decision-document", nil); code != 403 {
		t.Fatalf("admin's approval document = %d, want 403", code)
	}
	// A signature over another document does not approve it.
	bad := signDoc(t, e.owner, []byte(`{"action":"passkey_add"}`))
	if code, out, _ := enrollSessionReq(t, e.h, e.ownerCookie, "POST", "/api/passkey-additions/"+id+"/approve", bad); code != 403 || out["error"] != "passkey" {
		t.Fatalf("approve with a wrong document = %d %v", code, out)
	}
	if got := pendingOf(t, e, e.ownerCookie); len(got) != 1 {
		t.Fatal("a refused approval applied the passkey")
	}

	// The owner approves with a passkey.
	if code, out := e.signedPost(t, e.ownerCookie, e.owner, "/api/passkey-additions/"+id+"/decision-document", "/api/passkey-additions/"+id+"/approve", nil); code != 200 {
		t.Fatalf("approve = %d %v", code, out)
	}
	if c := e.signInCode(t, rogue); c != 200 {
		t.Fatalf("sign-in with the approved passkey = %d, want 200", c)
	}

	// The owner lists every passkey of bob and removes the rogue one.
	code, _, raw := enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/people/bob/passkeys", nil)
	var keys []map[string]any
	_ = json.Unmarshal(raw, &keys)
	if code != 200 || len(keys) != 2 {
		t.Fatalf("owner lists bob's passkeys = %d %s", code, raw)
	}
	for _, k := range keys {
		for _, f := range []string{"name", "created_at", "last_used_at", "credential_prefix", "credential_id"} {
			if _, ok := k[f]; !ok {
				t.Fatalf("passkey entry lacks %s: %v", f, k)
			}
		}
	}
	// Not for an admin or the member.
	for _, c := range []string{e.adminCookie, e.memberCookie} {
		if code, _, _ := enrollSessionReq(t, e.h, c, "GET", "/api/people/bob/passkeys", nil); code != 403 {
			t.Fatalf("passkey list for a non-owner = %d, want 403", code)
		}
	}
	base := "/api/people/bob/passkeys/" + rogue.credID
	if code, _, _ := enrollSessionReq(t, e.h, e.adminCookie, "POST", base+"/remove", map[string]any{}); code != 403 {
		t.Fatalf("admin removes a passkey = %d, want 403", code)
	}
	// An unsigned or wrongly signed removal does nothing.
	if code, out, _ := enrollSessionReq(t, e.h, e.ownerCookie, "POST", base+"/remove", map[string]any{}); code != 403 {
		t.Fatalf("unsigned removal = %d %v", code, out)
	}
	if code, out := e.signedPost(t, e.ownerCookie, e.owner, base+"/decision-document", base+"/remove", nil); code != 200 {
		t.Fatalf("owner removes the rogue passkey = %d %v", code, out)
	}
	if c := e.signInCode(t, rogue); c != 403 {
		t.Fatalf("sign-in with a removed passkey = %d, want 403", c)
	}
	// Removing a passkey of bob ended his sessions.
	if c := e.me(t, e.memberCookie); c != 401 {
		t.Fatalf("bob's session after a passkey of his was removed = %d, want 401", c)
	}
	// His last passkey is not removed this way (re-key does that); an owner
	// does not remove their own here either.
	base = "/api/people/bob/passkeys/" + e.member.credID
	if code, _, _ := enrollSessionReq(t, e.h, e.ownerCookie, "GET", base+"/decision-document", nil); code != 409 {
		t.Fatalf("document for the last passkey = %d, want 409", code)
	}
	if code, _, _ := enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/people/gracie/passkeys/"+e.owner.credID+"/decision-document", nil); code != 409 {
		t.Fatalf("document for the owner's own passkey = %d, want 409", code)
	}
	// Audit and pushes.
	if evs := e.auditNamed(t, "passkey_removed"); len(evs) != 1 || evs[0]["person"] != "bob" || !strings.Contains(evs[0]["reason"].(string), "gracie") {
		t.Fatalf("passkey_removed audit = %v", evs)
	}
	if len(e.auditNamed(t, "passkey_addition_requested")) != 1 || len(e.auditNamed(t, "passkey_added")) != 1 {
		t.Fatal("the request and the addition are not audited")
	}
	for _, p := range []string{"bob", "gracie"} {
		e.waitNote(t, p, "aja: passkey addition requested")
		e.waitNote(t, p, "aja: passkey added")
		e.waitNote(t, p, "aja: passkey removed")
	}
}

func TestPersonPendingAdditionCancelledByThePersonOrAnOwner(t *testing.T) {
	e := setupPS(t, "")
	code, _ := e.addKey(t, e.memberCookie, "one", newKey(t, "pend-one"))
	if code != 200 {
		t.Fatal("add failed")
	}
	id := pendingOf(t, e, e.memberCookie)[0]["id"].(string)
	// Somebody else cannot cancel it.
	if code, _, _ := enrollSessionReq(t, e.h, e.adminCookie, "DELETE", "/api/passkey-additions/"+id, nil); code != 404 {
		t.Fatalf("admin cancels = %d, want 404", code)
	}
	if code, _, _ := enrollSessionReq(t, e.h, e.memberCookie, "DELETE", "/api/passkey-additions/"+id, nil); code != 200 {
		t.Fatalf("person cancels = %d", code)
	}
	// R1: after a cancel nothing new is accepted for that person for 24 hours.
	if code, out := e.addKey(t, e.memberCookie, "two", newKey(t, "pend-two")); code != 409 || out["error"] != "addition_cooldown" {
		t.Fatalf("add after a cancel = %d %v, want 409 addition_cooldown", code, out)
	}
	if code, _, _ := enrollSessionReq(t, e.h, e.memberCookie, "GET", "/api/passkeys/add-allowed", nil); code != 409 {
		t.Fatalf("add-allowed after a cancel = %d, want 409", code)
	}
	// Another person is not held up; the owner cancels theirs.
	if code, out := e.addKey(t, e.adminCookie, "two", newKey(t, "pend-two")); code != 200 {
		t.Fatalf("admin add = %d %v", code, out)
	}
	id = pendingOf(t, e, e.adminCookie)[0]["id"].(string)
	if code, _, _ := enrollSessionReq(t, e.h, e.ownerCookie, "DELETE", "/api/passkey-additions/"+id, nil); code != 200 {
		t.Fatalf("owner cancels = %d", code)
	}
	if got := pendingOf(t, e, e.ownerCookie); len(got) != 0 {
		t.Fatalf("pending after cancels = %v", got)
	}
	if n := len(e.auditNamed(t, "passkey_addition_cancelled")); n != 2 {
		t.Fatalf("cancel audit events = %d, want 2", n)
	}
}

// The only owner has nobody to approve: the addition applies after 24 hours
// unless cancelled, and is on show meanwhile. A member's never applies by
// itself.
func TestPersonSoleOwnerAdditionAppliesAfter24Hours(t *testing.T) {
	e := setupPS(t, "")
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	e.srv.SetNow(func() time.Time { return time.Unix(0, clock.Load()) })
	advance := func(d time.Duration) { clock.Add(int64(d)) }

	k := newKey(t, "solo-owner-key")
	code, out := e.addKey(t, e.ownerCookie, "spare", k)
	if code != 200 || out["state"] != "pending" || out["needs"] != "24_hours" || out["apply_at"] == nil {
		t.Fatalf("owner add = %d %v", code, out)
	}
	id := out["id"].(string)
	// The owner cannot approve their own; nobody else is an owner.
	if code, _, _ := enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/passkey-additions/"+id+"/decision-document", nil); code != 403 {
		t.Fatalf("owner approves their own = %d, want 403", code)
	}
	got := pendingOf(t, e, e.ownerCookie)
	if len(got) != 1 || got[0]["apply_at"] == float64(0) {
		t.Fatalf("pending shown to the owner = %v", got)
	}
	// The member also asks; his never applies by itself.
	mk := newKey(t, "member-key-wait")
	if code, _ := e.addKey(t, e.memberCookie, "waits", mk); code != 200 {
		t.Fatal("member add failed")
	}

	advance(23*time.Hour + 59*time.Minute)
	e.srv.SweepPasskeyAdditionsForTest()
	if c := e.signInCode(t, k); c != 403 {
		t.Fatalf("sign-in before 24 hours = %d, want 403", c)
	}
	advance(2 * time.Minute)
	e.srv.SweepPasskeyAdditionsForTest()
	if c := e.signInCode(t, k); c != 200 {
		t.Fatalf("sign-in after 24 hours = %d, want 200", c)
	}
	if c := e.signInCode(t, mk); c != 403 {
		t.Fatalf("a member's addition applied by itself: %d", c)
	}
	evs := e.auditNamed(t, "passkey_added")
	if len(evs) != 1 || !strings.Contains(evs[0]["reason"].(string), "24 hours") {
		t.Fatalf("passkey_added audit = %v", evs)
	}
	e.waitNote(t, "gracie", "aja: passkey added")

	// A cancelled one never applies.
	k2 := newKey(t, "solo-owner-two")
	fresh := signinSoftPasskeyHTTP(t, e.te, e.h, k) // the first session is over 8 hours old
	_, out = e.addKey(t, fresh, "spare2", k2)
	if code, _, _ := enrollSessionReq(t, e.h, fresh, "DELETE", "/api/passkey-additions/"+out["id"].(string), nil); code != 200 {
		t.Fatal("cancel failed")
	}
	advance(25 * time.Hour)
	e.srv.SweepPasskeyAdditionsForTest()
	if c := e.signInCode(t, k2); c != 403 {
		t.Fatalf("a cancelled addition applied: %d", c)
	}
}

// H2: sign out everywhere, an owner ends a person's sessions.
func TestPersonSignOutEverywhereAndOwnerEndsSessions(t *testing.T) {
	e := setupPS(t, "")
	second := signinSoftPasskeyHTTP(t, e.te, e.h, e.member)
	if code, _, _ := enrollSessionReq(t, e.h, e.memberCookie, "POST", "/api/me/signout-all", nil); code != 200 {
		t.Fatalf("signout-all = %d", code)
	}
	if e.me(t, e.memberCookie) != 401 || e.me(t, second) != 401 {
		t.Fatal("a session survived sign out everywhere")
	}
	if e.me(t, e.ownerCookie) != 200 {
		t.Fatal("sign out everywhere ended another person's session")
	}

	// An owner ends the sessions of another person; nobody else may.
	bob := signinSoftPasskeyHTTP(t, e.te, e.h, e.member)
	for name, c := range map[string]string{"admin": e.adminCookie, "member": bob} {
		if code, _, _ := enrollSessionReq(t, e.h, c, "GET", "/api/people/bob/signout/decision-document", nil); code != 403 {
			t.Fatalf("%s's end-sessions document = %d, want 403", name, code)
		}
		if code, _, _ := enrollSessionReq(t, e.h, c, "POST", "/api/people/bob/signout", signDoc(t, e.admin, []byte(`{}`))); code != 403 {
			t.Fatalf("%s ends a person's sessions = %d, want 403", name, code)
		}
	}
	// N5: an owner's session alone does not end anything; the passkey does.
	if code, _, _ := enrollSessionReq(t, e.h, e.ownerCookie, "POST", "/api/people/bob/signout", map[string]any{}); code != 403 {
		t.Fatalf("unsigned end-sessions = %d, want 403", code)
	}
	if code, _, _ := enrollSessionReq(t, e.h, e.ownerCookie, "POST", "/api/people/bob/signout", signDoc(t, e.owner, []byte(`{"action":"end_sessions","person":"alice"}`))); code != 403 {
		t.Fatalf("end-sessions signed for another person = %d, want 403", code)
	}
	if e.me(t, bob) != 200 {
		t.Fatal("a refused sign-out ended the session")
	}
	code, out := e.signedPost(t, e.ownerCookie, e.owner, "/api/people/bob/signout/decision-document", "/api/people/bob/signout", nil)
	if code != 200 || out["ended"] != float64(1) {
		t.Fatalf("owner ends bob's sessions = %d %v", code, out)
	}
	if e.me(t, bob) != 401 {
		t.Fatal("the session survived the owner ending it")
	}
	if len(e.auditNamed(t, "sessions_ended")) != 2 {
		t.Fatal("sessions_ended not audited twice")
	}
}

// Sessions last 8 hours and end after an hour with no request a person made
// (a page load or a non-GET). A timer-driven GET never keeps one alive.
func TestPersonSessionLifetimes(t *testing.T) {
	e := setupPS(t, "")
	base := time.Now()
	var off atomic.Int64
	e.srv.SetNow(func() time.Time { return base.Add(time.Duration(off.Load())) })
	advance := func(d time.Duration) { off.Add(int64(d)) }
	// get makes a GET; nav says it is a page load.
	get := func(cookie string, nav bool) int {
		req := httptest.NewRequest("GET", "/api/me", nil)
		req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
		if nav {
			req.Header.Set("Sec-Fetch-Mode", "navigate")
		}
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		return rec.Code
	}

	cookie := signinSoftPasskeyHTTP(t, e.te, e.h, e.member)
	advance(59 * time.Minute)
	if get(cookie, true) != 200 {
		t.Fatal("session ended before an hour idle")
	}
	advance(59 * time.Minute) // 59 minutes after the last page load: alive
	if get(cookie, true) != 200 {
		t.Fatal("a page load did not restart the idle clock")
	}
	advance(61 * time.Minute)
	if get(cookie, true) != 401 {
		t.Fatal("session survived an hour idle")
	}

	// A session that only polls for 61 minutes is signed out.
	cookie = signinSoftPasskeyHTTP(t, e.te, e.h, e.member)
	for i := 0; i < 6; i++ {
		advance(10 * time.Minute)
		if get(cookie, false) != 200 {
			t.Fatalf("poll %d refused too early", i)
		}
	}
	advance(time.Minute)
	if get(cookie, false) != 401 {
		t.Fatal("polling kept the session alive past an hour")
	}

	// A state-changing request counts.
	cookie = signinSoftPasskeyHTTP(t, e.te, e.h, e.member)
	advance(45 * time.Minute)
	if code, _, _ := enrollSessionReq(t, e.h, cookie, "POST", "/api/me/notifications/test", nil); code == 401 {
		t.Fatal("session lost")
	}
	advance(45 * time.Minute)
	if get(cookie, false) != 200 {
		t.Fatal("a POST did not restart the idle clock")
	}

	// Active all day: it still ends 8 hours after sign-in.
	cookie = signinSoftPasskeyHTTP(t, e.te, e.h, e.member)
	for i := 0; i < 15; i++ { // 7h30m in 30 minute steps
		advance(30 * time.Minute)
		if get(cookie, true) != 200 {
			t.Fatalf("an active session ended at step %d", i)
		}
	}
	advance(31 * time.Minute) // 8h01m after sign-in
	if get(cookie, true) != 401 {
		t.Fatal("session survived 8 hours")
	}
}

// A person who held a role or a team and holds none now is signed out
// everywhere; a person who never held one is not.
func TestPersonLosingAllTeamsEndsTheirSessions(t *testing.T) {
	e := setupPS(t, "")
	people, _ := getText(t, e.h, e.ownerCookie, policy.TextPeople)
	removed := strings.Replace(people, `"gracie", "alice", "bob"`, `"gracie", "alice"`, 1)
	if removed == people {
		t.Fatalf("team line not found in:\n%s", people)
	}
	if err := e.srv.ApplyTextForTest(policy.TextPeople, removed); err != nil {
		t.Fatal(err)
	}
	if c := e.me(t, e.memberCookie); c != 401 {
		t.Fatalf("bob lost his team; his session = %d, want 401", c)
	}
	if c := e.me(t, e.adminCookie); c != 200 {
		t.Fatalf("alice kept her role; her session = %d, want 200", c)
	}
	// Bob, with no team, signs in and stays in across another change.
	bob := signinSoftPasskeyHTTP(t, e.te, e.h, e.member)
	again := strings.Replace(removed, `"gracie", "alice"`, `"gracie", "alice", "zed"`, 1)
	if err := e.srv.ApplyTextForTest(policy.TextPeople, again); err != nil {
		t.Fatal(err)
	}
	if c := e.me(t, bob); c != 200 {
		t.Fatalf("a person who never held a team was signed out: %d", c)
	}
}

// M1: a member pulls the brake once; an owner or admin clears the flag.
func TestPersonMemberPausesOnce(t *testing.T) {
	e := setupPS(t, "")
	pc := &pauseCtl{t, e.h, e.memberCookie, e.member}
	if code, out := pc.pause("first"); code != 200 {
		t.Fatalf("member pause = %d %v", code, out)
	}
	oc := &pauseCtl{t, e.h, e.ownerCookie, e.owner}
	if code, out := oc.resume(); code != 200 {
		t.Fatalf("resume = %d %v", code, out)
	}
	if code, out := pc.pause("again"); code != 403 || out["error"] != "pause_used" {
		t.Fatalf("second member pause = %d %v, want 403 pause_used", code, out)
	}
	if code, _, _ := pc.get("/api/pause/decision-document?action=pause&reason=x"); code != 403 {
		t.Fatalf("pause document after use = %d, want 403", code)
	}
	if _, out, _ := pc.get("/api/pause"); out["can_pause"] != false {
		t.Fatalf("GET /api/pause = %v, want can_pause false", out)
	}
	if len(e.auditNamed(t, "site_pause_refused")) != 1 {
		t.Fatal("the refused pause is not audited")
	}
	// Owner and admin see the flag on People; the member cannot clear it.
	for _, c := range []string{e.ownerCookie, e.adminCookie} {
		_, _, raw := enrollSessionReq(t, e.h, c, "GET", "/api/people", nil)
		if !bytes.Contains(raw, []byte(`"pause_used":true`)) {
			t.Fatalf("People lacks the pause flag: %s", raw)
		}
	}
	if code, _, _ := enrollSessionReq(t, e.h, e.memberCookie, "POST", "/api/people/bob/pause-flag/clear", signDoc(t, e.member, []byte(`{}`))); code != 403 {
		t.Fatalf("member clears their own flag = %d, want 403", code)
	}
	// N5: the session alone does not clear it; the admin's passkey does.
	if code, _, _ := enrollSessionReq(t, e.h, e.adminCookie, "POST", "/api/people/bob/pause-flag/clear", map[string]any{}); code != 403 {
		t.Fatalf("unsigned clear = %d, want 403", code)
	}
	// An admin clears it; the member may pause once more.
	if code, out := e.signedPost(t, e.adminCookie, e.admin, "/api/people/bob/pause-flag/decision-document", "/api/people/bob/pause-flag/clear", nil); code != 200 {
		t.Fatalf("admin clears the flag = %d %v", code, out)
	}
	if code, out := pc.pause("after clear"); code != 200 {
		t.Fatalf("pause after the flag was cleared = %d %v", code, out)
	}
	if len(e.auditNamed(t, "pause_flag_cleared")) != 1 {
		t.Fatal("clearing the flag is not audited")
	}
	// Owners and admins pause freely.
	oc.resume()
	ac := &pauseCtl{t, e.h, e.adminCookie, e.admin}
	for i := 0; i < 3; i++ {
		if code, out := ac.pause("admin"); code != 200 {
			t.Fatalf("admin pause %d = %d %v", i, code, out)
		}
		if code, out := ac.resume(); code != 200 {
			t.Fatalf("admin resume %d = %d %v", i, code, out)
		}
	}
}

// The flag survives a restart.
func TestPersonPauseFlagSurvivesARestart(t *testing.T) {
	e := setupPS(t, "")
	pc := &pauseCtl{t, e.h, e.memberCookie, e.member}
	if code, out := pc.pause("first"); code != 200 {
		t.Fatalf("pause = %d %v", code, out)
	}
	oc := &pauseCtl{t, e.h, e.ownerCookie, e.owner}
	if code, _ := oc.resume(); code != 200 {
		t.Fatal("resume failed")
	}
	s2, err := identityRestart(t, e.dir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s2.Stop)
	h2 := s2.Routes()
	cookie := signinSoftPasskeyHTTP(t, &testEnv{srv: s2, regToken: s2.RegistrationToken()}, h2, e.member)
	pc2 := &pauseCtl{t, h2, cookie, e.member}
	if code, out := pc2.pause("again"); code != 403 || out["error"] != "pause_used" {
		t.Fatalf("pause after a restart = %d %v, want 403 pause_used", code, out)
	}
}

const psMemberPolicy = `group "ops" {
  members = ["gracie", "alice"]
}

group "dev" {
  members = ["dana"]
}

roles {
  owners = ["gracie"]
  admins = ["alice"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["dev"]
  approvals = 1
}
`

func auditIDs(t *testing.T, e *psEnv, cookie, path string) (int, map[string]bool) {
	t.Helper()
	code, _, raw := enrollSessionReq(t, e.h, cookie, "GET", path, nil)
	if code != 200 {
		t.Fatalf("GET %s = %d %s", path, code, raw)
	}
	ids := map[string]bool{}
	n := 0
	var out struct {
		Events []map[string]any `json:"events"`
	}
	if json.Unmarshal(raw, &out) == nil && out.Events != nil {
		for _, ev := range out.Events {
			n++
			if id, _ := ev["id"].(string); id != "" {
				ids[id] = true
			}
		}
		return n, ids
	}
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		var ev map[string]any
		if json.Unmarshal(line, &ev) == nil {
			n++
			if id, _ := ev["id"].(string); id != "" {
				ids[id] = true
			}
		}
	}
	return n, ids
}

// M2: a member reads themselves, the targets of the rules they approve and
// the events about the requests they may decide.
func TestPersonMemberReadsAreScoped(t *testing.T) {
	e := setupPS(t, psMemberPolicy)
	_, danaCookie := enrollMember(t, e.te, e.h, e.ownerCookie, "dana", "psdana-cred-key-")
	code, id := e.sshReq(t, "assistant-8")
	if code != 201 || id == "" {
		t.Fatalf("request = %d %q", code, id)
	}

	people := func(cookie string) []string {
		_, _, raw := enrollSessionReq(t, e.h, cookie, "GET", "/api/people", nil)
		var list []struct {
			Person string `json:"person"`
		}
		if err := json.Unmarshal(raw, &list); err != nil {
			t.Fatalf("people: %v %s", err, raw)
		}
		var out []string
		for _, p := range list {
			out = append(out, p.Person)
		}
		return out
	}
	if got := people(e.memberCookie); len(got) != 1 || got[0] != "bob" {
		t.Errorf("bob (a member) lists %v, want [bob]", got)
	}
	if got := people(danaCookie); len(got) != 1 || got[0] != "dana" {
		t.Errorf("dana (a member) lists %v, want [dana]", got)
	}
	for name, c := range map[string]string{"owner": e.ownerCookie, "admin": e.adminCookie} {
		if got := people(c); len(got) < 4 {
			t.Errorf("%s lists %v, want everybody", name, got)
		}
	}

	hosts := func(cookie string) int {
		_, out, _ := enrollSessionReq(t, e.h, cookie, "GET", "/api/catalog", nil)
		list, _ := out["hosts"].([]any)
		return len(list)
	}
	if n := hosts(e.memberCookie); n != 0 {
		t.Errorf("bob sees %d hosts, want 0 (no rule of his)", n)
	}
	if n := hosts(danaCookie); n != 1 {
		t.Errorf("dana sees %d hosts, want 1 (she approves web-access)", n)
	}
	if n := hosts(e.ownerCookie); n != 1 {
		t.Errorf("owner sees %d hosts, want 1", n)
	}

	// The audit: dana may decide the request; bob nothing; the owner all.
	for _, path := range []string{"/api/audit?limit=200", "/api/audit/export"} {
		nb, _ := auditIDs(t, e, e.memberCookie, path)
		if nb != 0 {
			_, raw1 := psAuditRaw(t, e, e.memberCookie, path)
			t.Errorf("%s: bob reads %d events, want 0: %s", path, nb, raw1)
		}
		nd, ids := auditIDs(t, e, danaCookie, path)
		if nd == 0 || !ids[id] {
			t.Errorf("%s: dana reads %d events, ids %v, want the request %s", path, nd, ids, id)
		}
		if nd >= func() int { n, _ := auditIDs(t, e, e.ownerCookie, path); return n }() {
			t.Errorf("%s: dana reads as much as the owner", path)
		}
	}
}

// signedAction fetches the document and posts its assertion, for the owner
// and admin actions that are not tied to a *psEnv.
func signedAction(t *testing.T, h http.Handler, cookie string, reg *softPasskey, docPath, path string) (int, map[string]any) {
	t.Helper()
	code, _, doc := enrollSessionReq(t, h, cookie, "GET", docPath, nil)
	if code != 200 {
		t.Fatalf("GET %s = %d %s", docPath, code, doc)
	}
	code, out, _ := enrollSessionReq(t, h, cookie, "POST", path, signDoc(t, reg, doc))
	return code, out
}

const psTwoOwnerPolicy = `group "ops" {
  members = ["gracie", "alice", "bob"]
}

roles {
  owners = ["gracie", "alice"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "web-access" {
  agents = ["*"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 1
}
`

// M3 and N1: a re-key is a pending action. The owner who asks cannot approve
// it and gets no invite link; a second owner approves; only then does the
// person change.
func TestPersonRekeyNeedsASecondOwner(t *testing.T) {
	e := setupPS(t, psTwoOwnerPolicy) // gracie and alice are owners
	base := "/api/people/bob/rekey"
	for name, c := range map[string]string{"member": e.memberCookie} {
		if code, _, _ := enrollSessionReq(t, e.h, c, "GET", base+"/decision-document", nil); code != 403 {
			t.Fatalf("%s's re-key document = %d, want 403", name, code)
		}
	}
	if code, _, _ := enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/people/gracie/rekey/decision-document", nil); code != 409 {
		t.Fatalf("re-key of oneself = %d, want 409", code)
	}
	// A wrong signature changes nothing.
	if code, out, _ := enrollSessionReq(t, e.h, e.ownerCookie, "POST", base, signDoc(t, e.owner, []byte(`{"action":"rekey"}`))); code != 403 {
		t.Fatalf("re-key with a wrong document = %d %v", code, out)
	}

	// Gracie asks. Nothing changes and no link comes back.
	code, out := e.signedPost(t, e.ownerCookie, e.owner, base+"/decision-document", base, nil)
	if code != 200 || out["state"] != "pending" || out["url"] != nil || out["needs"] != "owner" {
		t.Fatalf("re-key request = %d %v, want pending with no url", code, out)
	}
	id := out["id"].(string)
	if c := e.signInCode(t, e.member); c != 200 {
		t.Fatalf("bob cannot sign in while the re-key waits: %d", c)
	}
	if e.me(t, e.memberCookie) != 200 {
		t.Fatal("bob's session ended before the re-key applied")
	}
	// Not by the owner who asked, not by the person, not by a member.
	for name, c := range map[string]string{"asker": e.ownerCookie} {
		if code, _, _ := enrollSessionReq(t, e.h, c, "GET", "/api/rekeys/"+id+"/decision-document", nil); code != 403 {
			t.Fatalf("%s approves the re-key = %d, want 403", name, code)
		}
	}
	// The owner's list shows it, without a link.
	_, _, raw := enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/rekeys", nil)
	if !strings.Contains(string(raw), `"state":"pending"`) || strings.Contains(string(raw), "invite?token") {
		t.Fatalf("owner's re-key list = %s", raw)
	}
	for _, p := range []string{"gracie", "alice", "bob"} {
		e.waitNote(t, p, "aja: re-key requested")
	}
	// A wrongly signed approval does not apply it.
	if code, out, _ := enrollSessionReq(t, e.h, e.adminCookie, "POST", "/api/rekeys/"+id+"/approve", signDoc(t, e.admin, []byte(`{"action":"rekey_approve"}`))); code != 403 {
		t.Fatalf("approve with a wrong document = %d %v", code, out)
	}
	if c := e.signInCode(t, e.member); c != 200 {
		t.Fatal("a refused approval re-keyed bob")
	}

	// Alice, the second owner, approves with her passkey and gets the link.
	code, out = e.signedPost(t, e.adminCookie, e.admin, "/api/rekeys/"+id+"/decision-document", "/api/rekeys/"+id+"/approve", nil)
	if code != 200 || out["state"] != "applied" || out["removed"] != float64(1) {
		t.Fatalf("approve = %d %v", code, out)
	}
	url, _ := out["url"].(string)
	if !strings.Contains(url, "token=") {
		t.Fatalf("approve gave no link: %v", out)
	}
	if e.me(t, e.memberCookie) != 401 {
		t.Fatal("bob's session survived the re-key")
	}
	if c := e.signInCode(t, e.member); c != 403 {
		t.Fatalf("bob's old passkey signs in after the re-key: %d", c)
	}
	for _, ev := range []string{"rekey_requested", "person_rekeyed", "invite_created"} {
		if len(e.auditNamed(t, ev)) == 0 {
			t.Fatalf("no %s audit event", ev)
		}
	}
	e.waitNote(t, "gracie", "aja: person re-keyed")
	e.waitNote(t, "gracie", "aja: invite created")

	// A restart between the re-key and the new passkey must not retire bob.
	s2, err := identityRestart(t, e.dir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s2.Stop)
	h2 := s2.Routes()
	te2 := &testEnv{srv: s2, regToken: s2.RegistrationToken()}
	ownerCookie2 := signinSoftPasskeyHTTP(t, te2, h2, e.owner)
	if code, _, doc := enrollSessionReq(t, h2, ownerCookie2, "GET", base+"/decision-document", nil); code != 200 {
		t.Fatalf("re-key document after a restart = %d %s", code, doc)
	}
	// The invite died with the restart; the owners ask again, and a second
	// owner approves, as before.
	code, out = signedAction(t, h2, ownerCookie2, e.owner, base+"/decision-document", base)
	if code != 200 || out["state"] != "pending" {
		t.Fatalf("second re-key request = %d %v", code, out)
	}
	id2 := out["id"].(string)
	signinSoftPasskey := signinSoftPasskeyHTTP(t, te2, h2, e.admin)
	code, out = signedAction(t, h2, signinSoftPasskey, e.admin, "/api/rekeys/"+id2+"/decision-document", "/api/rekeys/"+id2+"/approve")
	if code != 200 {
		t.Fatalf("second approval = %d %v", code, out)
	}
	url, _ = out["url"].(string)
	token := url[strings.LastIndex(url, "token=")+len("token="):]
	fresh := newKey(t, "bob-new-passkey")
	code, out, _ = enrollSessionReq(t, h2, "", "POST", "/api/invites/redeem", withAtt(map[string]any{
		"token": token, "name": "bob-new",
	}, attest(t, h2, "invite", token, fresh.priv, fresh.credID)))
	if code != 200 {
		t.Fatalf("redeem the re-key invite = %d %v", code, out)
	}
	cookie := signinSoftPasskeyHTTP(t, te2, h2, fresh)
	code, _, raw = enrollSessionReq(t, h2, ownerCookie2, "GET", "/api/people/bob/passkeys", nil)
	if code != 200 || !strings.Contains(string(raw), "bob-new") || strings.Contains(string(raw), e.member.credID) {
		t.Fatalf("bob's passkeys after the re-key = %d %s", code, raw)
	}
	if code, _ := meGet(t, h2, cookie); code != 200 {
		t.Fatalf("bob cannot use the new passkey: %d", code)
	}
	if code, out, _ := enrollSessionReq(t, h2, ownerCookie2, "POST", "/api/invites", map[string]any{"person": "bob"}); code != 409 {
		t.Fatalf("plain invite for a person with a passkey = %d %v, want 409", code, out)
	}
}

// linkOnTopic returns the invite link of the last "your new passkey link"
// push on the person's channel ("" when none).
func (e *psEnv) linkOnTopic(person string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	link := ""
	for _, n := range e.notes {
		p := strings.SplitN(n, "|", 3)
		if p[0] == "/"+person+"-topic" && p[1] == "aja: your new passkey link" {
			if i := strings.Index(p[2], "http"); i >= 0 {
				link = strings.TrimSpace(p[2][i:])
			}
		}
	}
	return link
}

func (e *psEnv) waitLink(t *testing.T, person string) string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if l := e.linkOnTopic(person); l != "" {
			return l
		}
		if time.Now().After(deadline) {
			t.Fatalf("no link pushed to %s", person)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// bodyHasLink reports whether any response of the asker or the list carries
// an invite link.
func hasInviteLink(b []byte) bool { return bytes.Contains(b, []byte("invite?token=")) }

// N1b with one owner: nobody else can approve, so the re-key applies after 24
// hours unless cancelled. The asker can NOT obtain the link: it goes to the
// person's own ntfy channel and nowhere else.
func TestPersonRekeySoleOwnerWaits24Hours(t *testing.T) {
	e := setupPS(t, "")
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	e.srv.SetNow(func() time.Time { return time.Unix(0, clock.Load()) })
	base := "/api/people/bob/rekey"
	code, out := e.signedPost(t, e.ownerCookie, e.owner, base+"/decision-document", base, nil)
	if code != 200 || out["needs"] != "24_hours" || out["url"] != nil || out["apply_at"] == nil {
		t.Fatalf("re-key request = %d %v", code, out)
	}
	id := out["id"].(string)
	if code, _, _ := enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/rekeys/"+id+"/decision-document", nil); code != 403 {
		t.Fatal("the asker could approve their own re-key")
	}
	clock.Add(int64(23*time.Hour + 59*time.Minute))
	e.srv.SweepPasskeyAdditionsForTest()
	if c := e.signInCode(t, e.member); c != 200 {
		t.Fatalf("re-key applied early: %d", c)
	}
	// The person cancels it: a new request is refused for 24 hours.
	bobCookie := signinSoftPasskeyHTTP(t, e.te, e.h, e.member)
	if code, _, _ := enrollSessionReq(t, e.h, bobCookie, "DELETE", "/api/rekeys/"+id, nil); code != 200 {
		t.Fatalf("person cancels the re-key = %d", code)
	}
	owner := signinSoftPasskeyHTTP(t, e.te, e.h, e.owner)
	if code, out := e.signedPost(t, owner, e.owner, base+"/decision-document", base, nil); code != 409 || out["error"] != "rekey_cooldown" {
		t.Fatalf("re-key after a cancel = %d %v, want 409 rekey_cooldown", code, out)
	}
	clock.Add(int64(25 * time.Hour))
	owner = signinSoftPasskeyHTTP(t, e.te, e.h, e.owner)
	code, out = e.signedPost(t, owner, e.owner, base+"/decision-document", base, nil)
	if code != 200 {
		t.Fatalf("second request = %d %v", code, out)
	}
	clock.Add(int64(25 * time.Hour))
	e.srv.SweepPasskeyAdditionsForTest()
	if c := e.signInCode(t, e.member); c != 403 {
		t.Fatalf("re-key did not apply after 24 hours: %d", c)
	}
	// Bob gets the link on his own channel; the asker has it nowhere.
	link := e.waitLink(t, "bob")
	owner = signinSoftPasskeyHTTP(t, e.te, e.h, e.owner)
	_, _, raw := enrollSessionReq(t, e.h, owner, "GET", "/api/rekeys", nil)
	if hasInviteLink(raw) {
		t.Fatalf("GET /api/rekeys carries a link: %s", raw)
	}
	if l := e.linkOnTopic("gracie"); l != "" {
		t.Fatalf("the asker's channel got a link: %s", l)
	}
	e.mu.Lock()
	for _, n := range e.notes {
		if strings.HasPrefix(n, "/gracie-topic|") && strings.Contains(n, "invite?token=") {
			t.Errorf("a push to the asker carries the link: %s", n)
		}
	}
	e.mu.Unlock()
	// Redeeming the link pushes every owner.
	token := link[strings.LastIndex(link, "token=")+len("token="):]
	fresh := newKey(t, "bob-rekey-solo")
	if code, out, _ := enrollSessionReq(t, e.h, "", "POST", "/api/invites/redeem", withAtt(map[string]any{
		"token": token, "name": "bob-new",
	}, attest(t, e.h, "invite", token, fresh.priv, fresh.credID))); code != 200 {
		t.Fatalf("redeem = %d %v", code, out)
	}
	e.waitNote(t, "gracie", "aja: re-key invite used")
}

// With no personal channel for the person the timer path has nowhere safe to
// send the link: the request is refused up front.
func TestPersonRekeySoleOwnerNeedsTheChannel(t *testing.T) {
	e := setupPS(t, "")
	e.srv.ClearNotifyPrefForTest("bob")
	base := "/api/people/bob/rekey"
	if code, out := e.signedPost(t, e.ownerCookie, e.owner, base+"/decision-document", base, nil); code != 409 || out["error"] != "needs_second_owner" {
		t.Fatalf("re-key with no channel = %d %v, want 409 needs_second_owner", code, out)
	}
}

// Fable's two-owner scenario: A re-keys B, 24 hours pass, A gets no link
// anywhere. The link is pushed to B only.
func TestPersonRekeyTwoOwnersAskerGetsNoLink(t *testing.T) {
	e := setupPS(t, psTwoOwnerPolicy) // gracie (A) and alice (B) are owners
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	e.srv.SetNow(func() time.Time { return time.Unix(0, clock.Load()) })
	base := "/api/people/alice/rekey"
	code, out := e.signedPost(t, e.ownerCookie, e.owner, base+"/decision-document", base, nil)
	if code != 200 || out["needs"] != "24_hours" || out["url"] != nil {
		t.Fatalf("re-key of the other owner = %d %v", code, out)
	}
	clock.Add(int64(25 * time.Hour))
	e.srv.SweepPasskeyAdditionsForTest()
	if c := e.signInCode(t, e.admin); c != 403 {
		t.Fatalf("alice still signs in after 24 hours: %d", c)
	}
	owner := signinSoftPasskeyHTTP(t, e.te, e.h, e.owner)
	_, _, raw := enrollSessionReq(t, e.h, owner, "GET", "/api/rekeys", nil)
	if hasInviteLink(raw) {
		t.Fatalf("the asker reads a link in the list: %s", raw)
	}
	if e.linkOnTopic("gracie") != "" {
		t.Fatal("the asker got the link by push")
	}
	if e.waitLink(t, "alice") == "" {
		t.Fatal("the person got no link")
	}
}

// The person may consent to their own re-key with a passkey they still hold;
// the link then goes to their channel only.
func TestPersonRekeyThePersonCanConsent(t *testing.T) {
	e := setupPS(t, "")
	base := "/api/people/bob/rekey"
	code, out := e.signedPost(t, e.ownerCookie, e.owner, base+"/decision-document", base, nil)
	if code != 200 {
		t.Fatalf("request = %d %v", code, out)
	}
	id := out["id"].(string)
	// A non-owner who is not the person may not.
	if code, _, _ := enrollSessionReq(t, e.h, e.adminCookie, "GET", "/api/rekeys/"+id+"/decision-document", nil); code != 403 {
		t.Fatalf("an admin may approve = %d", code)
	}
	code, out = e.signedPost(t, e.memberCookie, e.member, "/api/rekeys/"+id+"/decision-document", "/api/rekeys/"+id+"/approve", nil)
	if code != 200 || out["state"] != "applied" || out["url"] != nil {
		t.Fatalf("the person's consent = %d %v, want applied and no url", code, out)
	}
	if e.waitLink(t, "bob") == "" || e.linkOnTopic("gracie") != "" {
		t.Fatal("the link did not go to the person only")
	}
	if c := e.signInCode(t, e.member); c != 403 {
		t.Fatalf("the old passkey still signs in: %d", c)
	}
}

// L-a: a captured assertion over an owner action does not work twice.
func TestPersonSignedActionsCannotBeReplayed(t *testing.T) {
	e := setupPS(t, "")
	bob := signinSoftPasskeyHTTP(t, e.te, e.h, e.member)
	_ = bob
	docPath, path := "/api/people/bob/signout/decision-document", "/api/people/bob/signout"
	code, _, doc := enrollSessionReq(t, e.h, e.ownerCookie, "GET", docPath, nil)
	if code != 200 || !bytes.Contains(doc, []byte(`"nonce"`)) {
		t.Fatalf("document = %d %s", code, doc)
	}
	body := signDoc(t, e.owner, doc)
	if code, out, _ := enrollSessionReq(t, e.h, e.ownerCookie, "POST", path, body); code != 200 {
		t.Fatalf("first use = %d %v", code, out)
	}
	if code, out, _ := enrollSessionReq(t, e.h, e.ownerCookie, "POST", path, body); code != 403 {
		t.Fatalf("replay = %d %v, want 403", code, out)
	}
	// A new document carries a new nonce.
	_, _, doc2 := enrollSessionReq(t, e.h, e.ownerCookie, "GET", docPath, nil)
	if bytes.Equal(doc, doc2) {
		t.Fatal("two documents have the same nonce")
	}
	// The same for the pause flag.
	pc := &pauseCtl{t, e.h, signinSoftPasskeyHTTP(t, e.te, e.h, e.member), e.member}
	if code, out := pc.pause("x"); code != 200 {
		t.Fatalf("pause = %d %v", code, out)
	}
	oc := &pauseCtl{t, e.h, e.ownerCookie, e.owner}
	oc.resume()
	fdoc := "/api/people/bob/pause-flag/decision-document"
	_, _, d := enrollSessionReq(t, e.h, e.adminCookie, "GET", fdoc, nil)
	fb := signDoc(t, e.admin, d)
	if code, out, _ := enrollSessionReq(t, e.h, e.adminCookie, "POST", "/api/people/bob/pause-flag/clear", fb); code != 200 {
		t.Fatalf("clear = %d %v", code, out)
	}
	if code, out, _ := enrollSessionReq(t, e.h, e.adminCookie, "POST", "/api/people/bob/pause-flag/clear", fb); code == 200 {
		t.Fatalf("a replayed clear worked: %v", out)
	}
}

// L-b: a member reads the standing approvals and the decided grants of the
// rules they approve only.
func TestPersonStandingAndGrantScopedForAMember(t *testing.T) {
	e := setupPS(t, psMemberPolicy)
	dana, danaCookie := enrollMember(t, e.te, e.h, e.ownerCookie, "dana", "psdana-cred-key-")
	code, id := e.sshReq(t, "assistant-8")
	if code != 201 {
		t.Fatalf("request = %d", code)
	}
	_, _, grant := enrollSessionReq(t, e.h, danaCookie, "GET", "/api/requests/"+id+"/grant", nil)
	a := standingAssertion(t, dana, dana.credID, grant, 3600)
	a["standing_seconds"] = 3600
	if code, out, _ := enrollSessionReq(t, e.h, danaCookie, "POST", "/api/requests/"+id+"/approve", a); code != 200 {
		t.Fatalf("approve with standing = %d %v", code, out)
	}
	standings := func(cookie string) int {
		_, _, raw := enrollSessionReq(t, e.h, cookie, "GET", "/api/standing", nil)
		var l []any
		_ = json.Unmarshal(raw, &l)
		return len(l)
	}
	if n := standings(danaCookie); n != 1 {
		t.Fatalf("dana sees %d standing approvals, want 1", n)
	}
	if n := standings(e.ownerCookie); n != 1 {
		t.Fatalf("owner sees %d, want 1", n)
	}
	if n := standings(e.memberCookie); n != 0 {
		t.Errorf("bob (no rule of his) sees %d standing approvals, want 0", n)
	}
	grantCode := func(cookie string) int {
		c, _, _ := enrollSessionReq(t, e.h, cookie, "GET", "/api/requests/"+id+"/grant", nil)
		return c
	}
	if c := grantCode(e.memberCookie); c != 404 {
		t.Errorf("bob reads a decided grant: %d, want 404", c)
	}
	if c := grantCode(danaCookie); c != 200 {
		t.Errorf("dana reads the grant she decided: %d", c)
	}
	if c := grantCode(e.ownerCookie); c != 200 {
		t.Errorf("owner reads the grant: %d", c)
	}
}

// L1: every method but GET, HEAD and OPTIONS needs X-Aja on a session route,
// PUT too (the display-name route had no check of its own).
func TestPersonPutNeedsTheCSRFHeader(t *testing.T) {
	e := setupPS(t, "")
	for _, path := range []string{"/api/agents/nosuch/display-name", "/api/me/notifications"} {
		req := httptest.NewRequest("PUT", path, strings.NewReader(`{}`))
		req.AddCookie(&http.Cookie{Name: "aja_session", Value: e.ownerCookie})
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		if rec.Code != 403 || !strings.Contains(rec.Body.String(), "csrf") {
			t.Errorf("PUT %s without X-Aja = %d %s, want 403 csrf", path, rec.Code, rec.Body.String())
		}
		// With the header the request reaches its handler.
		req = httptest.NewRequest("PUT", path, strings.NewReader(`{}`))
		req.AddCookie(&http.Cookie{Name: "aja_session", Value: e.ownerCookie})
		req.Header.Set("X-Aja", "1")
		rec = httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		if rec.Code == 403 && strings.Contains(rec.Body.String(), "csrf") {
			t.Errorf("PUT %s with X-Aja = csrf", path)
		}
	}
}

// The invite push goes to the owners.
func TestPersonInviteCreatedIsPushed(t *testing.T) {
	e := setupPS(t, "")
	if code, out, _ := enrollSessionReq(t, e.h, e.ownerCookie, "POST", "/api/invites", map[string]any{"person": "carol"}); code != 200 {
		t.Fatalf("invite = %d %v", code, out)
	}
	e.waitNote(t, "gracie", "aja: invite created")
}

func psAuditRaw(t *testing.T, e *psEnv, cookie, path string) (int, string) {
	t.Helper()
	code, _, raw := enrollSessionReq(t, e.h, cookie, "GET", path, nil)
	return code, string(raw)
}

// N2: a member who may not list people reads no team members and no roles in
// the Rules model, its history, its check or its summary.
func TestPersonPolicyEndpointsHideThePeopleFromAMember(t *testing.T) {
	e := setupPS(t, psMemberPolicy)
	_, danaCookie := enrollMember(t, e.te, e.h, e.ownerCookie, "dana", "psdana-cred-key-")
	text, _ := getText(t, e.h, e.ownerCookie, policy.TextRules)
	paths := map[string]string{
		"policy":  "/api/policy",
		"history": "/api/policy/history",
	}
	for name, path := range paths {
		for _, c := range []string{e.memberCookie, danaCookie} { // bob: no team; dana: team dev, no text
			_, _, raw := enrollSessionReq(t, e.h, c, "GET", path, nil)
			for _, leak := range []string{`"gracie"`, `"alice"`, `"owners"`, `"admins"`, "has members"} {
				if strings.Contains(string(raw), leak) {
					t.Errorf("%s shows %s to a member: %s", name, leak, raw)
				}
			}
		}
		_, _, raw := enrollSessionReq(t, e.h, e.ownerCookie, "GET", path, nil)
		if name == "policy" && !strings.Contains(string(raw), `"gracie"`) {
			t.Errorf("the owner's policy lacks the people: %s", raw)
		}
	}
	// The check of a Rules text.
	code, _, raw := enrollSessionReq(t, e.h, e.memberCookie, "POST", "/api/policy/check", map[string]any{"text": text, "text_name": policy.TextRules})
	if code == 200 {
		for _, leak := range []string{`"gracie"`, `"owners"`, "has members"} {
			if strings.Contains(string(raw), leak) {
				t.Errorf("check shows %s to a member: %s", leak, raw)
			}
		}
	}
}

// N3: a member's inbox holds only the requests they may decide or decided.
func TestPersonInboxIsScopedForAMember(t *testing.T) {
	e := setupPS(t, psMemberPolicy)
	_, danaCookie := enrollMember(t, e.te, e.h, e.ownerCookie, "dana", "psdana-cred-key-")
	if code, id := e.sshReq(t, "assistant-8"); code != 201 || id == "" {
		t.Fatalf("request = %d", code)
	}
	count := func(cookie string) int {
		_, out, _ := enrollSessionReq(t, e.h, cookie, "GET", "/api/inbox", nil)
		p, _ := out["pending"].([]any)
		return len(p)
	}
	if n := count(e.memberCookie); n != 0 {
		t.Errorf("bob (no rule of his) sees %d pending requests, want 0", n)
	}
	if n := count(danaCookie); n != 1 {
		t.Errorf("dana (approver) sees %d pending requests, want 1", n)
	}
	if n := count(e.ownerCookie); n != 1 {
		t.Errorf("owner sees %d pending requests, want 1", n)
	}
}

// N4: a request refused for the CSRF header does not restart the idle clock.
func TestPersonRefusedRequestDoesNotRefreshTheIdleClock(t *testing.T) {
	e := setupPS(t, "")
	base := time.Now()
	var off atomic.Int64
	e.srv.SetNow(func() time.Time { return base.Add(time.Duration(off.Load())) })
	cookie := signinSoftPasskeyHTTP(t, e.te, e.h, e.member)
	off.Add(int64(50 * time.Minute))
	req := httptest.NewRequest("POST", "/api/signout", nil) // no X-Aja
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: cookie})
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("POST without X-Aja = %d, want 403", rec.Code)
	}
	off.Add(int64(11 * time.Minute)) // 61 minutes after sign-in
	if e.me(t, cookie) != 401 {
		t.Fatal("a refused request restarted the idle clock")
	}
}
