package server_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Tests for the 0.3.9 navigation: the Agents page and its list (active and
// inactive agents, the tombstones of removed agents), GET /api/attention,
// the Site settings page and its gate, the old links that still work and the
// menu.

// navGet does a GET with the session cookie and decodes the JSON object.
func navGet(t *testing.T, h http.Handler, cookie, path string) (int, map[string]any) {
	t.Helper()
	code, out, _ := enrollSessionReq(t, h, cookie, "GET", path, nil)
	return code, out
}

// navEntry is one agent of GET /api/agents.
type navEntry struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Source      string `json:"source"`
	Inactive    bool   `json:"inactive"`
	Cause       string `json:"cause"`
	Href        string `json:"href"`
	LastSeen    string `json:"last_seen"`
	JoinedAt    int64  `json:"joined_at"`
	Charter     string `json:"charter"`
	Status      struct {
		State  string `json:"state"`
		Reason string `json:"reason"`
		By     string `json:"by"`
		At     int64  `json:"at"`
	} `json:"status"`
}

type navList struct {
	Show   string     `json:"show"`
	Agents []navEntry `json:"agents"`
	Counts struct {
		Active   int `json:"active"`
		Inactive int `json:"inactive"`
	} `json:"counts"`
	InactiveDays int `json:"inactive_days"`
}

// navAgents reads GET /api/agents?show=<show> ("" for no show).
func navAgents(t *testing.T, h http.Handler, cookie, show string) navList {
	t.Helper()
	path := "/api/agents"
	if show != "" {
		path += "?show=" + show
	}
	code, _, body := enrollSessionReq(t, h, cookie, "GET", path, nil)
	if code != 200 {
		t.Fatalf("GET %s: %d %s", path, code, body)
	}
	var l navList
	if err := json.Unmarshal(body, &l); err != nil {
		t.Fatal(err)
	}
	return l
}

// find returns the entries with the name.
func (l navList) find(name string) []navEntry {
	var out []navEntry
	for _, e := range l.Agents {
		if e.Name == name {
			out = append(out, e)
		}
	}
	return out
}

// navRemove removes the enrolled agent with the owner's passkey and an
// optional reason; it returns the status and the body.
func navRemove(t *testing.T, e *agentsEnv, name, reason string) (int, map[string]any) {
	t.Helper()
	code, doc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name="+name+"&action=remove")
	if code != 200 {
		t.Fatalf("remove document: %d %s", code, doc)
	}
	body := signDoc(t, e.owner, doc)
	if reason != "" {
		body["reason"] = reason
	}
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/"+name+"/remove", body)
	return code, out
}

// navRestart starts the server again on the same directory and signs the
// owner in.
func navRestart(t *testing.T, e *inactiveEnv) *agentsEnv {
	t.Helper()
	// These tests bring a removed name back to test incarnations: drop the
	// permanent retired list from the state file first.
	releaseRetiredNamesInState(t, filepath.Join(filepath.Dir(e.cfgPath), "state.json"))
	s := mustServer(t, e.cfgPath)
	h := s.Routes()
	te := &testEnv{srv: s, regToken: s.RegistrationToken()}
	return &agentsEnv{srv: s, h: h, owner: e.owner, ownerCookie: signinSoftPasskey(t, te, h, e.owner), auditFile: e.auditFile}
}

// ---------------------------------------------------------------------------
// The list and the tombstones

// TestRemovedAgentStaysUnderInactive: Remove still does everything it
// did (the token is dead, the enrolled record is gone, the audit line is
// written), and the agent is now in the Inactive list with who removed it,
// when and why. It is not in the Active list.
func TestRemovedAgentStaysUnderInactive(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	e.enrollAgent(t, "helper", "helper-n")
	e.setPolicyNoAgent(t, "helper")

	if l := navAgents(t, e.h, e.ownerCookie, ""); len(l.find("helper")) != 1 || l.find("helper")[0].Inactive {
		t.Fatalf("before the removal helper is not an active agent: %+v", l.find("helper"))
	}

	code, out := navRemove(t, e.agentsEnv, "helper", "retired")
	if code != 200 || out["status"] != "removed" {
		t.Fatalf("remove: %d %v", code, out)
	}

	// What Remove did before still happens.
	if code, _ := e.agentCall(t, "POST", "/api/requests", "helper-n"); code != 401 {
		t.Errorf("the removed agent's token: %d, want 401", code)
	}
	for _, ea := range e.stateDoc(t).EnrolledAgents {
		if ea.Name == "helper" {
			t.Error("the enrolled record is still in the state file")
		}
	}

	inactive := navAgents(t, e.h, e.ownerCookie, "inactive")
	got := inactive.find("helper")
	if len(got) != 1 {
		t.Fatalf("the removed agent is not in the Inactive list: %+v", inactive.Agents)
	}
	h := got[0]
	if !h.Inactive || h.Cause != "removed" || h.Status.State != "removed" || h.Status.By != "gracie" || h.Status.Reason != "retired" {
		t.Errorf("removed entry = %+v", h)
	}
	if h.Status.At == 0 || h.JoinedAt == 0 || h.Source != "enrolled" {
		t.Errorf("removed entry has no times or source: %+v", h)
	}
	if !strings.Contains(h.Href, "/agents/helper?inst=") {
		t.Errorf("href = %q", h.Href)
	}
	// Not under Active; the default filter is Active.
	for _, show := range []string{"active", ""} {
		if l := navAgents(t, e.h, e.ownerCookie, show); len(l.find("helper")) != 0 {
			t.Errorf("show=%q lists the removed agent", show)
		}
	}
	// All has both kinds.
	all := navAgents(t, e.h, e.ownerCookie, "all")
	if len(all.find("helper")) != 1 || len(all.find("assistant")) != 1 {
		t.Errorf("show=all = %+v", all.Agents)
	}
	if all.Counts.Inactive != 1 || all.Counts.Active != 1 {
		t.Errorf("counts = %+v, want 1 active and 1 inactive", all.Counts)
	}
}

// TestListRefusals: a bad filter is 400, no session is 401.
func TestListRefusals(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	if code, out := navGet(t, e.h, e.ownerCookie, "/api/agents?show=gone"); code != 400 || out["error"] != "bad_show" {
		t.Errorf("show=gone: %d %v, want 400 bad_show", code, out)
	}
	if code, _ := navGet(t, e.h, "", "/api/agents"); code != 401 {
		t.Errorf("no session: %d, want 401", code)
	}
}

// TestRemoveReasonIsValidated: the optional reason has the limits of a
// suspension reason; a bad one is refused before anything is removed.
func TestRemoveReasonIsValidated(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	e.enrollAgent(t, "helper", "helper-n")
	e.setPolicyNoAgent(t, "helper")
	for _, bad := range []string{strings.Repeat("x", 201), "two\nlines"} {
		code, out := navRemove(t, e.agentsEnv, "helper", bad)
		if code != 400 || out["error"] != "reason" {
			t.Errorf("reason %q: %d %v, want 400 reason", bad, code, out)
		}
	}
	if l := navAgents(t, e.h, e.ownerCookie, "active"); len(l.find("helper")) != 1 {
		t.Error("a refused removal removed the agent")
	}
	// No reason is fine.
	if code, out := navRemove(t, e.agentsEnv, "helper", ""); code != 200 {
		t.Fatalf("remove without a reason: %d %v", code, out)
	}
}

// TestReEnrolShowsBothAgents: a name that is enrolled again shows the
// new agent as active and the old one as removed, apart; each has its own
// page, and the requests of the old instance are not the new one's.
func TestReEnrolShowsBothAgents(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	e.enrollAgent(t, "helper", "helper-old")
	e.setPolicyNoAgent(t, "helper")
	code, oldReq := e.sshReq(t, "helper-old")
	if code != 201 {
		t.Fatalf("request of the old instance: %d", code)
	}
	if code, out := navRemove(t, e.agentsEnv, "helper", ""); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}
	e.enrollAgent(t, "helper", "helper-new")
	e.setPolicyNoAgent(t, "helper")
	code, newReq := e.sshReq(t, "helper-new")
	if code != 201 {
		t.Fatalf("request of the new instance: %d", code)
	}

	all := navAgents(t, e.h, e.ownerCookie, "all")
	both := all.find("helper")
	if len(both) != 2 {
		t.Fatalf("want the new and the removed helper, got %+v", both)
	}
	var active, removed navEntry
	for _, h := range both {
		if h.Inactive {
			removed = h
		} else {
			active = h
		}
	}
	if active.Status.State != "active" || removed.Status.State != "removed" {
		t.Fatalf("states: %+v / %+v", active, removed)
	}
	if active.Href == removed.Href {
		t.Errorf("both agents have the page %s", active.Href)
	}

	// Each has its own page data and its own requests.
	requestIDs := func(out map[string]any) []string {
		var ids []string
		for _, r := range out["requests"].([]any) {
			ids = append(ids, r.(map[string]any)["id"].(string))
		}
		return ids
	}
	code, cur := navGet(t, e.h, e.ownerCookie, "/api/agents/helper")
	if code != 200 || cur["status"].(map[string]any)["state"] != "active" {
		t.Fatalf("the current helper: %d %v", code, cur)
	}
	if ids := requestIDs(cur); len(ids) != 1 || ids[0] != newReq {
		t.Errorf("the new helper's requests = %v, want [%s]", ids, newReq)
	}
	inst := removed.Href[strings.Index(removed.Href, "inst=")+len("inst="):]
	code, old := navGet(t, e.h, e.ownerCookie, "/api/agents/helper?inst="+inst)
	if code != 200 || old["status"].(map[string]any)["state"] != "removed" || old["cause"] != "removed" || old["inactive"] != true {
		t.Fatalf("the removed helper: %d %v", code, old)
	}
	if ids := requestIDs(old); len(ids) != 1 || ids[0] != oldReq {
		t.Errorf("the removed helper's requests = %v, want [%s]", ids, oldReq)
	}
	// An instance that never existed is a 404.
	if code, _ := navGet(t, e.h, e.ownerCookie, "/api/agents/helper?inst=enrolled:nope"); code != 404 {
		t.Errorf("an unknown instance: %d, want 404", code)
	}
}

// TestRemovedAgentPageForAMember: a member sees the removed agent's
// name, display name, source and status only (the reduction of every agent
// detail), and no request ids.
func TestRemovedAgentPageForAMember(t *testing.T) {
	e := setupAgentAdminServer(t)
	e.enrollAgent(t, "helper", "helper-n")
	e.setPolicyNoAgent(t, "helper")
	if code, out := navRemove(t, &e.agentsEnv, "helper", ""); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}
	code, out := navGet(t, e.h, e.memberCookie, "/api/agents/helper")
	if code != 200 || out["status"].(map[string]any)["state"] != "removed" {
		t.Fatalf("member: %d %v", code, out)
	}
	if _, ok := out["requests"]; ok {
		t.Errorf("a member sees the requests of a removed agent: %v", out)
	}
	// The list gives a member no last-seen time and no join time.
	l := navAgents(t, e.h, e.memberCookie, "all")
	for _, a := range l.Agents {
		if a.LastSeen != "" || a.JoinedAt != 0 {
			t.Errorf("a member sees %+v", a)
		}
	}
}

// TestTombstonesSurviveARestart: the tombstone is in the state file, and
// the Inactive list shows it after the server starts again.
func TestTombstonesSurviveARestart(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	e.enrollAgent(t, "helper", "helper-n")
	e.setPolicyNoAgent(t, "helper")
	if code, out := navRemove(t, e.agentsEnv, "helper", "gone"); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}
	raw, err := os.ReadFile(e.srv.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"removed_agents"`) {
		t.Fatalf("the state file has no removed_agents: %s", raw)
	}
	for _, secret := range []string{"helper-n", sha256Hex("helper-n")} {
		for _, part := range strings.Split(string(raw), `"removed_agents"`)[1:] {
			if strings.Contains(part, secret) {
				t.Errorf("the tombstone holds the secret %q", secret)
			}
		}
	}

	r := navRestart(t, e)
	got := navAgents(t, r.h, r.ownerCookie, "inactive").find("helper")
	if len(got) != 1 || got[0].Status.By != "gracie" || got[0].Status.Reason != "gone" {
		t.Fatalf("after a restart: %+v", got)
	}
}

// TestTombstonesAreCapped: the server keeps the newest 500 tombstones.
// A state file with 505 of them starts with 500 (the 5 oldest gone); one more
// removal keeps the file at 500 and drops the oldest of those.
func TestTombstonesAreCapped(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	e.enrollAgent(t, "helper", "helper-n")
	e.setPolicyNoAgent(t, "helper")

	// Put 505 old tombstones in the state file; the first server writes
	// nothing more, the one below reads the file.
	raw, err := os.ReadFile(e.srv.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var tombs []any
	for i := 0; i < 505; i++ {
		tombs = append(tombs, map[string]any{
			"name":       fmt.Sprintf("old-%03d", i),
			"agent_inst": fmt.Sprintf("enrolled:enr_%03d", i),
			"joined_at":  1000 + i,
			"removed_at": 2000 + i,
			"removed_by": "gracie",
		})
	}
	doc["removed_agents"] = tombs
	out, _ := json.Marshal(doc)
	if err := os.WriteFile(e.srv.StateFile(), out, 0o600); err != nil {
		t.Fatal(err)
	}

	r := navRestart(t, e)
	l := navAgents(t, r.h, r.ownerCookie, "inactive")
	if l.Counts.Inactive != 500 {
		t.Fatalf("after loading 505 tombstones there are %d, want 500", l.Counts.Inactive)
	}
	for i := 0; i < 5; i++ {
		if got := l.find(fmt.Sprintf("old-%03d", i)); len(got) != 0 {
			t.Errorf("the old tombstone old-%03d was kept", i)
		}
	}
	if len(l.find("old-005")) != 1 || len(l.find("old-504")) != 1 {
		t.Error("a tombstone of the newest 500 was dropped")
	}
	// Newest first: the last one removed is at the top.
	if l.Agents[0].Name != "old-504" {
		t.Errorf("the first inactive entry is %s, want old-504", l.Agents[0].Name)
	}

	// One more removal: the file stays at 500, the oldest is gone and the new
	// one is the newest.
	if code, out := navRemove(t, r, "helper", ""); code != 200 {
		t.Fatalf("remove on the restarted server: %d %v", code, out)
	}
	raw, err = os.ReadFile(r.srv.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	var stored struct {
		Removed []struct {
			Name string `json:"name"`
		} `json:"removed_agents"`
	}
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	if len(stored.Removed) != 500 {
		t.Fatalf("the state file has %d tombstones, want 500", len(stored.Removed))
	}
	if stored.Removed[0].Name != "old-006" || stored.Removed[499].Name != "helper" {
		t.Errorf("the file runs from %s to %s, want old-006 to helper", stored.Removed[0].Name, stored.Removed[499].Name)
	}
}

// TestInactiveStates: every way a non-worker agent stops being active
// has its own cause in the list: suspended by a person, suspended by the
// server for inactivity, and removed (above).
func TestInactiveStates(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	e.enrollAgent(t, "helper", "helper-n")
	base := time.Now().Truncate(time.Second)
	e.srv.SetNow(func() time.Time { return base })
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/assistant/suspend", map[string]any{"reason": "maintenance"})
	if code != 200 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	// helper is used once, then not for 91 days: the sweep suspends it.
	if code, _ := e.agentCall(t, "GET", "/api/agent/pending", "helper-n"); code != 200 {
		t.Fatalf("agent call: %d", code)
	}
	e.srv.SetNow(func() time.Time { return base.Add(91 * inactiveDay) })
	e.srv.SweepInactiveAgentsForTest()
	// The session is 91 days old: sign in again.
	e.ownerCookie = signinSoftPasskey(t, &testEnv{srv: e.srv, regToken: e.srv.RegistrationToken()}, e.h, e.owner)

	l := navAgents(t, e.h, e.ownerCookie, "inactive")
	a := l.find("assistant")
	if len(a) != 1 || a[0].Cause != "person" || a[0].Status.State != "suspended" || a[0].Status.By != "gracie" || a[0].Status.Reason != "maintenance" || a[0].Source != "enrolled" {
		t.Errorf("suspended by a person: %+v", a)
	}
	h := l.find("helper")
	if len(h) != 1 || h[0].Cause != "inactivity" || h[0].Status.State != "suspended" || h[0].Status.By != "aja" || h[0].Status.Reason != "inactive" {
		t.Errorf("suspended for inactivity: %+v", h)
	}
	if l.InactiveDays != 90 {
		t.Errorf("inactive_days = %d, want 90", l.InactiveDays)
	}
	// The detail says the same.
	code, d := navGet(t, e.h, e.ownerCookie, "/api/agents/helper")
	if code != 200 || d["cause"] != "inactivity" || d["inactive"] != true {
		t.Errorf("detail: %d %v", code, d)
	}
	// Resuming makes it active again (it leaves the Inactive list).
	assertion := func(name string) {
		code, doc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name="+name+"&action=resume")
		if code != 200 {
			t.Fatalf("resume document: %d", code)
		}
		code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/"+name+"/resume", signDoc(t, e.owner, doc))
		if code != 200 {
			t.Fatalf("resume: %d %v", code, out)
		}
	}
	assertion("assistant")
	l = navAgents(t, e.h, e.ownerCookie, "inactive")
	if len(l.find("assistant")) != 0 || len(l.find("helper")) != 1 {
		t.Errorf("after resuming assistant: %+v", l.Agents)
	}
}

// TestHelperAgentsOfACharter: a helper agent is active while its
// team-lead permission is live, and inactive (ended, with the cause) when the
// permission was revoked or ran out.
func TestHelperAgentsOfACharter(t *testing.T) {
	e := setupAgentsServer(t)
	mint := func(hours int, worker string) string {
		raw, _ := json.Marshal(map[string]any{"rules": []string{"web-access"}, "max_workers": 3, "hours": hours, "reason": "test"})
		req := httptest.NewRequest("POST", "/api/charters", strings.NewReader(string(raw)))
		req.Header.Set("Authorization", "Bearer sup-6")
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if rec.Code != 201 {
			t.Fatalf("create charter: %d %v", rec.Code, out)
		}
		id := stringOf(out["id"])
		e.charterApprove(t, id)
		wraw, _ := json.Marshal(map[string]any{"name": worker})
		wreq := httptest.NewRequest("POST", "/api/charters/"+id+"/workers", strings.NewReader(string(wraw)))
		wreq.Header.Set("Authorization", "Bearer sup-6")
		wrec := httptest.NewRecorder()
		e.h.ServeHTTP(wrec, wreq)
		if wrec.Code != 201 {
			t.Fatalf("create worker: %d %s", wrec.Code, wrec.Body.String())
		}
		return id
	}
	live := mint(2, "wlive")

	l := navAgents(t, e.h, e.ownerCookie, "active")
	w := l.find("sup/wlive")
	if len(w) != 1 || w[0].Source != "worker" || w[0].Inactive || w[0].Charter != live || w[0].Href != "/charters/"+live {
		t.Fatalf("a live helper agent: %+v", w)
	}

	// The permission is revoked by a person: the helper agent is ended.
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/charters/"+live+"/revoke", nil)
	if code != 200 {
		t.Fatalf("revoke: %d %v", code, out)
	}
	l = navAgents(t, e.h, e.ownerCookie, "inactive")
	w = l.find("sup/wlive")
	if len(w) != 1 || w[0].Cause != "charter_revoked" || w[0].Status.State != "ended" || w[0].Status.By != "gracie" {
		t.Fatalf("a helper agent of a revoked permission: %+v", w)
	}
	if len(navAgents(t, e.h, e.ownerCookie, "active").find("sup/wlive")) != 0 {
		t.Error("the revoked helper agent is still listed as active")
	}

	// Another permission runs out.
	second := mint(1, "wexpire")
	if second == live {
		t.Fatal("same charter")
	}
	e.srv.SetSessionIdleForTest(100 * 365 * 24 * time.Hour)
	e.srv.SetNow(func() time.Time { return time.Now().Add(2 * time.Hour) })
	e.srv.SweepChartersForTest()
	l = navAgents(t, e.h, e.ownerCookie, "inactive")
	w = l.find("sup/wexpire")
	if len(w) != 1 || w[0].Cause != "charter_expired" || w[0].Status.State != "ended" || w[0].Status.At == 0 {
		t.Fatalf("a helper agent of an expired permission: %+v", w)
	}
}

// ---------------------------------------------------------------------------
// GET /api/attention

type navAttn struct {
	Inbox   int `json:"inbox"`
	Agents  int `json:"agents"`
	Rules   int `json:"rules"`
	People  int `json:"people"`
	Targets int `json:"targets"`
	Site    int `json:"site"`
}

// ---------------------------------------------------------------------------
// Pages

// Tests for the fixes of the 0.3.9 merge round: one admin rule for all of
// Site settings, a re-enrolled name that does not inherit the last-seen time,
// the requests of a config agent, and the reason and audit link of a removed
// agent.

// TestSiteRuleWithoutRolesBlock: with no roles block the bootstrap
// person is the one who sees and can use Site settings (the page, its API
// and the menu entry); a member gets 403 and no menu entry. Everything
// follows canSiteLocked.
func TestSiteRuleWithoutRolesBlock(t *testing.T) {
	e := setupAgentAdminServer(t)
	e.setPolicy(t, rolesNoRolesPolicyText)

	// gracie is the bootstrap person; alice and bob are members now.
	code, body, _ := navPage(t, e.h, e.ownerCookie, "/site")
	if code != 200 || !strings.Contains(body, `href="/site"`) {
		t.Errorf("bootstrap person: GET /site = %d, menu entry = %v, want 200 and an entry", code, strings.Contains(body, `href="/site"`))
	}
	if code, _ := navGet(t, e.h, e.ownerCookie, "/api/site/webhooks"); code != 200 {
		t.Errorf("bootstrap person: GET /api/site/webhooks = %d, want 200", code)
	}
	for who, cookie := range map[string]string{"alice": e.adminCookie, "bob": e.memberCookie} {
		code, body, _ := navPage(t, e.h, cookie, "/site")
		if code != http.StatusForbidden {
			t.Errorf("%s: GET /site = %d, want 403", who, code)
		}
		if strings.Contains(body, `href="/site"`) {
			t.Errorf("%s: the page has a Site settings link", who)
		}
		if code, out := navGet(t, e.h, cookie, "/api/site/webhooks"); code != 403 || out["error"] != "not_an_admin" {
			t.Errorf("%s: GET /api/site/webhooks = %d %v, want 403 not_an_admin", who, code, out)
		}
		if _, body, _ := navPage(t, e.h, cookie, "/settings"); strings.Contains(body, `href="/site"`) {
			t.Errorf("%s: Your settings links to Site settings", who)
		}
	}
	// The same rule gives the person the count on the menu.
	if code, out := navGet(t, e.h, e.ownerCookie, "/api/attention"); code != 200 || out["site"] == nil {
		t.Errorf("attention for the bootstrap person: %d %v", code, out)
	}
}

// TestSiteRuleWithRoles: an admin sees the entry, a member does not
// (the entry follows the rule, not a role string).
func TestSiteRuleWithRoles(t *testing.T) {
	e := setupAgentAdminServer(t)
	for who, want := range map[string]bool{"owner": true, "admin": true, "member": false} {
		cookie := map[string]string{"owner": e.ownerCookie, "admin": e.adminCookie, "member": e.memberCookie}[who]
		_, body, _ := navPage(t, e.h, cookie, "/settings")
		if got := strings.Contains(body, `href="/site"`); got != want {
			t.Errorf("%s: Site settings link = %v, want %v", who, got, want)
		}
	}
}
