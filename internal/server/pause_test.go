// Tests for the emergency pause: every way to get new access is refused
// while aja is paused, approving is refused (denying is not), what was
// already given is untouched, a pause survives a restart, anybody signed in
// may pause but only an admin may resume, both need the passkey, and both
// are audited and announced.

package server_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ajahq/aja/internal/grant"
	"github.com/ajahq/aja/internal/server"
)

const wantPausedMessage = "aja is paused by a person. No new requests are accepted. Do not retry until a person resumes it."

// pauseCtl drives the pause API as one signed-in person.
type pauseCtl struct {
	t      *testing.T
	h      http.Handler
	cookie string
	reg    *softPasskey
}

func (c *pauseCtl) get(path string) (int, map[string]any, []byte) {
	c.t.Helper()
	return enrollSessionReq(c.t, c.h, c.cookie, "GET", path, nil)
}

func (c *pauseCtl) post(path string, body any) (int, map[string]any, []byte) {
	c.t.Helper()
	return enrollSessionReq(c.t, c.h, c.cookie, "POST", path, body)
}

// state reads GET /api/pause: the rev of the next transition and, while
// paused, the start of the pause.
func (c *pauseCtl) state() (rev int, since int64) {
	c.t.Helper()
	code, out, _ := c.get("/api/pause")
	if code != 200 {
		c.t.Fatalf("GET /api/pause = %d %v", code, out)
	}
	r, _ := out["rev"].(float64)
	s, _ := out["since"].(float64)
	return int(r), int64(s)
}

// pauseBody is the pause request with a valid assertion over the pause
// document for reason, at the current rev.
func (c *pauseCtl) pauseBody(reason string) map[string]any {
	rev, _ := c.state()
	body := signDoc(c.t, c.reg, pauseDocBytes("pause", rev, reason, 0))
	body["reason"] = reason
	return body
}

// resumeBody is a valid resume assertion for the pause now in force.
func (c *pauseCtl) resumeBody() map[string]any {
	rev, since := c.state()
	return signDoc(c.t, c.reg, pauseDocBytes("resume", rev, "", since))
}

func (c *pauseCtl) pause(reason string) (int, map[string]any) {
	c.t.Helper()
	code, out, _ := c.post("/api/pause", c.pauseBody(reason))
	return code, out
}

func (c *pauseCtl) resume() (int, map[string]any) {
	c.t.Helper()
	code, out, _ := c.post("/api/pause/resume", c.resumeBody())
	return code, out
}

// pauseDocBytes is the document the passkey signs, written out by hand so a
// change to the server's bytes is caught.
func pauseDocBytes(action string, rev int, reason string, since int64) []byte {
	if action == "resume" {
		return []byte(fmt.Sprintf(`{"action":"resume","rev":%d,"since":%d}`, rev, since))
	}
	r, _ := json.Marshal(reason)
	return []byte(fmt.Sprintf(`{"action":"pause","rev":%d,"reason":%s}`, rev, r))
}

// requirePaused fails unless the response is the 409 paused refusal with the
// exact message an agent is told.
func requirePaused(t *testing.T, what string, code int, out map[string]any) {
	t.Helper()
	if code != http.StatusConflict || out["error"] != "paused" || out["message"] != wantPausedMessage {
		t.Fatalf("%s: %d %v, want 409 paused with the agent message", what, code, out)
	}
}

func pauseAuditEvents(t *testing.T, path string, names ...string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		var ev map[string]any
		if json.Unmarshal(line, &ev) != nil {
			continue
		}
		for _, n := range names {
			if ev["event"] == n {
				out = append(out, ev)
			}
		}
	}
	return out
}

// pauseEnv is the environment (an owner, an admin, a member) with the
// pause controls of each.
type pauseEnv struct {
	*agentAdminEnv
	owner, admin, member *pauseCtl
}

func setupPauseEnv(t *testing.T) *pauseEnv {
	t.Helper()
	e := setupAgentAdminServer(t)
	return &pauseEnv{
		agentAdminEnv: e,
		owner:         &pauseCtl{t, e.h, e.ownerCookie, e.owner},
		admin:         &pauseCtl{t, e.h, e.adminCookie, e.admin},
		member:        &pauseCtl{t, e.h, e.memberCookie, e.member},
	}
}

// TestPauseWhoMayPauseAndResume: any signed-in person may pause, only an
// admin (an owner is one) may resume, and the state says so.
func TestPauseWhoMayPauseAndResume(t *testing.T) {
	e := setupPauseEnv(t)

	code, out, _ := e.member.get("/api/pause")
	if code != 200 || out["paused"] != false || out["can_resume"] != false {
		t.Fatalf("member GET /api/pause = %d %v", code, out)
	}
	for name, c := range map[string]*pauseCtl{"owner": e.owner, "admin": e.admin} {
		if code, out, _ := c.get("/api/pause"); code != 200 || out["can_resume"] != true {
			t.Fatalf("%s GET /api/pause = %d %v, want can_resume", name, code, out)
		}
	}
	if code, _, _ := enrollSessionReq(t, e.h, "", "GET", "/api/pause", nil); code != 401 {
		t.Fatalf("GET /api/pause without a session = %d, want 401", code)
	}

	// The member pauses.
	code, _, raw := e.member.get("/api/pause/decision-document?action=pause&reason=bad+day")
	if code != 200 || !bytes.Equal(raw, pauseDocBytes("pause", 0, "bad day", 0)) {
		t.Fatalf("pause document = %d %q", code, raw)
	}
	if code, _, _ := e.admin.get("/api/pause/decision-document?action=resume"); code != 409 {
		t.Fatalf("resume document while not paused = %d, want 409", code)
	}
	if code, out := e.member.pause("bad day"); code != 200 || out["paused"] != true || out["by"] != "bob" || out["reason"] != "bad day" {
		t.Fatalf("member pause = %d %v", code, out)
	}
	code, out, _ = e.owner.get("/api/pause")
	if code != 200 || out["paused"] != true || out["by"] != "bob" || out["reason"] != "bad day" || out["since"] == nil {
		t.Fatalf("GET /api/pause = %d %v", code, out)
	}
	if code, out := e.owner.pause("again"); code != 409 || out["error"] != "already_paused" {
		t.Fatalf("second pause = %d %v, want 409 already_paused", code, out)
	}

	// The member cannot resume, nor fetch the resume document.
	if code, out := e.member.resume(); code != 403 || out["error"] != "not_an_admin" {
		t.Fatalf("member resume = %d %v, want 403 not_an_admin", code, out)
	}
	if code, _, _ := e.member.get("/api/pause/decision-document?action=resume"); code != 403 {
		t.Fatalf("member resume document = %d, want 403", code)
	}
	_, since := e.admin.state()
	code, _, raw = e.admin.get("/api/pause/decision-document?action=resume")
	if code != 200 || !bytes.Equal(raw, pauseDocBytes("resume", 1, "", since)) {
		t.Fatalf("resume document = %d %q", code, raw)
	}
	if code, out, _ := e.owner.get("/api/pause"); out["paused"] != true {
		t.Fatalf("member resume lifted the pause: %d %v", code, out)
	}

	// The admin resumes; resuming again is a conflict.
	if code, out := e.admin.resume(); code != 200 || out["paused"] != false {
		t.Fatalf("admin resume = %d %v", code, out)
	}
	if code, out := e.admin.resume(); code != 409 || out["error"] != "not_paused" {
		t.Fatalf("second resume = %d %v, want 409 not_paused", code, out)
	}

	// The owner can do both.
	if code, out := e.owner.pause("owner test"); code != 200 {
		t.Fatalf("owner pause = %d %v", code, out)
	}
	if code, out := e.owner.resume(); code != 200 {
		t.Fatalf("owner resume = %d %v", code, out)
	}
}

// TestPausePasskeyAndInputRefusals: both actions need the person's own
// passkey over the exact document, and the reason is checked.
func TestPausePasskeyAndInputRefusals(t *testing.T) {
	e := setupPauseEnv(t)
	m := e.member

	// No session, no CSRF header.
	if code, _, _ := enrollSessionReq(t, e.h, "", "POST", "/api/pause", m.pauseBody("x")); code != 401 {
		t.Errorf("pause without a session = %d, want 401", code)
	}
	req := httptest.NewRequest("POST", "/api/pause", strings.NewReader(charterMustJSON(t, m.pauseBody("x"))))
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: m.cookie})
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Errorf("pause without X-Aja = %d, want 403", rec.Code)
	}

	// The reason: required, at most 200 bytes, no control characters.
	for name, reason := range map[string]string{
		"empty": "", "too long": strings.Repeat("a", 201), "newline": "a\nb", "escape": "a\x1bb",
		"too many characters": strings.Repeat("é", 201), "bidi override": "ok \u202eevil", "bidi isolate": "ok \u2066x",
	} {
		body := m.pauseBody("ok")
		body["reason"] = reason
		if code, out, _ := m.post("/api/pause", body); code != 400 || out["error"] != "reason" {
			t.Errorf("reason %s: %d %v, want 400 reason", name, code, out)
		}
		if code, _, _ := m.get("/api/pause/decision-document?action=pause&reason=" + url.QueryEscape(reason)); code != 400 {
			t.Errorf("document with reason %s = %d, want 400", name, code)
		}
	}
	// 200 characters, though 400 bytes: the limit counts characters.
	if code, _ := m.pause(strings.Repeat("é", 200)); code != 200 {
		t.Fatalf("a 200 character reason = %d, want 200", code)
	}
	if code, _ := e.owner.resume(); code != 200 {
		t.Fatal("resume failed")
	}
	// The member used their one pause: an owner clears the flag.
	if code, out := signedAction(t, e.h, e.owner.cookie, e.owner.reg, "/api/people/bob/pause-flag/decision-document", "/api/people/bob/pause-flag/clear"); code != 200 {
		t.Fatalf("clear the pause flag = %d %v", code, out)
	}

	// No assertion, an assertion over another document, another reason,
	// another person's passkey.
	rev, _ := m.state()
	noAssertion := map[string]any{"reason": "x"}
	if code, out, _ := m.post("/api/pause", noAssertion); code != 403 || out["error"] != "passkey" {
		t.Errorf("pause without an assertion = %d %v, want 403 passkey", code, out)
	}
	wrongDoc := signDoc(t, m.reg, pauseDocBytes("resume", rev, "", 0))
	wrongDoc["reason"] = "x"
	if code, out, _ := m.post("/api/pause", wrongDoc); code != 403 || out["error"] != "passkey" {
		t.Errorf("pause signed over the resume document = %d %v, want 403 passkey", code, out)
	}
	otherReason := signDoc(t, m.reg, pauseDocBytes("pause", rev, "other", 0))
	otherReason["reason"] = "x"
	if code, out, _ := m.post("/api/pause", otherReason); code != 403 || out["error"] != "passkey" {
		t.Errorf("pause signed over another reason = %d %v, want 403 passkey", code, out)
	}
	theirs := signDoc(t, e.owner.reg, pauseDocBytes("pause", rev, "x", 0))
	theirs["reason"] = "x"
	if code, out, _ := m.post("/api/pause", theirs); code != 403 || out["error"] != "passkey" {
		t.Errorf("pause with another person's passkey = %d %v, want 403 passkey", code, out)
	}
	if code, out, _ := e.owner.get("/api/pause"); out["paused"] != false {
		t.Fatalf("a refused pause paused aja: %d %v", code, out)
	}

	// The same for resume (as the admin).
	if code, _ := e.member.pause("x"); code != 200 {
		t.Fatal("pause failed")
	}
	a := e.admin
	rev, since := a.state()
	for name, body := range map[string]any{
		"none":               map[string]any{},
		"the pause document": signDoc(t, a.reg, pauseDocBytes("pause", rev, "x", 0)),
		"another passkey":    signDoc(t, e.owner.reg, pauseDocBytes("resume", rev, "", since)),
		"the wrong rev":      signDoc(t, a.reg, pauseDocBytes("resume", rev-1, "", since)),
		"the wrong since":    signDoc(t, a.reg, pauseDocBytes("resume", rev, "", since+1)),
	} {
		if code, out, _ := a.post("/api/pause/resume", body); code != 403 || out["error"] != "passkey" {
			t.Errorf("resume with %s = %d %v, want 403 passkey", name, code, out)
		}
	}
	if code, out, _ := e.owner.get("/api/pause"); out["paused"] != true {
		t.Fatalf("a refused resume lifted the pause: %d %v", code, out)
	}
	if code, _, _ := enrollSessionReq(t, e.h, "", "POST", "/api/pause/resume", map[string]any{}); code != 401 {
		t.Errorf("resume without a session = %d, want 401", code)
	}
}

// TestPauseRefusesEveryCreationPath: while paused every route that creates a
// request, a charter, a helper agent or a join request answers 409 paused,
// whatever the body, and works again after the resume. A member paused it.
func TestPauseRefusesEveryCreationPath(t *testing.T) {
	e := setupPauseEnv(t)
	joins := 0
	enrolBody := func() string {
		joins++
		n := strconv.Itoa(joins)
		return charterMustJSON(t, enrollBody("paused-joiner-"+n, "paused-joiner-token-"+n))
	}
	routes := []struct{ name, path, token, body string }{
		{"ssh request", "/api/requests", "assistant-8", "{}"},
		{"k8s request", "/api/k8s/requests", "assistant-8", "{}"},
		{"aws request", "/api/aws/requests", "assistant-8", "{}"},
		{"charter request", "/api/charters", "assistant-8", "{}"},
		{"worker request", "/api/charters/chr_x/workers", "assistant-8", "{}"},
		// A join request has no identity: a well-formed body is needed to
		// learn the state, a junk body still gets its 400.
		{"agent enrolment", "/api/agents/enroll", "", "enrol"},
	}
	try := func(path, token, body string) (int, map[string]any) {
		if body == "enrol" {
			body = enrolBody()
		}
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.RemoteAddr = "10.9.0.1:4000"
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	for _, rt := range routes {
		if code, out := try(rt.path, rt.token, rt.body); code == 409 && out["error"] == "paused" {
			t.Errorf("%s refused as paused before the pause", rt.name)
		}
	}
	if code, out := e.member.pause("incident"); code != 200 {
		t.Fatalf("pause = %d %v", code, out)
	}
	for _, rt := range routes {
		code, out := try(rt.path, rt.token, rt.body)
		requirePaused(t, rt.name, code, out)
	}
	if code, out := try("/api/agents/enroll", "", "{}"); code != 400 {
		t.Errorf("junk join request while paused = %d %v, want 400", code, out)
	}
	// A bad token is still unauthorized: the pause tells nothing to a caller
	// that is nobody.
	if code, out := try("/api/requests", "wrong", "{}"); code != 401 {
		t.Errorf("unknown token while paused = %d %v, want 401", code, out)
	}
	// Nothing was stored.
	// Join request 1 was made before the pause; the ones after it were not stored.
	if _, _, raw := e.owner.get("/api/agents/enrollments"); strings.Contains(string(raw), "paused-joiner-2") {
		t.Errorf("a join request was stored while paused: %s", raw)
	}
	// The refusal is audited for the agent, at most once a minute.
	refused := 0
	for _, ev := range pauseAuditEvents(t, e.auditFile, "request_refused") {
		if ev["error"] == "paused" {
			refused++
		}
	}
	if refused == 0 {
		t.Error("no request_refused audit event with error paused")
	}

	if code, _ := e.admin.resume(); code != 200 {
		t.Fatal("resume failed")
	}
	if code, id := e.sshReq(t, "assistant-8"); code != 201 || id == "" {
		t.Fatalf("ssh request after the resume = %d", code)
	}
	if code, _ := enrollPost(t, e.h, "10.9.0.2", enrollBody("later", "later-token")); code != 202 {
		t.Fatalf("enrol after the resume = %d", code)
	}
}

// TestPauseSSHPendingApproveRefusedDenyWorks: a request waiting when aja is
// paused cannot be approved (and says why), can be denied, and is approved
// after the resume. Access already issued keeps working.
func TestPauseSSHPendingApproveRefusedDenyWorks(t *testing.T) {
	e := setupPauseEnv(t)

	issued := ""
	if code, id := e.sshReq(t, "assistant-8"); code != 201 {
		t.Fatalf("request: %d", code)
	} else {
		issued = id
	}
	grantOf := func(id string) []byte {
		_, _, raw := e.owner.get("/api/requests/" + id + "/grant")
		return raw
	}
	approve := func(c *pauseCtl, id string) (int, map[string]any) {
		d := sha256.Sum256(grantOf(id))
		code, out, _ := c.post("/api/requests/"+id+"/approve", buildAssertionChallenge(t, c.reg, c.reg.credID, d[:]))
		return code, out
	}
	if code, out := approve(e.owner, issued); code != 200 || out["state"] != "approved" {
		t.Fatalf("approve before the pause = %d %v", code, out)
	}
	_, pendingA := e.sshReq(t, "assistant-8")
	_, pendingB := e.sshReq(t, "assistant-8")

	if code, out := e.member.pause("incident"); code != 200 {
		t.Fatalf("pause = %d %v", code, out)
	}

	// Approving is refused, by anyone, with the reason; the request waits.
	for name, c := range map[string]*pauseCtl{"owner": e.owner, "admin": e.admin, "member": e.member} {
		code, out := approve(c, pendingA)
		requirePaused(t, name+" approve", code, out)
	}
	code, out := e.agentCall(t, "GET", "/api/requests/"+pendingA, "assistant-8")
	if code != 200 || out["state"] != "pending" {
		t.Fatalf("pending request after a refused approve = %d %v", code, out)
	}

	// Denying still works.
	d := sha256.Sum256(grantOf(pendingB))
	code, out, _ = e.owner.post("/api/requests/"+pendingB+"/deny", buildAssertionChallenge(t, e.owner.reg, e.owner.reg.credID, grant.DenyChallenge(d[:])))
	if code != 200 || out["state"] != "denied" {
		t.Fatalf("deny while paused = %d %v", code, out)
	}

	// The access issued before the pause is untouched.
	code, out = e.agentCall(t, "GET", "/api/requests/"+issued, "assistant-8")
	if code != 200 || out["state"] != "approved" || out["certificate"] == nil {
		t.Fatalf("issued access after the pause = %d %v", code, out)
	}

	// After the resume the waiting request can be approved.
	if code, _ := e.admin.resume(); code != 200 {
		t.Fatal("resume failed")
	}
	if code, out := approve(e.owner, pendingA); code != 200 || out["state"] != "approved" {
		t.Fatalf("approve after the resume = %d %v", code, out)
	}
}

// TestPauseNotStoredWhenPausedInTheWindow: a pause that begins after the
// early check, in the window before the request is stored, still refuses it.
func TestPauseNotStoredWhenPausedInTheWindow(t *testing.T) {
	e := setupPauseEnv(t)
	e.srv.SetSubmitTestHook(func() { e.srv.PauseForTest("bob", "race") })
	body := map[string]any{
		"host": "web1", "login": "deploy", "public_key": agentsAgentPubLine,
		"ttl_seconds": 600, "command": "echo hello", "reason": "testing",
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/requests", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer assistant-8")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	var got map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	requirePaused(t, "request paused in the window", rec.Code, got)
	stored, _ := os.ReadFile(e.srv.StateFile())
	var sd struct {
		Requests map[string]json.RawMessage `json:"requests"`
	}
	if err := json.Unmarshal(stored, &sd); err != nil {
		t.Fatal(err)
	}
	if len(sd.Requests) != 0 {
		t.Fatalf("%d requests stored by a request refused as paused", len(sd.Requests))
	}
}

// TestPauseEnrolmentPendingApproveRefusedDenyWorks: a join request waiting
// when aja is paused is not approved (no new agent appears); it can be denied.
func TestPauseEnrolmentPendingApproveRefusedDenyWorks(t *testing.T) {
	e := setupPauseEnv(t)
	join := func(ip, name string) string {
		code, out := enrollPost(t, e.h, ip, enrollBody(name, name+"-token"))
		if code != 202 {
			t.Fatalf("enrol %s: %d %v", name, code, out)
		}
		return out["id"].(string)
	}
	one, two := join("10.8.0.1", "joiner-one"), join("10.8.0.2", "joiner-two")

	if code, out := e.member.pause("incident"); code != 200 {
		t.Fatalf("pause = %d %v", code, out)
	}
	doc := enrollDocument(t, e.h, e.ownerCookie, one)
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/enrollments/"+one+"/approve", signDoc(t, e.owner.reg, doc))
	requirePaused(t, "approve enrolment", code, out)
	if e.agentAdminEnrolledExists(t, "joiner-one") {
		t.Fatal("an agent was enrolled while paused")
	}
	if code, out, _ := e.sessionPost(t, e.adminCookie, "/api/agents/enrollments/"+two+"/deny", nil); code != 200 {
		t.Fatalf("deny enrolment while paused = %d %v", code, out)
	}

	if code, _ := e.admin.resume(); code != 200 {
		t.Fatal("resume failed")
	}
	code, out, _ = e.sessionPost(t, e.ownerCookie, "/api/agents/enrollments/"+one+"/approve", signDoc(t, e.owner.reg, doc))
	if code != 200 || !e.agentAdminEnrolledExists(t, "joiner-one") {
		t.Fatalf("approve enrolment after the resume = %d %v", code, out)
	}
}

// TestPauseSurvivesRestart: the pause is in the state file; a server started
// on it is still paused, and a resume survives too.
func TestPauseSurvivesRestart(t *testing.T) {
	env := setupAWSServer(t)
	cookie := signinSoftPasskey(t, env.te, env.h, env.reg)
	c := &pauseCtl{t, env.h, cookie, env.reg}
	if code, out := c.pause("overnight"); code != 200 {
		t.Fatalf("pause = %d %v", code, out)
	}

	restart := func() *server.Server {
		s, err := server.New(env.cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Stop)
		return s
	}
	s2 := restart()
	code, out := env.post2(t, s2.Routes(), env.body(nil), env.token)
	requirePaused(t, "aws request after a restart", code, out)

	// The restarted server reports the same pause to a signed-in person.
	cookie2 := signinSoftPasskey(t, &testEnv{srv: s2, regToken: s2.RegistrationToken()}, s2.Routes(), env.reg)
	c2 := &pauseCtl{t, s2.Routes(), cookie2, env.reg}
	if code, out, _ := c2.get("/api/pause"); code != 200 || out["paused"] != true || out["reason"] != "overnight" || out["by"] != "gracie" {
		t.Fatalf("GET /api/pause after a restart = %d %v", code, out)
	}
	if code, out := c2.resume(); code != 200 {
		t.Fatalf("resume = %d %v", code, out)
	}
	s2.Stop()
	s3 := restart()
	if code, out := env.post2(t, s3.Routes(), env.body(nil), env.token); code != 201 {
		t.Fatalf("aws request after a resume and a restart = %d %v", code, out)
	}
}

func (env *awsEnv) post2(t *testing.T, h http.Handler, body map[string]any, token string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/aws/requests", strings.NewReader(charterMustJSON(t, body)))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// TestPauseAWS: AWS requests are refused while paused, a waiting one cannot
// be approved but can be denied, and credentials already issued stay.
func TestPauseAWS(t *testing.T) {
	env := setupAWSServer(t)
	issued := env.create(t)
	if code, out := env.approve(t, issued); code != 200 || out["state"] != "approved" {
		t.Fatalf("approve = %d %v", code, out)
	}
	waiting, toDeny := env.create(t), env.create(t)
	env.srv.PauseForTest("gracie", "incident")

	code, out := env.post(t, env.body(nil), env.token)
	requirePaused(t, "aws request", code, out)
	code, out = env.approve(t, waiting)
	requirePaused(t, "aws approve", code, out)
	if st := env.srv.RequestForTest(waiting).StateForTest(); st != "pending" {
		t.Fatalf("refused approve left the request %s, want pending", st)
	}
	d := sha256.Sum256(env.grant(t, toDeny))
	raw, _ := json.Marshal(buildAssertionChallenge(t, env.reg, env.reg.credID, grant.DenyChallenge(d[:])))
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/requests/"+toDeny+"/deny", strings.NewReader(string(raw))))
	if rec.Code != 200 {
		t.Fatalf("deny while paused = %d %s", rec.Code, rec.Body.String())
	}
	// The credentials issued before the pause are still served.
	if code, out := env.getK8sStatus(t, issued, env.token); code != 200 || out["state"] != "approved" {
		t.Fatalf("issued AWS access after the pause = %d %v", code, out)
	}
	env.srv.ResumeForTest()
	if code, out := env.approve(t, waiting); code != 200 || out["state"] != "approved" {
		t.Fatalf("approve after the resume = %d %v", code, out)
	}

	// A pause that begins in the window before the store refuses the request.
	env.srv.SetSubmitTestHook(func() { env.srv.PauseForTest("gracie", "race") })
	code, out = env.post(t, env.body(nil), env.token)
	requirePaused(t, "aws request paused in the window", code, out)
	env.srv.SetSubmitTestHook(nil)
	env.srv.ResumeForTest()
}

// TestPauseK8s: Kubernetes requests are refused while paused, in the early
// check and in the window before the store, and a waiting one cannot be
// approved.
func TestPauseK8s(t *testing.T) {
	env := setupK8sServer(t)
	code, out := env.k8sRequest(t, k8sBody(nil), env.token)
	if code != 201 {
		t.Fatalf("k8s request = %d %v", code, out)
	}
	waiting := out["id"].(string)
	env.srv.PauseForTest("gracie", "incident")

	code, out = env.k8sRequest(t, k8sBody(nil), env.token)
	requirePaused(t, "k8s request", code, out)
	code, out = env.approveK8s(t, waiting)
	requirePaused(t, "k8s approve", code, out)
	if st := env.srv.RequestForTest(waiting).StateForTest(); st != "pending" {
		t.Fatalf("refused approve left the request %s, want pending", st)
	}
	env.srv.ResumeForTest()

	env.srv.SetSubmitTestHook(func() { env.srv.PauseForTest("gracie", "race") })
	code, out = env.k8sRequest(t, k8sBody(nil), env.token)
	requirePaused(t, "k8s request paused in the window", code, out)
	env.srv.SetSubmitTestHook(nil)
	env.srv.ResumeForTest()
	if code, out := env.approveK8s(t, waiting); code != 200 {
		t.Fatalf("approve after the resume = %d %v", code, out)
	}
}

// TestPauseCharterAndWorkers: a pending charter cannot be approved while
// paused (it can be denied), no helper agent can be minted from an active
// charter, and a helper that exists cannot request anything new.
func TestPauseCharterAndWorkers(t *testing.T) {
	env := setupAWSServer(t)
	cookie := signinSoftPasskey(t, env.te, env.h, env.reg)
	newCharter := func() string {
		code, out := env.call(t, "POST", "/api/charters", awsArchitectToken, map[string]any{
			"rules": []string{"aws-charter"}, "max_workers": 2, "hours": 1, "reason": "pause test",
		})
		if code != 201 && code != 200 {
			t.Fatalf("create charter = %d %v", code, out)
		}
		return out["id"].(string)
	}
	te := *env.te
	te.token = awsArchitectToken
	decide := func(id, path string, challenge func([]byte) []byte) (int, map[string]any) {
		doc := getCharterDocument(t, &te, env.h, id)
		d := sha256.Sum256(doc)
		body := buildAssertionChallenge(t, env.reg, env.reg.credID, challenge(d[:]))
		code, out, _ := enrollSessionReq(t, env.h, cookie, "POST", "/api/charters/"+id+"/"+path, body)
		return code, out
	}
	charterChallenge := func(d []byte) []byte { return grant.CharterChallenge(d) }
	denyChallenge := func(d []byte) []byte { return grant.DenyChallenge(d) }

	active, pending, toDeny := newCharter(), newCharter(), newCharter()
	if code, out := decide(active, "approve", charterChallenge); code != 200 {
		t.Fatalf("approve charter = %d %v", code, out)
	}
	if code, out := env.call(t, "POST", "/api/charters/"+active+"/workers", awsArchitectToken, map[string]any{"name": "w1"}); code != 201 {
		t.Fatalf("worker = %d %v", code, out)
	}
	env.srv.PauseForTest("gracie", "incident")

	code, out := decide(pending, "approve", charterChallenge)
	requirePaused(t, "approve charter", code, out)
	if st := getCharterState(t, env, cookie, pending); st != "pending" {
		t.Fatalf("charter after a refused approve = %s, want pending", st)
	}
	if code, out := decide(toDeny, "deny", denyChallenge); code != 200 {
		t.Fatalf("deny charter while paused = %d %v", code, out)
	}
	code, out = env.call(t, "POST", "/api/charters/"+active+"/workers", awsArchitectToken, map[string]any{"name": "w2"})
	requirePaused(t, "mint a worker", code, out)
	code, out = env.call(t, "POST", "/api/charters", awsArchitectToken, map[string]any{"rules": []string{"aws-charter"}, "max_workers": 1, "hours": 1, "reason": "x"})
	requirePaused(t, "create a charter", code, out)

	env.srv.ResumeForTest()
	if code, out := decide(pending, "approve", charterChallenge); code != 200 {
		t.Fatalf("approve charter after the resume = %d %v", code, out)
	}
	if code, out := env.call(t, "POST", "/api/charters/"+active+"/workers", awsArchitectToken, map[string]any{"name": "w2"}); code != 201 {
		t.Fatalf("worker after the resume = %d %v", code, out)
	}
}

func getCharterState(t *testing.T, env *awsEnv, cookie, id string) string {
	t.Helper()
	code, out, _ := enrollSessionReq(t, env.h, cookie, "GET", "/api/charters/"+id, nil)
	if code != 200 {
		t.Fatalf("GET charter = %d %v", code, out)
	}
	s, _ := out["state"].(string)
	return s
}

// TestPauseAgentApprover: an agent that approves for a team cannot approve
// while paused either; the request waits, and the agent can approve after
// the resume. The pause and the resume reach the notification channel and
// the audit (no assertion or secret in it).
func TestPauseAgentApproverNotifyAndAudit(t *testing.T) {
	type note struct{ title, priority, body string }
	var mu sync.Mutex
	var notes []note
	ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		notes = append(notes, note{r.Header.Get("Title"), r.Header.Get("Priority"), string(b)})
		mu.Unlock()
		w.WriteHeader(200)
	}))
	defer ntfy.Close()

	e := newAgentDecisionEnv(t, ntfy.URL)
	h := e.srv.Routes()
	cookie := signinSoftPasskey(t, e.audit, h, e.reg)
	c := &pauseCtl{t, h, cookie, e.reg}

	id, grantBytes := e.createRequest(t, "assistant-token", "deploy")
	if code, out := c.pause("agent test"); code != 200 {
		t.Fatalf("pause = %d %v", code, out)
	}
	digest := sha256.Sum256(grantBytes)
	sig := signDecision(t, e.edPriv, "approve", digest[:])
	code, out := e.postDecision(t, "reviewer-token", id, "approve", sig)
	requirePaused(t, "agent approve", code, out)

	// Creation is refused for the agent too.
	body := charterMustJSON(t, map[string]any{"host": "web1", "login": "deploy", "public_key": e.agentPub, "ttl_seconds": 600, "command": "x", "reason": "y"})
	req := httptest.NewRequest("POST", "/api/requests", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer assistant-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var got map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	requirePaused(t, "agent create", rec.Code, got)

	if code, out := c.resume(); code != 200 {
		t.Fatalf("resume = %d %v", code, out)
	}
	if code, out := e.postDecision(t, "reviewer-token", id, "approve", sig); code != 200 {
		t.Fatalf("agent approve after the resume = %d %v", code, out)
	}

	// Audit: who and why, in order, and nothing of the assertion.
	evs := pauseAuditEvents(t, e.srv.AuditFile(), "site_paused", "site_resumed")
	if len(evs) != 2 || evs[0]["event"] != "site_paused" || evs[1]["event"] != "site_resumed" {
		t.Fatalf("audit events = %v", evs)
	}
	if evs[0]["rev"] != float64(0) || evs[1]["rev"] != float64(1) || evs[1]["paused_by"] != "gracie" || evs[1]["reason"] != "agent test" {
		t.Errorf("audit rev and paused_by = %v", evs)
	}
	if evs[0]["person"] != "gracie" || evs[0]["reason"] != "agent test" || evs[1]["person"] != "gracie" {
		t.Errorf("audit fields = %v", evs)
	}
	raw, _ := os.ReadFile(e.srv.AuditFile())
	for _, secret := range []string{"client_data_json", "authenticator_data", "signature"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Errorf("audit file contains %q", secret)
		}
	}

	// Notification: the pause and the resume each reach the ntfy channel.
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		var paused, resumed bool
		for _, n := range notes {
			if n.title == "aja: paused" && strings.Contains(n.body, "gracie paused all new requests: agent test") && n.priority == "high" {
				paused = true
			}
			if n.title == "aja: resumed" && strings.Contains(n.body, "gracie resumed aja") {
				resumed = true
			}
		}
		mu.Unlock()
		if paused && resumed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("ntfy notes = %v, want a paused and a resumed note", notes)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestPauseSignaturesAreGoodForOneTransitionOnly: a pause or resume that was
// signed once cannot be replayed after a later change of the state; the rev
// in the document moves on with every pause and every resume, and it
// survives a restart.
func TestPauseSignaturesAreGoodForOneTransitionOnly(t *testing.T) {
	e := setupPauseEnv(t)
	a := e.admin

	// Pause 1, signed once and kept.
	pause1 := a.pauseBody("first")
	if code, out, _ := a.post("/api/pause", pause1); code != 200 {
		t.Fatalf("pause = %d %v", code, out)
	}
	// Resume 1, signed once and kept.
	resume1 := a.resumeBody()
	if code, out, _ := a.post("/api/pause/resume", resume1); code != 200 {
		t.Fatalf("resume = %d %v", code, out)
	}

	// Replaying the pause (same body, same assertion) does not pause aja.
	if code, out, _ := a.post("/api/pause", pause1); code != 403 || out["error"] != "passkey" {
		t.Fatalf("replayed pause = %d %v, want 403 passkey", code, out)
	}
	if _, out, _ := a.get("/api/pause"); out["paused"] != false || out["rev"] != float64(2) {
		t.Fatalf("state after a replayed pause = %v, want not paused at rev 2", out)
	}

	// Pause again, properly. The old resume cannot lift it.
	if code, out := a.pause("second"); code != 200 {
		t.Fatalf("second pause = %d %v", code, out)
	}
	if code, out, _ := a.post("/api/pause/resume", resume1); code != 403 || out["error"] != "passkey" {
		t.Fatalf("replayed resume = %d %v, want 403 passkey", code, out)
	}
	if _, out, _ := a.get("/api/pause"); out["paused"] != true || out["reason"] != "second" {
		t.Fatalf("a replayed resume lifted the pause: %v", out)
	}
	if code, out := a.resume(); code != 200 {
		t.Fatalf("resume = %d %v", code, out)
	}
	if _, out, _ := a.get("/api/pause"); out["rev"] != float64(4) {
		t.Fatalf("rev = %v, want 4 after two pauses and two resumes", out["rev"])
	}
}

// TestPauseRevSurvivesRestart: the rev is in the state file, so a signature
// from before a restart stays useless after it.
func TestPauseRevSurvivesRestart(t *testing.T) {
	env := setupAWSServer(t)
	c := &pauseCtl{t, env.h, signinSoftPasskey(t, env.te, env.h, env.reg), env.reg}
	old := c.pauseBody("before")
	if code, out := c.pause("before"); code != 200 {
		t.Fatalf("pause = %d %v", code, out)
	}
	oldResume := c.resumeBody()
	if code, out := c.resume(); code != 200 {
		t.Fatalf("resume = %d %v", code, out)
	}
	env.srv.Stop()
	s2, err := server.New(env.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s2.Stop)
	c2 := &pauseCtl{t, s2.Routes(), signinSoftPasskey(t, &testEnv{srv: s2, regToken: s2.RegistrationToken()}, s2.Routes(), env.reg), env.reg}
	if rev, _ := c2.state(); rev != 2 {
		t.Fatalf("rev after a restart = %d, want 2", rev)
	}
	if code, out, _ := c2.post("/api/pause", old); code != 403 || out["error"] != "passkey" {
		t.Fatalf("pause replayed after a restart = %d %v, want 403", code, out)
	}
	if code, _ := c2.pause("after"); code != 200 {
		t.Fatal("pause after a restart failed")
	}
	if code, out, _ := c2.post("/api/pause/resume", oldResume); code != 403 {
		t.Fatalf("resume replayed after a restart = %d %v, want 403", code, out)
	}
}

// TestPauseHoldsWhenTheStateCannotBeSaved: a pause is a brake, so it takes
// effect even when the state file cannot be written. The answer and the audit
// say it is not saved; a failed resume leaves aja paused.
func TestPauseHoldsWhenTheStateCannotBeSaved(t *testing.T) {
	env := setupAWSServer(t)
	c := &pauseCtl{t, env.h, signinSoftPasskey(t, env.te, env.h, env.reg), env.reg}

	// The state file path becomes a directory: every write fails.
	state := env.srv.StateFile()
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	code, out := c.pause("disk full")
	if code != 200 || out["paused"] != true || out["persisted"] != false {
		t.Fatalf("pause with an unwritable state = %d %v, want 200 paused, persisted false", code, out)
	}
	code, refused := env.post(t, env.body(nil), env.token)
	requirePaused(t, "aws request after an unsaved pause", code, refused)
	evs := pauseAuditEvents(t, env.audit, "site_paused")
	if len(evs) != 1 || evs[0]["error"] != "state_not_saved" {
		t.Fatalf("audit = %v, want one site_paused with error state_not_saved", evs)
	}

	// A resume that cannot be saved leaves aja paused.
	if code, out := c.resume(); code != 500 {
		t.Fatalf("resume with an unwritable state = %d %v, want 500", code, out)
	}
	if _, out, _ := c.get("/api/pause"); out["paused"] != true {
		t.Fatalf("a failed resume lifted the pause: %v", out)
	}
	if got := pauseAuditEvents(t, env.audit, "site_resumed"); len(got) != 0 {
		t.Fatalf("a failed resume was audited: %v", got)
	}

	// The disk heals; the resume works and is saved.
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	if code, out := c.resume(); code != 200 {
		t.Fatalf("resume after the disk healed = %d %v", code, out)
	}
}
