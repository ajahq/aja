package server_test

import (
	"encoding/json"
	"github.com/ajahq/aja/internal/config"
	"github.com/ajahq/aja/internal/server"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// Tests for the automatic suspension of the agents that have not been used
// for too long: the sweep that suspends them, the clock it counts
// from (the last-seen time, the approval time), the audit event and the
// state file round trip, and the fact that the owner stays in charge (the
// resume gives the agent a fresh window).

// inactiveDay is one day, the unit of the inactivity window.
const inactiveDay = 24 * time.Hour

// inactiveEnv is the test environment: a server with the config agent
// "assistant" (token "assistant-9") and the bootstrap person (gracie) as
// the owner.
type inactiveEnv struct {
	*agentsEnv
	dir     string
	cfgPath string
}

// setupInactiveServer builds a server in dir (a fresh temp dir when dir is
// empty) with the config agent "assistant" (token "assistant-9") and the
// owner (gracie). mutate (nil: none) edits the config map before it is
// written, so a test can set policy.agent_inactive_days.
func setupInactiveServer(t *testing.T, dir string, mutate func(cfg map[string]any)) *inactiveEnv {
	t.Helper()
	if dir == "" {
		dir = t.TempDir()
	}

	// CA key.
	if err := writeOpenSSHKeyToDir(t, dir); err != nil {
		t.Fatal(err)
	}

	// Host key.
	hostKeyLine := newHostKeyLine(t)

	cfg := podCfg(dir, map[string]any{
		"assistant": map[string]any{"token_sha256": sha256Hex("assistant-9")},
	}, []string{hostKeyLine}, []string{"deploy"})
	if mutate != nil {
		mutate(cfg)
	}
	addPolicyConfig(t, cfg, dir, "", agentsPolicyText)
	cfgRaw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "poc.json")
	if err := os.WriteFile(cfgPath, cfgRaw, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.New(c)
	if err == nil {
		s.SetSessionIdleForTest(100 * 365 * 24 * time.Hour)
	}
	if err != nil {
		t.Fatal(err)
	}
	h := s.Routes()

	te := &testEnv{srv: s, regToken: s.RegistrationToken()}
	owner := registerSoftPasskey(t, te, h, "agt9-owner-cred-")
	ownerCookie := signinSoftPasskey(t, te, h, owner)

	return &inactiveEnv{
		agentsEnv: &agentsEnv{
			srv:         s,
			h:           h,
			owner:       owner,
			ownerCookie: ownerCookie,
			auditFile:   filepath.Join(dir, "audit.jsonl"),
		},
		dir:     dir,
		cfgPath: cfgPath,
	}
}

// inactiveStateDoc is the part of the state file the tests read: the
// last-seen times and the suspensions.
type inactiveStateDoc struct {
	LastSeen       map[string]string `json:"last_seen"`
	EnrolledAgents []struct {
		Name      string `json:"name"`
		Suspended *struct {
			By     string `json:"by"`
			At     int64  `json:"at"`
			Reason string `json:"reason"`
		} `json:"suspended"`
	} `json:"enrolled_agents"`
	SuspendedConfigAgents []struct {
		Name   string `json:"name"`
		By     string `json:"by"`
		At     int64  `json:"at"`
		Reason string `json:"reason"`
	} `json:"suspended_config_agents"`
}

// inactiveReadState reads the state file of the server.
func inactiveReadState(t *testing.T, e *inactiveEnv) *inactiveStateDoc {
	t.Helper()
	raw, err := os.ReadFile(e.srv.StateFile())
	if err != nil {
		t.Fatal(err)
	}
	var doc inactiveStateDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return &doc
}

// inactiveLastSeen returns the last-seen time of the agent from the state file
// (false when the agent has none).
func inactiveLastSeen(t *testing.T, e *inactiveEnv, name string) (time.Time, bool) {
	t.Helper()
	ts, ok := inactiveReadState(t, e).LastSeen[name]
	if !ok {
		return time.Time{}, false
	}
	tm, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		t.Fatalf("last_seen[%s] = %q: %v", name, ts, err)
	}
	return tm, true
}

// inactiveSuspended reports whether the agent is suspended, by the state file
// (the enrolled agents' and the config agents' suspensions).
func inactiveSuspended(t *testing.T, e *inactiveEnv, name string) bool {
	t.Helper()
	doc := inactiveReadState(t, e)
	for _, a := range doc.EnrolledAgents {
		if a.Name == name {
			return a.Suspended != nil
		}
	}
	for _, a := range doc.SuspendedConfigAgents {
		if a.Name == name {
			return true
		}
	}
	return false
}

// inactiveSuspendEvents counts the agent_suspended audit events of the agent.
func inactiveSuspendEvents(t *testing.T, e *inactiveEnv, name string) int {
	t.Helper()
	count := 0
	for _, ev := range e.agentAuditEvents(t, name) {
		if ev.Event == "agent_suspended" {
			count++
		}
	}
	return count
}

// ---------------------------------------------------------------------------
// The sweep

// TestInactiveEnrolledAgentUnused91DaysIsSuspended: an enrolled agent that was
// last seen 91 days ago is suspended by the sweep: its token is refused
// (401 agent_suspended), its pending requests are cancelled and the audit
// records the suspension (person "aja", reason "inactive").
func TestInactiveEnrolledAgentUnused91DaysIsSuspended(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	base := time.Now().Truncate(time.Second).Add(-91 * inactiveDay)
	e.srv.SetNow(func() time.Time { return base })

	// The agent joins and uses its token once: that is its last activity.
	e.enrollAgent(t, "helper", "helper-9")
	if code, out := e.agentCall(t, "GET", "/api/agent/pending", "helper-9"); code != 200 {
		t.Fatalf("agent call: %d %v", code, out)
	}
	// A pending request, so the suspension has something to cancel. It
	// outlives the idle period: one past its approval window is expired,
	// not cancelled.
	e.srv.SetApprovalWindowSecondsForTest(100 * 24 * 3600)
	code, id := e.sshReq(t, "helper-9")
	if code != 201 || id == "" {
		t.Fatalf("create pending request: %d %q", code, id)
	}
	if rec := e.srv.RequestForTest(id); rec == nil || rec.StateForTest() != "pending" {
		t.Fatalf("the request is not pending: %v", rec)
	}

	// 91 days later the sweep runs.
	e.srv.SetNow(func() time.Time { return base.Add(91 * inactiveDay) })
	e.srv.SweepInactiveAgentsForTest()

	// The token is refused.
	code, out := e.agentCall(t, "GET", "/api/agent/pending", "helper-9")
	if code != 401 || out["error"] != "agent_suspended" {
		t.Fatalf("suspended token: %d %v, want 401 agent_suspended", code, out)
	}
	// The pending request is cancelled with the cancel reason
	// "agent_suspended".
	rec := e.srv.RequestForTest(id)
	if rec == nil {
		t.Fatalf("request %s is gone", id)
	}
	if rec.StateForTest() != "cancelled" {
		t.Errorf("request state = %q, want cancelled", rec.StateForTest())
	}
	if reason := rec.CancelReasonForTest(); reason == nil || *reason != "agent_suspended" {
		t.Errorf("cancel reason = %v, want agent_suspended", reason)
	}
	// The audit event: person "aja", reason "inactive".
	var found bool
	for _, ev := range e.agentAuditEvents(t, "helper") {
		if ev.Event != "agent_suspended" {
			continue
		}
		found = true
		if strv(ev.Person) != "aja" {
			t.Errorf("audit person = %q, want aja", strv(ev.Person))
		}
		if strv(ev.CredentialName) != "inactive" {
			t.Errorf("audit reason = %q, want inactive", strv(ev.CredentialName))
		}
	}
	if !found {
		t.Error("no agent_suspended audit event for helper")
	}
	// The agent detail says why it was suspended.
	code, out, _ = enrollSessionReq(t, e.h, e.ownerCookie, "GET", "/api/agents/helper", nil)
	if code != 200 {
		t.Fatalf("agent detail: %d", code)
	}
	st, _ := out["status"].(map[string]any)
	if st == nil || st["state"] != "suspended" || st["reason"] != "inactive" || st["by"] != "aja" {
		t.Errorf("detail status = %v, want suspended/inactive/aja", st)
	}
	if out["inactive_days"] != float64(90) {
		t.Errorf("inactive_days = %v, want 90", out["inactive_days"])
	}
}

// TestInactiveAgentUnused89DaysIsNotSuspended: an agent that was last seen 89
// days ago is not suspended: its token still works.
func TestInactiveAgentUnused89DaysIsNotSuspended(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	base := time.Now().Truncate(time.Second).Add(-89 * inactiveDay)
	e.srv.SetNow(func() time.Time { return base })
	e.enrollAgent(t, "helper", "helper-9")
	if code, out := e.agentCall(t, "GET", "/api/agent/pending", "helper-9"); code != 200 {
		t.Fatalf("agent call: %d %v", code, out)
	}

	e.srv.SetNow(func() time.Time { return base.Add(89 * inactiveDay) })
	e.srv.SweepInactiveAgentsForTest()

	if inactiveSuspended(t, e, "helper") {
		t.Error("the agent was suspended after 89 days")
	}
	code, out := e.agentCall(t, "GET", "/api/agent/pending", "helper-9")
	if code != 200 {
		t.Errorf("the token of the active agent: %d %v, want 200", code, out)
	}
	if n := inactiveSuspendEvents(t, e, "helper"); n != 0 {
		t.Errorf("agent_suspended audit events = %d, want 0", n)
	}
}

// TestInactiveEnrolledAgentNeverSeen: an enrolled agent that never used its
// token is suspended 91 days after its approval (the approval is its last
// activity); an agent approved 10 days ago is not suspended.
func TestInactiveEnrolledAgentNeverSeen(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	base := time.Now().Truncate(time.Second).Add(-91 * inactiveDay)
	e.srv.SetNow(func() time.Time { return base })
	// Approved 91 days ago and never seen.
	e.enrollAgent(t, "old", "old-9")
	// Approved 10 days ago and never seen.
	e.srv.SetNow(func() time.Time { return base.Add(81 * inactiveDay) })
	e.enrollAgent(t, "new", "new-9")

	// The sweep runs 91 days after the first approval.
	e.srv.SetNow(func() time.Time { return base.Add(91 * inactiveDay) })
	e.srv.SweepInactiveAgentsForTest()

	if !inactiveSuspended(t, e, "old") {
		t.Error("the agent approved 91 days ago was not suspended")
	}
	if inactiveSuspended(t, e, "new") {
		t.Error("the agent approved 10 days ago was suspended")
	}
	code, out := e.agentCall(t, "GET", "/api/agent/pending", "old-9")
	if code != 401 || out["error"] != "agent_suspended" {
		t.Errorf("the token of the suspended agent: %d %v, want 401 agent_suspended", code, out)
	}
	code, out = e.agentCall(t, "GET", "/api/agent/pending", "new-9")
	if code != 200 {
		t.Errorf("the token of the active agent: %d %v, want 200", code, out)
	}
}

// TestInactiveAlreadySuspendedAgentIsNotSuspendedAgain: an agent that is
// already suspended is not suspended again: there is no second audit
// event.
func TestInactiveAlreadySuspendedAgentIsNotSuspendedAgain(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	base := time.Now().Truncate(time.Second).Add(-91 * inactiveDay)
	e.srv.SetNow(func() time.Time { return base })
	e.enrollAgent(t, "helper", "helper-9")
	if code, out := e.agentCall(t, "GET", "/api/agent/pending", "helper-9"); code != 200 {
		t.Fatalf("agent call: %d %v", code, out)
	}

	e.srv.SetNow(func() time.Time { return base.Add(91 * inactiveDay) })
	e.srv.SweepInactiveAgentsForTest()
	if !inactiveSuspended(t, e, "helper") {
		t.Fatal("the agent was not suspended")
	}
	// A second sweep changes nothing.
	e.srv.SweepInactiveAgentsForTest()
	e.srv.SweepInactiveAgentsForTest()

	if n := inactiveSuspendEvents(t, e, "helper"); n != 1 {
		t.Errorf("agent_suspended audit events = %d, want 1", n)
	}
}

// TestInactiveResumedAgentIsNotSuspendedAgain: after the owner resumes an
// agent that was suspended for being unused, the next sweep does not
// suspend it again: the resume is activity, so the agent gets a fresh
// window.
func TestInactiveResumedAgentIsNotSuspendedAgain(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	base := time.Now().Truncate(time.Second).Add(-91 * inactiveDay)
	e.srv.SetNow(func() time.Time { return base })
	e.enrollAgent(t, "helper", "helper-9")
	if code, out := e.agentCall(t, "GET", "/api/agent/pending", "helper-9"); code != 200 {
		t.Fatalf("agent call: %d %v", code, out)
	}
	e.srv.SetNow(func() time.Time { return base.Add(91 * inactiveDay) })
	e.srv.SweepInactiveAgentsForTest()
	if !inactiveSuspended(t, e, "helper") {
		t.Fatal("the agent was not suspended")
	}

	// The owner resumes it (passkey over the canonical resume document).
	code, doc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=helper&action=resume")
	if code != 200 {
		t.Fatalf("resume document: %d", code)
	}
	assertion := signDoc(t, e.owner, doc)
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/helper/resume", assertion)
	if code != 200 || out["status"] != "active" {
		t.Fatalf("resume: %d %v, want 200 active", code, out)
	}

	// The next sweep does not suspend it again.
	e.srv.SweepInactiveAgentsForTest()
	if inactiveSuspended(t, e, "helper") {
		t.Error("the resumed agent was suspended again by the next sweep")
	}
	// The resume starts a fresh window: the last-seen time is now.
	seen, ok := inactiveLastSeen(t, e, "helper")
	if !ok {
		t.Fatal("the resume did not record a last-seen time")
	}
	if want := base.Add(91 * inactiveDay); !seen.Equal(want) {
		t.Errorf("last seen after the resume = %s, want %s", seen, want)
	}
}

// TestInactiveLastSeenSurvivesARestart: the last-seen time is kept in the
// state file, so a restart neither resets the clock nor suspends an agent
// that was used recently.
func TestInactiveLastSeenSurvivesARestart(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	base := time.Now().Truncate(time.Second).Add(-91 * inactiveDay)
	e.srv.SetNow(func() time.Time { return base })
	e.enrollAgent(t, "helper", "helper-9")
	if code, out := e.agentCall(t, "GET", "/api/agent/pending", "helper-9"); code != 200 {
		t.Fatalf("agent call: %d %v", code, out)
	}
	before, ok := inactiveLastSeen(t, e, "helper")
	if !ok {
		t.Fatal("the state file has no last-seen time for helper")
	}

	// Restart the server from the same config and state file.
	s2 := mustServer(t, e.cfgPath)
	defer s2.Stop()
	env2 := &inactiveEnv{agentsEnv: &agentsEnv{srv: s2, h: s2.Routes()}, dir: e.dir, cfgPath: e.cfgPath}

	// The last-seen time came back with the state file.
	after, ok := inactiveLastSeen(t, env2, "helper")
	if !ok {
		t.Fatal("the restarted server has no last-seen time for helper")
	}
	if !after.Equal(before) {
		t.Errorf("last seen after the restart = %s, want %s", after, before)
	}

	// 89 days after the last call the agent is still active: the restart
	// did not reset the clock.
	s2.SetNow(func() time.Time { return base.Add(89 * inactiveDay) })
	s2.SweepInactiveAgentsForTest()
	if inactiveSuspended(t, env2, "helper") {
		t.Error("the agent was suspended after the restart (the clock was reset)")
	}

	// 91 days after the last call it is suspended.
	s2.SetNow(func() time.Time { return base.Add(91 * inactiveDay) })
	s2.SweepInactiveAgentsForTest()
	if !inactiveSuspended(t, env2, "helper") {
		t.Error("the agent was not suspended 91 days after its last call")
	}
}

// TestInactiveFeatureOffNeverSuspends: with policy.agent_inactive_days = 0 the
// feature is off: no agent is ever suspended for being unused.
func TestInactiveFeatureOffNeverSuspends(t *testing.T) {
	e := setupInactiveServer(t, "", func(cfg map[string]any) {
		cfg["policy"].(map[string]any)["agent_inactive_days"] = 0
	})
	base := time.Now().Truncate(time.Second).Add(-1000 * inactiveDay)
	e.srv.SetNow(func() time.Time { return base })
	e.enrollAgent(t, "helper", "helper-9")
	if code, out := e.agentCall(t, "GET", "/api/agent/pending", "helper-9"); code != 200 {
		t.Fatalf("agent call: %d %v", code, out)
	}

	e.srv.SetNow(func() time.Time { return base.Add(1000 * inactiveDay) })
	e.srv.SweepInactiveAgentsForTest()

	if inactiveSuspended(t, e, "helper") {
		t.Error("an agent was suspended although the feature is off")
	}
	if inactiveSuspended(t, e, "assistant") {
		t.Error("a config agent was suspended although the feature is off")
	}
	code, out := e.agentCall(t, "GET", "/api/agent/pending", "helper-9")
	if code != 200 {
		t.Errorf("the token of the agent: %d %v, want 200", code, out)
	}
}

// TestInactiveStandingSweeperSuspendsTheInactiveAgent: the sweep runs in the
// standing sweeper's tick, so an agent that has not been used for too long
// is suspended without anybody asking for it.
func TestInactiveStandingSweeperSuspendsTheInactiveAgent(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	base := time.Now().Truncate(time.Second).Add(-91 * inactiveDay)
	e.srv.SetNow(func() time.Time { return base })
	e.enrollAgent(t, "helper", "helper-9")
	if code, out := e.agentCall(t, "GET", "/api/agent/pending", "helper-9"); code != 200 {
		t.Fatalf("agent call: %d %v", code, out)
	}
	e.srv.SetNow(func() time.Time { return base.Add(91 * inactiveDay) })

	e.srv.SetStandingSweeperInterval(10 * time.Millisecond)
	e.srv.StartStandingSweeper()
	defer e.srv.Stop()

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if inactiveSuspended(t, e, "helper") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("the standing sweeper did not suspend the inactive agent")
}

// An agent's calls do not write the state file each time: the last-seen time
// is persisted at most once a minute.
func TestAuthenticateThrottlesLastSeenWrites(t *testing.T) {
	t.Parallel()
	env := setupK8sServer(t)
	base := time.Now()
	env.srv.SetNow(func() time.Time { return base })
	env.getK8sStatus(t, "req_none", env.token) // first call: persisted
	var writes atomic.Int32
	env.srv.SetStateWriteObserverForTest(func() { writes.Add(1) })
	for i := 0; i < 5; i++ {
		env.getK8sStatus(t, "req_none", env.token)
	}
	if n := writes.Load(); n != 0 {
		t.Fatalf("%d state writes within a minute, want 0", n)
	}
	env.srv.SetNow(func() time.Time { return base.Add(61 * time.Second) })
	env.getK8sStatus(t, "req_none", env.token)
	if n := writes.Load(); n != 1 {
		t.Fatalf("%d state writes after a minute, want 1", n)
	}
}

// TestReEnrolledNameHasNoOldLastSeen: removing an agent drops its
// last-seen time, so an agent that joins later under the same name does not
// show it, in memory or in the state file.
func TestReEnrolledNameHasNoOldLastSeen(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	e.enrollAgent(t, "helper", "helper-old")
	e.setPolicyNoAgent(t, "helper")
	if code, _ := e.agentCall(t, "GET", "/api/agent/pending", "helper-old"); code != 200 {
		t.Fatalf("a call of the old helper: %d", code)
	}
	if _, ok := inactiveLastSeen(t, e, "helper"); !ok {
		t.Fatal("the call did not record a last-seen time")
	}
	if l := navAgents(t, e.h, e.ownerCookie, "active"); l.find("helper")[0].LastSeen == "" {
		t.Fatal("the active helper has no last_seen before the removal")
	}
	if code, out := navRemove(t, e.agentsEnv, "helper", ""); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}
	if _, ok := inactiveLastSeen(t, e, "helper"); ok {
		t.Error("the state file keeps the last-seen time of a removed agent")
	}
	e.enrollAgent(t, "helper", "helper-new")
	for _, h := range navAgents(t, e.h, e.ownerCookie, "active").find("helper") {
		if h.LastSeen != "" {
			t.Errorf("the re-enrolled helper shows the old last-seen %q", h.LastSeen)
		}
	}
}
