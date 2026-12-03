package server_test

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Tests for the per-agent request limits and for the audit of every
// cancelled request (0.3.20): the cap on open requests, the request rate
// limit, and one `cancelled` event per request on every path that ends a
// pending request without a decision.

// limitsPolicy is labelsPolicy plus an allow rule for agents labelled bot, so
// a bot's request is approved at once (a certificate valid for its ttl).
const limitsPolicy = labelsPolicy + `rule "bot-allow" {
  decision = "allow"
  agents   = ["label:bot"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["echo hello"]
  }
  max_ttl = "30m"
}
`

// limitsClock is a clock a test moves forward.
type limitsClock struct{ off atomic.Int64 }

func (c *limitsClock) now() time.Time { return time.Now().Add(time.Duration(c.off.Load())) }
func (c *limitsClock) advance(d time.Duration) {
	c.off.Add(int64(d))
}

// limitsEnv is the labels environment (config agent "assistant", labelled ci
// and web: its requests wait for approval) with the request limits set and a
// clock the test moves. A limit of 0 is off.
func limitsEnv(t *testing.T, openCap, perMinute, burst int) (*agentAdminEnv, *limitsClock) {
	t.Helper()
	e := setupAgentAdminServerWith(t, func(cfg map[string]any) {
		cfg["agents"].(map[string]any)["assistant"].(map[string]any)["labels"] = []string{"web", "ci"}
		pl := cfg["policy"].(map[string]any)
		pl["max_open_requests_per_agent"] = openCap
		pl["max_requests_per_minute_per_agent"] = perMinute
		if burst > 0 {
			pl["request_burst_per_agent"] = burst
		}
	})
	e.setPolicy(t, limitsPolicy)
	clk := &limitsClock{}
	e.srv.SetNow(clk.now)
	return e, clk
}

// ssh posts an SSH request with the agent token and returns the status, the
// body and the Retry-After header.
func (e *agentAdminEnv) ssh(t *testing.T, token string) (int, map[string]any, string) {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{
		"host": "web1", "login": "deploy", "public_key": agentsAgentPubLine,
		"ttl_seconds": 600, "command": "echo hello", "reason": "testing",
	})
	req := httptest.NewRequest("POST", "/api/requests", strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out, rec.Header().Get("Retry-After")
}

// readAuditFile returns the events of an audit file.
func limitsAuditEvents(t *testing.T, path string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var ev map[string]any
		if json.Unmarshal([]byte(line), &ev) == nil {
			out = append(out, ev)
		}
	}
	return out
}

// eventsOf returns the events with the name, and with the error when it is
// not empty.
func eventsOf(evs []map[string]any, event, errCode string) []map[string]any {
	var out []map[string]any
	for _, ev := range evs {
		if ev["event"] == event && (errCode == "" || ev["error"] == errCode) {
			out = append(out, ev)
		}
	}
	return out
}

// wantOneCancelled fails unless the audit has exactly one `cancelled` event
// for the request, naming the agent and the incarnation, with the error.
func wantOneCancelled(t *testing.T, evs []map[string]any, id, agent, errCode string) map[string]any {
	t.Helper()
	var got []map[string]any
	for _, ev := range evs {
		if ev["event"] == "cancelled" && ev["id"] == id {
			got = append(got, ev)
		}
	}
	if len(got) != 1 {
		t.Fatalf("cancelled events for %s = %d (%v), want exactly 1", id, len(got), got)
	}
	ev := got[0]
	if ev["agent"] != agent || ev["error"] != errCode {
		t.Fatalf("cancelled event = %v, want agent %s error %s", ev, agent, errCode)
	}
	if inst, _ := ev["agent_inst"].(string); inst == "" {
		t.Fatalf("cancelled event has no agent_inst: %v", ev)
	}
	return ev
}

// -------------------------------------------------------------------------
// The cap on open requests

func TestOpenCapRefusesAndFreesWhenARequestEnds(t *testing.T) {
	e, clk := limitsEnv(t, 2, 0, 0)
	for i := 0; i < 2; i++ {
		if code, out, _ := e.ssh(t, "assistant-8"); code != 201 {
			t.Fatalf("request %d: %d %v", i, code, out)
		}
	}
	code, out, retry := e.ssh(t, "assistant-8")
	if code != 429 || out["error"] != "too_many_open_requests" || out["message"] == "" || retry == "" {
		t.Fatalf("third request: %d %v retry-after %q, want 429 too_many_open_requests with a message", code, out, retry)
	}
	// A looping agent leaves one audit line a minute.
	e.ssh(t, "assistant-8")
	e.ssh(t, "assistant-8")
	if n := len(eventsOf(limitsAuditEvents(t, e.auditFile), "request_refused", "too_many_open_requests")); n != 1 {
		t.Fatalf("request_refused events = %d, want 1", n)
	}

	// The pending requests run out of their approval window: room again.
	clk.advance(11 * time.Minute)
	if code, out, _ := e.ssh(t, "assistant-8"); code != 201 {
		t.Fatalf("after the window: %d %v", code, out)
	}
	if code, _, _ := e.ssh(t, "assistant-8"); code != 201 {
		t.Fatalf("second after the window: %d", code)
	}
	if code, out, _ := e.ssh(t, "assistant-8"); code != 429 || out["error"] != "too_many_open_requests" {
		t.Fatalf("over the cap again: %d %v", code, out)
	}

	// A policy change cancels them: room again.
	if err := e.srv.ApplyProposalForTest("p-cap", strings.Replace(limitsPolicy, `max_ttl   = "1h"`, `max_ttl   = "30m"`, 1), []string{"gracie"}); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := e.ssh(t, "assistant-8"); code != 201 {
		t.Fatalf("after the policy change: %d %v", code, out)
	}
}

// An approved request counts while its certificate is in use.
func TestOpenCapCountsApprovedRequestsInUse(t *testing.T) {
	e, clk := limitsEnv(t, 1, 0, 0)
	e.join(t, "builder", "builder-8", []string{"bot"}, false)
	code, out, _ := e.ssh(t, "builder-8")
	if code != 201 || out["state"] != "approved" {
		t.Fatalf("first request: %d %v, want approved", code, out)
	}
	if code, out, _ := e.ssh(t, "builder-8"); code != 429 || out["error"] != "too_many_open_requests" {
		t.Fatalf("second request: %d %v", code, out)
	}
	// The agent that has nothing open is not held up by it.
	if code, out, _ := e.ssh(t, "assistant-8"); code != 201 {
		t.Fatalf("other agent: %d %v", code, out)
	}
	clk.advance(11 * time.Minute) // the 600 s certificate has run out
	if code, out, _ := e.ssh(t, "builder-8"); code != 201 {
		t.Fatalf("after the certificate ended: %d %v", code, out)
	}
}

// The count is per incarnation: an agent removed and enrolled again under the
// same name starts with nothing open, even when its old certificate is still
// valid.
func TestOpenCapIsPerIncarnation(t *testing.T) {
	e, _ := limitsEnv(t, 1, 0, 0)
	e.join(t, "builder", "builder-8", []string{"bot"}, false)
	if code, out, _ := e.ssh(t, "builder-8"); code != 201 || out["state"] != "approved" {
		t.Fatalf("first request: %d %v", code, out)
	}
	_, rmDoc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=builder&action=remove")
	if code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/builder/remove", signDoc(t, e.owner, rmDoc)); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}
	e.join(t, "builder", "builder-8b", []string{"bot"}, false)
	if code, out, _ := e.ssh(t, "builder-8b"); code != 201 {
		t.Fatalf("re-enrolled agent: %d %v, want a fresh count", code, out)
	}
	if code, out, _ := e.ssh(t, "builder-8b"); code != 429 || out["error"] != "too_many_open_requests" {
		t.Fatalf("second request of the new incarnation: %d %v", code, out)
	}
}

// A worker counts apart from its supervisor.
func TestOpenCapWorkersCountApartFromTheirSupervisor(t *testing.T) {
	env := setupWorkerServerWith(t, t.TempDir(), func(cfg map[string]any) {
		cfg["policy"].(map[string]any)["max_open_requests_per_agent"] = 1
	})
	charter := createActiveCharter(t, env, 5, 2)
	w1 := createWorker(t, env, charter, "w1")
	w2 := createWorker(t, env, charter, "w2")
	body := func(tok string) (int, map[string]any) {
		return env.post(t, env.h, "POST", "/api/requests", tok, map[string]any{
			"host": "web1", "login": "deploy", "public_key": env.agentPub, "ttl_seconds": 600, "reason": "cap",
		})
	}
	for name, tok := range map[string]string{"supervisor": env.token, "w1": w1, "w2": w2} {
		if code, out := body(tok); code != 201 {
			t.Fatalf("%s first request: %d %v", name, code, out)
		}
	}
	for name, tok := range map[string]string{"supervisor": env.token, "w1": w1, "w2": w2} {
		if code, out := body(tok); code != 429 || out["error"] != "too_many_open_requests" {
			t.Fatalf("%s second request: %d %v", name, code, out)
		}
	}
}

// -------------------------------------------------------------------------
// The rate limit

func TestRequestRateLimitRefusesWithRetryAfterAndRecovers(t *testing.T) {
	// One request every 10 seconds, a burst of 3.
	e, clk := limitsEnv(t, 0, 6, 3)
	for i := 0; i < 3; i++ {
		if code, out, _ := e.ssh(t, "assistant-8"); code != 201 {
			t.Fatalf("request %d: %d %v", i, code, out)
		}
	}
	code, out, retry := e.ssh(t, "assistant-8")
	secs, _ := strconv.Atoi(retry)
	if code != 429 || out["error"] != "rate_limited" || out["message"] == "" || secs < 1 || secs > 10 {
		t.Fatalf("over the rate: %d %v retry-after %q, want 429 rate_limited and 1 to 10 seconds", code, out, retry)
	}
	// Another agent has its own bucket.
	e.join(t, "builder", "builder-8", []string{"bot"}, false)
	if code, out, _ := e.ssh(t, "builder-8"); code != 201 {
		t.Fatalf("other agent: %d %v", code, out)
	}
	// Refusals are audited once a minute, and they do not spend tokens.
	e.ssh(t, "assistant-8")
	if n := len(eventsOf(limitsAuditEvents(t, e.auditFile), "request_refused", "rate_limited")); n != 1 {
		t.Fatalf("request_refused rate_limited events = %d, want 1", n)
	}
	clk.advance(time.Duration(secs) * time.Second)
	if code, out, _ := e.ssh(t, "assistant-8"); code != 201 {
		t.Fatalf("after Retry-After: %d %v", code, out)
	}
	if code, _, _ := e.ssh(t, "assistant-8"); code != 429 {
		t.Fatalf("right after: %d, want 429", code)
	}
}

// Charter and worker creation spend the same bucket.
func TestRequestRateLimitCoversCharterAndWorkerCreate(t *testing.T) {
	var clk limitsClock
	env := setupWorkerServerWith(t, t.TempDir(), func(cfg map[string]any) {
		pl := cfg["policy"].(map[string]any)
		pl["max_requests_per_minute_per_agent"] = 6
		pl["request_burst_per_agent"] = 2
	})
	env.srv.SetNow(clk.now)
	charter := createActiveCharter(t, env, 5, 2) // 1 token
	createWorker(t, env, charter, "w1")          // 2 tokens
	code, out := env.post(t, env.h, "POST", "/api/charters/"+charter+"/workers", env.token, map[string]any{"name": "w2"})
	if code != 429 || out["error"] != "rate_limited" {
		t.Fatalf("worker create over the rate: %d %v", code, out)
	}
	code, out = env.post(t, env.h, "POST", "/api/charters", env.token, map[string]any{
		"rules": []string{"architect-rules"}, "max_workers": 1, "hours": 1, "reason": "again",
	})
	if code != 429 || out["error"] != "rate_limited" {
		t.Fatalf("charter create over the rate: %d %v", code, out)
	}
	clk.advance(11 * time.Second)
	if code, out := env.post(t, env.h, "POST", "/api/charters/"+charter+"/workers", env.token, map[string]any{"name": "w2"}); code != 201 {
		t.Fatalf("worker create after the wait: %d %v", code, out)
	}
}

// -------------------------------------------------------------------------
// Every cancelled request is audited, once, with the reason

func TestCancelledAuditPolicyChanged(t *testing.T) {
	e, _ := limitsEnv(t, 0, 0, 0)
	_, id := e.sshReq(t, "assistant-8")
	if err := e.srv.ApplyProposalForTest("p-cancel", strings.Replace(limitsPolicy, `max_ttl   = "1h"`, `max_ttl   = "30m"`, 1), []string{"gracie"}); err != nil {
		t.Fatal(err)
	}
	ev := wantOneCancelled(t, limitsAuditEvents(t, e.auditFile), id, "assistant", "policy_changed: max_ttl of rule ci-access changed")
	if got := strList(ev["labels"]); len(got) != 2 {
		t.Fatalf("labels = %v, want ci and web", got)
	}
}

func TestCancelledAuditAgentSuspended(t *testing.T) {
	e, _ := limitsEnv(t, 0, 0, 0)
	_, id := e.sshReq(t, "assistant-8")
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/assistant/suspend", map[string]any{"reason": "maintenance"})
	if code != 200 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	wantOneCancelled(t, limitsAuditEvents(t, e.auditFile), id, "assistant", "agent_suspended")
}

func TestCancelledAuditAgentRemoved(t *testing.T) {
	e, _ := limitsEnv(t, 0, 0, 0)
	e.join(t, "builder", "builder-8", []string{"ci"}, false)
	_, id := e.sshReq(t, "builder-8")
	_, rmDoc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=builder&action=remove")
	if code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/builder/remove", signDoc(t, e.owner, rmDoc)); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}
	wantOneCancelled(t, limitsAuditEvents(t, e.auditFile), id, "builder", "agent_removed")
}

func TestCancelledAuditLabelChangeIsOnce(t *testing.T) {
	e, _ := limitsEnv(t, 0, 0, 0)
	e.join(t, "builder", "builder-8", []string{"ci"}, false)
	_, id := e.sshReq(t, "builder-8")
	if code, out := e.setLabels(t, e.ownerCookie, e.owner, "builder", []string{"web"}); code != 200 {
		t.Fatalf("change: %d %v", code, out)
	}
	wantOneCancelled(t, limitsAuditEvents(t, e.auditFile), id, "builder", "policy_changed")
}

func TestCancelledAuditPoolAgentRemoved(t *testing.T) {
	e := setupPools(t)
	fleet, keyID := e.readyPool(t, "ci", []string{"ci"}, nil)
	j := e.newJoin(t, "ci", fleet, keyID)
	_, joined := j.send(t)
	name := joined["name"].(string)
	raw, _ := json.Marshal(map[string]any{
		"host": "web1", "login": "deploy", "public_key": agentsAgentPubLine,
		"ttl_seconds": 600, "command": "uptime", "reason": "pool",
	})
	req := httptest.NewRequest("POST", "/api/requests", strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer "+j.Token)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != 201 {
		t.Fatalf("pool agent request: %d %v", rec.Code, out)
	}
	id := out["id"].(string)
	if code, o := e.poolAct(t, "remove_agents", "ci", "remove-agents"); code != 200 {
		t.Fatalf("remove pool agents: %d %v", code, o)
	}
	ev := wantOneCancelled(t, e.auditLines(t), id, name, "agent_removed")
	if ev["pool"] != "ci" {
		t.Fatalf("cancelled event pool = %v, want ci", ev["pool"])
	}
}

// workerPendingSSHRequest files an SSH request as the worker and returns its
// id.
func workerPendingSSHRequest(t *testing.T, env *workerTestEnv, tok string) string {
	t.Helper()
	code, out := env.post(t, env.h, "POST", "/api/requests", tok, map[string]any{
		"host": "web1", "login": "deploy", "public_key": env.agentPub, "ttl_seconds": 600, "reason": "worker",
	})
	if code != 201 {
		t.Fatalf("worker request: %d %v", code, out)
	}
	return out["id"].(string)
}

// A worker's pending request when its charter is revoked.
func TestCancelledAuditCharterRevoked(t *testing.T) {
	env := setupWorkerServer(t)
	charter := createActiveCharter(t, env, 5, 2)
	tok := createWorker(t, env, charter, "w1")
	id := workerPendingSSHRequest(t, env, tok)
	if code, out := env.post(t, env.h, "POST", "/api/charters/"+charter+"/revoke", env.token, nil); code != 200 {
		t.Fatalf("revoke: %d %v", code, out)
	}
	ev := wantOneCancelled(t, limitsAuditEvents(t, filepath.Join(env.dir, "audit.jsonl")), id, "architect/w1", "charter_ended")
	if inst, _ := ev["agent_inst"].(string); !strings.HasPrefix(inst, "charter:") {
		t.Fatalf("agent_inst = %v, want the charter incarnation", ev["agent_inst"])
	}
}

// ... and when the charter runs out.
func TestCancelledAuditCharterExpired(t *testing.T) {
	// A long approval window, so the request is still pending when the
	// one-hour charter runs out.
	env := setupWorkerServerWith(t, t.TempDir(), func(cfg map[string]any) {
		cfg["policy"].(map[string]any)["approval_window_seconds"] = 4 * 3600
	})
	charter := createActiveCharter(t, env, 5, 1)
	tok := createWorker(t, env, charter, "w1")
	id := workerPendingSSHRequest(t, env, tok)
	var clk limitsClock
	env.srv.SetNow(clk.now)
	clk.advance(3 * time.Hour)
	env.srv.SweepChartersForTest()
	wantOneCancelled(t, limitsAuditEvents(t, filepath.Join(env.dir, "audit.jsonl")), id, "architect/w1", "charter_ended")
}

// ... and when its supervisor is suspended: the worker's request says so.
func TestCancelledAuditSupervisorSuspended(t *testing.T) {
	env := setupWorkerServer(t)
	charter := createActiveCharter(t, env, 5, 2)
	tok := createWorker(t, env, charter, "w1")
	id := workerPendingSSHRequest(t, env, tok)
	cookie := signinSoftPasskey(t, &testEnv{srv: env.srv}, env.h, env.bootstrapPasskey)
	body := map[string]any{"reason": "test"}
	if code, o, _ := enrollSessionReq(t, env.h, cookie, "POST", "/api/agents/architect/suspend", body); code != 200 {
		t.Fatalf("suspend: %d %v", code, o)
	}
	wantOneCancelled(t, limitsAuditEvents(t, filepath.Join(env.dir, "audit.jsonl")), id, "architect/w1", "agent_suspended")
}

// standingEnded approves one request of the agent with a standing approval,
// then runs end, and returns the standing_revoked events.
func standingRevokedBy(t *testing.T, e *agentAdminEnv, token string, end func()) []map[string]any {
	t.Helper()
	_, src := e.sshReq(t, token)
	_, gb := e.fetchDocument(t, e.ownerCookie, "/api/requests/"+src+"/grant")
	sa := standingAssertion(t, e.owner, e.owner.credID, gb, 3600)
	sa["standing_seconds"] = 3600
	if code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/requests/"+src+"/approve", sa); code != 200 {
		t.Fatalf("standing approve: %d %v", code, out)
	}
	end()
	return eventsOf(limitsAuditEvents(t, e.auditFile), "standing_revoked", "")
}

// A removal says agent_removed on everything it takes away, a suspension
// agent_suspended.
func TestRemovalAndSuspensionNameTheirOwnReasonOnStandingApprovals(t *testing.T) {
	e, _ := limitsEnv(t, 0, 0, 0)
	e.join(t, "builder", "builder-8", []string{"ci"}, false)
	evs := standingRevokedBy(t, e, "builder-8", func() {
		_, rmDoc := e.fetchDocument(t, e.ownerCookie, "/api/agents/decision-document?name=builder&action=remove")
		if code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/builder/remove", signDoc(t, e.owner, rmDoc)); code != 200 {
			t.Fatalf("remove: %d %v", code, out)
		}
	})
	if len(evs) != 1 || evs[0]["agent"] != "builder" || evs[0]["error"] != "agent_removed" {
		t.Fatalf("standing_revoked after removal = %v, want one with agent_removed", evs)
	}

	e2, _ := limitsEnv(t, 0, 0, 0)
	evs = standingRevokedBy(t, e2, "assistant-8", func() {
		if code, out, _ := e2.sessionPost(t, e2.ownerCookie, "/api/agents/assistant/suspend", map[string]any{"reason": "x"}); code != 200 {
			t.Fatalf("suspend: %d %v", code, out)
		}
	})
	if len(evs) != 1 || evs[0]["error"] != "agent_suspended" {
		t.Fatalf("standing_revoked after suspension = %v, want one with agent_suspended", evs)
	}
}

// The refusals of charter and worker creation are audited with their own
// kind.
func TestRateRefusalKindForCharterAndWorkerCreate(t *testing.T) {
	for _, kind := range []string{"charter", "worker"} {
		env := setupWorkerServerWith(t, t.TempDir(), func(cfg map[string]any) {
			pl := cfg["policy"].(map[string]any)
			pl["max_requests_per_minute_per_agent"] = 6
			pl["request_burst_per_agent"] = 2
		})
		var clk limitsClock
		env.srv.SetNow(clk.now)
		charter := createActiveCharter(t, env, 5, 2)
		createWorker(t, env, charter, "w1")
		var code int
		if kind == "worker" {
			code, _ = env.post(t, env.h, "POST", "/api/charters/"+charter+"/workers", env.token, map[string]any{"name": "w2"})
		} else {
			code, _ = env.post(t, env.h, "POST", "/api/charters", env.token, map[string]any{
				"rules": []string{"architect-rules"}, "max_workers": 1, "hours": 1, "reason": "again",
			})
		}
		if code != 429 {
			t.Fatalf("%s create over the rate: %d", kind, code)
		}
		evs := eventsOf(limitsAuditEvents(t, filepath.Join(env.dir, "audit.jsonl")), "request_refused", "rate_limited")
		if len(evs) != 1 || evs[0]["kind"] != kind {
			t.Fatalf("%s refusal events = %v, want one with kind %s", kind, evs, kind)
		}
	}
}
