package server_test

import (
	"strings"
	"testing"
)

// agentCancel posts the agent's cancel of a request.
func agentCancel(t *testing.T, e *agentsEnv, token, id string) (int, map[string]any) {
	t.Helper()
	return incCall(t, e.h, "POST", "/api/agent/requests/"+id+"/cancel", token, "", nil, nil)
}

// cancelledEvents returns the "cancelled" audit events of one request.
func cancelledEvents(t *testing.T, e *agentsEnv, id string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, ev := range incAudit(t, e.auditFile) {
		if ev["event"] == "cancelled" && ev["id"] == id {
			out = append(out, ev)
		}
	}
	return out
}

// inboxState is the state the people see for a request.
func inboxState(t *testing.T, e *agentsEnv, id string) map[string]any {
	t.Helper()
	for _, s := range incInbox(t, e.h, e.ownerCookie, "") {
		if s["id"] == id {
			return s
		}
	}
	t.Fatalf("request %s is not in the inbox", id)
	return nil
}

// The agent that made a request cancels it while it waits: the state is
// cancelled for the agent and for the people, one "cancelled" event says
// agent_cancelled, and a second cancel is refused.
func TestAgentCancelOwnPendingRequest(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	code, id := e.sshReq(t, "assistant-9")
	if code != 201 {
		t.Fatalf("request: %d", code)
	}
	code, out := agentCancel(t, e.agentsEnv, "assistant-9", id)
	if code != 200 || out["state"] != "cancelled" {
		t.Fatalf("cancel: %d %v", code, out)
	}
	// The agent's own view.
	code, out = e.agentCall(t, "GET", "/api/requests/"+id, "assistant-9")
	if code != 200 || out["state"] != "cancelled" || out["error"] != "agent_cancelled" {
		t.Errorf("agent view: %d %v", code, out)
	}
	// The people's view.
	s := inboxState(t, e.agentsEnv, id)
	if s["state"] != "cancelled" || s["cancel_reason"] != "agent_cancelled" {
		t.Errorf("inbox summary: %v", s)
	}
	// One audit event, in the shape of the other cancellations.
	evs := cancelledEvents(t, e.agentsEnv, id)
	if len(evs) != 1 {
		t.Fatalf("cancelled events = %v, want 1", evs)
	}
	if evs[0]["error"] != "agent_cancelled" || evs[0]["agent"] != "assistant" || evs[0]["agent_inst"] == "" || evs[0]["agent_inst"] == nil {
		t.Errorf("event = %v", evs[0])
	}
	// Already cancelled.
	code, out = agentCancel(t, e.agentsEnv, "assistant-9", id)
	if code != 409 || out["error"] != "not_pending" {
		t.Errorf("second cancel: %d %v", code, out)
	}
	if n := len(cancelledEvents(t, e.agentsEnv, id)); n != 1 {
		t.Errorf("%d cancelled events after the refused second cancel", n)
	}
}

// An enrolled name that was removed and enrolled again is another agent: it
// cannot cancel what the earlier one asked for.
func TestAgentCancelNotByReEnrolledName(t *testing.T) {
	e := setupAgentsServer(t)
	e.enrollAgent(t, "helper", "helper-old")
	e.setPolicyNoAgent(t, "helper")
	code, id := e.sshReq(t, "helper-old")
	if code != 201 {
		t.Fatalf("request: %d", code)
	}
	if code, out := navRemove(t, e, "helper", ""); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}
	e.enrollAgent(t, "helper", "helper-new")
	if code, out := agentCancel(t, e, "helper-new", id); code != 404 {
		t.Errorf("re-enrolled name: %d %v", code, out)
	}
	// The removal itself cancels the pending request (agent_removed); no
	// cancel may be recorded as the new agent's.
	for _, ev := range cancelledEvents(t, e, id) {
		if ev["error"] == "agent_cancelled" {
			t.Errorf("an agent cancel was recorded: %v", ev)
		}
	}
}

// Access that was already granted cannot be cancelled by the agent.
func TestAgentCancelApprovedRequestIsRefused(t *testing.T) {
	e := setupInactiveServer(t, "", nil)
	code, id := e.sshReq(t, "assistant-9")
	if code != 201 {
		t.Fatalf("request: %d", code)
	}
	incApproveStanding(t, e, id)
	code, out := agentCancel(t, e.agentsEnv, "assistant-9", id)
	if code != 409 || out["error"] != "not_pending" {
		t.Fatalf("cancel of approved: %d %v", code, out)
	}
	if msg, _ := out["message"].(string); !strings.Contains(msg, "valid_before") {
		t.Errorf("message = %q", msg)
	}
	if code, out := e.agentCall(t, "GET", "/api/requests/"+id, "assistant-9"); code != 200 || out["state"] != "approved" {
		t.Errorf("state after the refused cancel: %d %v", code, out["state"])
	}
	if n := len(cancelledEvents(t, e.agentsEnv, id)); n != 0 {
		t.Errorf("%d cancelled events", n)
	}
}

// A worker cancels its own pending request, and its supervisor, which is
// another agent, cannot.
func TestWorkerCancelsOwnRequest(t *testing.T) {
	env := setupWorkerServer(t)
	charterID := createActiveCharter(t, env, 5, 2)
	tok := createWorker(t, env, charterID, "w1")
	code, out := env.post(t, env.h, "POST", "/api/requests", tok, map[string]any{
		"host": "web1", "login": "deploy", "public_key": env.agentPub, "ttl_seconds": 600, "reason": "worker test",
	})
	if code != 201 {
		t.Fatalf("worker request: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	path := "/api/agent/requests/" + id + "/cancel"
	if code, _ := env.post(t, env.h, "POST", path, env.token, nil); code != 404 {
		t.Errorf("supervisor cancelling its worker's request: %d", code)
	}
	if code, out := env.post(t, env.h, "POST", path, tok, nil); code != 200 || out["state"] != "cancelled" {
		t.Fatalf("worker cancel: %d %v", code, out)
	}
	if code, out := env.post(t, env.h, "GET", "/api/requests/"+id, tok, nil); code != 200 || out["state"] != "cancelled" || out["error"] != "agent_cancelled" {
		t.Errorf("worker view: %d %v", code, out)
	}
}
