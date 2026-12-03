// GET /api/catalog: the catalog carries approver_agents — the sorted
// configured agents that have an approver_key.

package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestCatalogApproverAgents checks that GET /api/catalog exposes
// approver_agents: the sorted names of the configured agents that have an
// approver_key (agents without one are absent from it).
func TestCatalogApproverAgents(t *testing.T) {
	env := setupServer(t)
	h := env.srv.Routes()
	reg := registerSoftPasskey(t, env, h, "cred-cat")
	session := signinSoftPasskey(t, env, h, reg)

	req := httptest.NewRequest("GET", "/api/catalog", nil)
	req.AddCookie(&http.Cookie{Name: "aja_session", Value: session})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /api/catalog: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Agents         []string `json:"agents"`
		ApproverAgents []string `json:"approver_agents"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad JSON: %v", err)
	}
	// The test agents ("assistant", "worker") have no approver_key, so the
	// field must be present and empty.
	if out.ApproverAgents == nil {
		t.Fatalf("approver_agents missing from the catalog: %s", rec.Body.String())
	}
	if len(out.ApproverAgents) != 0 {
		t.Fatalf("approver_agents = %v, want empty (no agent has an approver_key)", out.ApproverAgents)
	}
	if len(out.Agents) != 2 || out.Agents[0] != "assistant" || out.Agents[1] != "worker" {
		t.Fatalf("agents = %v, want [assistant worker]", out.Agents)
	}

	// With agents that do have approver keys (agentDecisionServer: reviewer,
	// ecdsa, plus assistant/ghost/stranger without): approver_agents is
	// exactly the key-bearing names, sorted.
	s, _, _ := agentDecisionServer(t, "")
	h2 := s.Routes()
	reg2 := registerSoftPasskey(t, &testEnv{srv: s, regToken: s.RegistrationToken()}, h2, "cred-cat2-_-")
	session2 := signinSoftPasskey(t, &testEnv{srv: s, regToken: s.RegistrationToken()}, h2, reg2)
	req2 := httptest.NewRequest("GET", "/api/catalog", nil)
	req2.AddCookie(&http.Cookie{Name: "aja_session", Value: session2})
	rec2 := httptest.NewRecorder()
	h2.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("GET /api/catalog (agent server): %d %s", rec2.Code, rec2.Body.String())
	}
	var out2 struct {
		ApproverAgents []string `json:"approver_agents"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &out2); err != nil {
		t.Fatalf("bad JSON: %v", err)
	}
	if len(out2.ApproverAgents) != 2 || out2.ApproverAgents[0] != "ecdsa" || out2.ApproverAgents[1] != "reviewer" {
		t.Fatalf("approver_agents = %v, want [ecdsa reviewer] (sorted, approver_key holders only)", out2.ApproverAgents)
	}
}
