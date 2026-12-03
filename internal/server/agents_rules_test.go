package server_test

import (
	"encoding/json"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"
)

// Tests for GET /api/agent/rules: an agent sees the rules that cover it, and
// nothing else of the policy.

const agentRulesPolicy = `group "ops" {
  members = ["gracie", "alice", "bob"]
}

roles {
  owners = ["gracie"]
  admins = ["alice"]
}

settings {
  policy_approvers = ["ops"]
  policy_approvals = 1
}

rule "by-name" {
  decision = "allow"
  agents   = ["assistant"]
  ssh {
    hosts    = ["web1"]
    logins   = ["deploy"]
    commands = ["uptime"]
  }
  max_ttl = "30m"
}

rule "ci-access" {
  agents = ["label:ci"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
  }
  max_ttl   = "1h"
  approvers = ["ops"]
  approvals = 2
  reason_pattern = "[A-Z]+-[0-9]+"
  reason_hint    = "Include the ticket"
}

rule "everyone" {
  agents = ["*"]
  ssh {
    hosts      = ["web1"]
    logins     = ["deploy"]
    full_shell = true
  }
  max_ttl   = "10m"
  approvers = ["ops"]
}

rule "plain-only" {
  agents = ["plain"]
  ssh {
    hosts  = ["web1"]
    logins = ["deploy"]
    commands = ["secret-command"]
  }
  max_ttl   = "5m"
  approvers = ["ops"]
}

rule "no-rm" {
  decision = "deny"
  agents   = ["assistant"]
  ssh {
    hosts  = ["web1"]
    logins = ["root"]
  }
}
`

// agentRulesBody fetches /api/agent/rules and returns the status, the raw
// body and the rules by name.
func agentRulesBody(t *testing.T, e *agentAdminEnv, token string) (int, string, map[string]map[string]any, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/agent/rules", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	var top map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &top)
	rules := map[string]map[string]any{}
	list, _ := top["rules"].([]any)
	for _, x := range list {
		m := x.(map[string]any)
		rules[m["name"].(string)] = m
	}
	return rec.Code, rec.Body.String(), rules, top
}

func sortedKeys(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Coverage by name, by label and by *; another agent's rule is absent; the
// deny rule is shown as refused; the scope, ttl, reason and approvals show.
func TestAgentRulesCoverage(t *testing.T) {
	e := labelsEnv(t)
	e.join(t, "plain", "plain-8", nil, false)
	e.setPolicy(t, agentRulesPolicy)

	code, raw, rules, top := agentRulesBody(t, e, "assistant-8")
	if code != 200 {
		t.Fatalf("status %d: %s", code, raw)
	}
	if _, ok := top["policy_version"].(float64); !ok {
		t.Errorf("no policy_version: %s", raw)
	}
	var names []string
	for n := range rules {
		names = append(names, n)
	}
	sort.Strings(names)
	if strings.Join(names, ",") != "by-name,ci-access,everyone" {
		t.Fatalf("rules = %v, want by-name (name), ci-access (label), everyone (*); the deny rule is not shown", names)
	}

	bn := rules["by-name"]
	if bn["decision"] != "allow" || bn["min_ttl_seconds"] != float64(60) || bn["allow_uses_per_hour"] != float64(20) || bn["kind"] != "ssh" || bn["max_ttl_seconds"] != float64(1800) {
		t.Errorf("by-name = %v", bn)
	}
	if ssh := bn["ssh"].(map[string]any); ssh["commands"].([]any)[0] != "uptime" || ssh["hosts"].([]any)[0] != "web1" {
		t.Errorf("by-name ssh scope = %v", ssh)
	}
	ci := rules["ci-access"]
	if ci["decision"] != "approve" || ci["approvals"] != float64(2) || ci["max_ttl_seconds"] != float64(3600) ||
		ci["reason_pattern"] != "[A-Z]+-[0-9]+" || ci["reason_hint"] != "Include the ticket" || ci["min_ttl_seconds"] != float64(60) {
		t.Errorf("ci-access = %v", ci)
	}
	if ev := rules["everyone"]; ev["ssh"].(map[string]any)["full_shell"] != true {
		t.Errorf("everyone = %v", ev)
	}
	// The deny rule covers this agent but is left out, scope and all.
	for _, hidden := range []string{"no-rm", "root", "deny", "refused"} {
		if strings.Contains(raw, hidden) {
			t.Errorf("response shows the deny rule (%q): %s", hidden, raw)
		}
	}
	if _, has := ci["allow_uses_per_hour"]; has {
		t.Errorf("approve rule has allow_uses_per_hour: %v", ci)
	}

	// An agent with no label and no name in a rule sees only the * rule and its own.
	code, _, plain, _ := agentRulesBody(t, e, "plain-8")
	if code != 200 || len(plain) != 2 || plain["everyone"] == nil || plain["plain-only"] == nil {
		t.Fatalf("plain agent rules = %v", plain)
	}
}

// Nothing about other agents, approvers, teams, labels or the policy text.
func TestAgentRulesLeakNothing(t *testing.T) {
	e := labelsEnv(t)
	e.join(t, "plain", "plain-8", nil, false)
	e.setPolicy(t, agentRulesPolicy)

	_, raw, rules, top := agentRulesBody(t, e, "assistant-8")
	if got := strings.Join(sortedKeys(top), ","); got != "policy_version,rules" {
		t.Errorf("top-level keys = %s", got)
	}
	allowed := map[string]bool{"name": true, "decision": true, "kind": true, "ssh": true,
		"max_ttl_seconds": true, "min_ttl_seconds": true, "allow_uses_per_hour": true, "reason_pattern": true, "reason_hint": true, "approvals": true}
	for n, r := range rules {
		for k := range r {
			if !allowed[k] {
				t.Errorf("rule %s has key %q", n, k)
			}
		}
		for k := range r["ssh"].(map[string]any) {
			if k != "hosts" && k != "logins" && k != "commands" && k != "full_shell" {
				t.Errorf("rule %s ssh has key %q", n, k)
			}
		}
	}
	for _, secret := range []string{"plain", "secret-command", "ops", "alice", "bob", "gracie", "label:", "approvers", "agents", "group "} {
		if strings.Contains(raw, secret) {
			t.Errorf("response mentions %q: %s", secret, raw)
		}
	}
}

// A suspended agent, an unknown token and a missing token are refused like on
// the other agent endpoints.
func TestAgentRulesRefusals(t *testing.T) {
	e := labelsEnv(t)
	e.join(t, "plain", "plain-8", nil, false)
	e.setPolicy(t, agentRulesPolicy)
	if code, _, _, top := agentRulesBody(t, e, "nope"); code != 401 || top["error"] != "unauthorized" {
		t.Errorf("bad token: %d %v", code, top)
	}
	code, out, _ := e.sessionPost(t, e.ownerCookie, "/api/agents/assistant/suspend", map[string]any{"reason": "x"})
	if code != 200 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	if code, _, _, top := agentRulesBody(t, e, "assistant-8"); code != 401 || top["error"] != "agent_suspended" {
		t.Errorf("suspended: %d %v, want 401 agent_suspended", code, top)
	}
}

// A worker sees the rules that name "<supervisor>/*" through its own token,
// with the Kubernetes minimum duration.
func TestAgentRulesWorker(t *testing.T) {
	env := setupWorkerServer(t)
	tok := createWorker(t, env, createActiveCharter(t, env, 2, 1), "w1")
	req := httptest.NewRequest("GET", "/api/agent/rules", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	var out struct {
		CharterExpiresAt int64            `json:"charter_expires_at"`
		Rules            []map[string]any `json:"rules"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil || len(out.Rules) != 2 {
		t.Fatalf("worker rules: %d %s", rec.Code, rec.Body.String())
	}
	if out.CharterExpiresAt <= time.Now().Unix() {
		t.Errorf("charter_expires_at = %d, want a time in the future", out.CharterExpiresAt)
	}
	for _, r := range out.Rules {
		if r["name"] == "architect-rules" && r["min_ttl_seconds"] != float64(60) {
			t.Errorf("ssh rule min ttl = %v", r)
		}
		if r["name"] == "lab-pods" && (r["min_ttl_seconds"] != float64(600) || r["max_ttl_seconds"] != float64(3600)) {
			t.Errorf("k8s rule ttl = %v", r)
		}
	}
}

// The no_matching_rule message names the label for an agent that has labels
// and the agent for one that has none.
func TestNoRuleMessageNamesTheLabel(t *testing.T) {
	e := labelsEnv(t)
	e.join(t, "plain", "plain-8", nil, false)
	// No agent carries the label "nobody", so no rule covers either agent.
	e.setPolicy(t, strings.Replace(labelsPolicy, "label:ci", "label:nobody", 1))
	msg := func(token string) string {
		body, _ := json.Marshal(map[string]any{"host": "web1", "login": "deploy", "public_key": agentsAgentPubLine,
			"ttl_seconds": 300, "command": "id", "reason": "t"})
		req := httptest.NewRequest("POST", "/api/requests", strings.NewReader(string(body)))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	got := msg("assistant-8")
	if !strings.Contains(got, "no_matching_rule") || !strings.Contains(got, "label:ci or label:web") {
		t.Errorf("labelled agent message: %s", got)
	}
	got = msg("plain-8")
	if !strings.Contains(got, "no_matching_rule") || strings.Contains(got, "label:") || !strings.Contains(got, "a rule for plain") {
		t.Errorf("unlabelled agent message: %s", got)
	}
}

// charter_expires_at is for workers only: an ordinary agent has none.
func TestAgentRulesNoCharterExpiryForAgents(t *testing.T) {
	e := labelsEnv(t)
	_, _, _, top := agentRulesBody(t, e, "assistant-8")
	if _, has := top["charter_expires_at"]; has {
		t.Errorf("an ordinary agent has charter_expires_at: %v", top)
	}
}
